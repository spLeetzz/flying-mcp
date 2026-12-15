'''Process helpers shared by every layer: spawning, killing whole trees, shells.

Windows uses a Job Object with KILL_ON_JOB_CLOSE (children die with the server,
timeouts kill detached grandchildren); POSIX uses a new session per child so
killpg(pid) gets the whole tree. Shell defaults differ per OS: PowerShell on
Windows, bash elsewhere.
'''
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

IS_WIN = os.name == 'nt'
DEFAULT_SHELL = 'powershell' if IS_WIN else 'bash'
CREATE_NEW_PROCESS_GROUP = 0x00000200
# safety.NO_WINDOW without importing safety here (procutil stays dependency-free).
FLAGS = (CREATE_NEW_PROCESS_GROUP | 0x08000000) if IS_WIN else 0
_POPEN_KW = {} if IS_WIN else {'start_new_session': True}

ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]')


def strip_ansi(s):
    return ANSI_RE.sub('', s) if s and '\x1b' in s else s


def dec(b):
    return b.decode('utf-8', errors='replace') if b else ''


def popen(argv, **kw):
    """subprocess.Popen with the platform tree-kill flags applied."""
    if IS_WIN:
        kw.setdefault('creationflags', FLAGS)
    else:
        kw.update(_POPEN_KW)
    return subprocess.Popen(argv, **kw)


class ProcGuard:
    '''Windows Job Object with KILL_ON_JOB_CLOSE; a no-op elsewhere.'''

    _warned = False

    def __init__(self, proc):
        if not IS_WIN:
            self.h = None
            return
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.TerminateJobObject.argtypes = [wintypes.HANDLE, ctypes.c_uint]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]

            class IO(ctypes.Structure):
                _fields_ = [(n, ctypes.c_ulonglong) for n in
                            ('r', 'w', 'o', 'rt', 'wt', 'ot')]

            class BASIC(ctypes.Structure):
                _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong),
                            ('PerJobUserTimeLimit', ctypes.c_longlong),
                            ('LimitFlags', wintypes.DWORD),
                            ('MinimumWorkingSetSize', ctypes.c_size_t),
                            ('MaximumWorkingSetSize', ctypes.c_size_t),
                            ('ActiveProcessLimit', wintypes.DWORD),
                            ('PriorityClass', wintypes.DWORD),
                            ('SchedulingClass', wintypes.DWORD)]

            class EXT(ctypes.Structure):
                _fields_ = [('Basic', BASIC), ('Io', IO), ('ProcessMemoryLimit', ctypes.c_size_t),
                            ('JobMemoryLimit', ctypes.c_size_t), ('PeakProcessMemoryUsed', ctypes.c_size_t),
                            ('PeakJobMemoryUsed', ctypes.c_size_t)]

            h = k32.CreateJobObjectW(None, None)
            if not h:
                raise OSError(ctypes.get_last_error(), 'CreateJobObjectW')
            info = EXT()
            info.Basic.LimitFlags = 0x2000
            if not k32.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(h)
                raise OSError(ctypes.get_last_error(), 'SetInformationJobObject')
            if not k32.AssignProcessToJobObject(h, int(proc._handle)):
                k32.CloseHandle(h)
                raise OSError(ctypes.get_last_error(), 'AssignProcessToJobObject')
            self.k32, self.h = k32, h
        except Exception as e:  # noqa: BLE001
            if not ProcGuard._warned:
                ProcGuard._warned = True
                print(f'[flying-mcp] job object unavailable, falling back to taskkill: {e}',
                      file=sys.stderr)
            self.h = None

    def terminate(self):
        if self.h:
            try:
                self.k32.TerminateJobObject(self.h, 1)
            except Exception:  # noqa: BLE001
                pass

    def close(self):
        if self.h:
            try:
                self.k32.CloseHandle(self.h)
            except Exception:  # noqa: BLE001
                pass
            self.h = None


def kill_tree(pid):
    if not pid:
        return
    if IS_WIN:
        subprocess.run(['taskkill', '/T', '/F', '/PID', str(pid)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, creationflags=FLAGS)
    else:
        try:
            os.killpg(pid, 9)
        except OSError:
            try:
                os.kill(pid, 9)
            except OSError:
                pass


def kill_proc(p, guard=None):
    if guard is not None:
        guard.terminate()
    kill_tree(p.pid)


# ---- shells ----------------------------------------------------------------------

def _resolve_ps():
    p = shutil.which('powershell')
    if p:
        return p
    if IS_WIN:
        return os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32',
                            'WindowsPowerShell', 'v1.0', 'powershell.exe')
    return 'powershell'


PS_EXE = _resolve_ps() if IS_WIN else (shutil.which('pwsh') or 'pwsh')
PWSH_EXE = shutil.which('pwsh')


def _resolve_bash():
    git_bash = r'C:\Program Files\Git\bin\bash.exe'
    if IS_WIN and os.path.isfile(git_bash):
        return git_bash
    return shutil.which('bash') or ('/bin/bash' if not IS_WIN and os.path.exists('/bin/bash') else None)


BASH_EXE = _resolve_bash()

_PS_PRE = ("$ProgressPreference='SilentlyContinue'\n"
           "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Text.Encoding]::UTF8\n"
           "$global:LASTEXITCODE=0\n")
_PS_POST = ("\n$__flying_ok=$?\n"
            "if ($global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }\n"
            "if (-not $__flying_ok) { exit 1 }\n"
            "exit 0\n")

import base64  # noqa: E402


_SANDBOX_RO_ETC = ('/etc/ssl', '/etc/resolv.conf', '/etc/hosts', '/etc/passwd', '/etc/group',
                   '/etc/nsswitch.conf', '/etc/ca-certificates', '/etc/localtime',
                   '/etc/os-release', '/etc/gitconfig', '/etc/environment')


def _bwrap_wrap(argv, roots, cwd):
    '''Wrap a posix shell argv in bubblewrap: roots rw, system ro, home hidden.'''
    exe = shutil.which('bwrap')
    if not exe or IS_WIN:
        raise ValueError('--sandbox-shell needs Linux with bubblewrap (bwrap) installed')
    args = [exe, '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    for d in _SANDBOX_RO_ETC:
        if Path(d).exists():
            args += ['--ro-bind', d, d]
    for d in ('/usr', '/bin', '/lib', '/lib64', '/sbin'):
        p = Path(d)
        if p.is_symlink():
            args += ['--symlink', os.readlink(d), d]
        elif p.exists():
            args += ['--ro-bind', d, d]
    for r in roots:
        args += ['--bind', r, r]
    args += ['--setenv', 'HOME', '/tmp', '--chdir', cwd or roots[0], '--']
    return args + list(argv)


def build_argv(command, shell, log_dir, sandbox_roots=None, sandbox_cwd=None):
    '''(argv, temp_script_path_or_None) for a shell command on this OS.'''
    shell = (shell or DEFAULT_SHELL).lower()
    if shell in ('powershell', 'pwsh'):
        if shell == 'pwsh':
            if not PWSH_EXE:
                raise ValueError('pwsh not found on PATH')
            exe = PWSH_EXE
        else:
            exe = PS_EXE
        script = _PS_PRE + command + _PS_POST
        enc = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
        base = [exe, '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass']
        if len(enc) > 30000:
            path = os.path.join(log_dir, f'cmd-{uuid.uuid4().hex}.ps1')
            with open(path, 'w', encoding='utf-8-sig') as f:
                f.write(script)
            return base + ['-File', path], path
        return base + ['-EncodedCommand', enc], None
    if shell == 'cmd':
        if not IS_WIN:
            raise ValueError('cmd is only available on Windows')
        return f'cmd.exe /d /s /c "{command}"', None
    if shell == 'bash':
        if not BASH_EXE:
            raise ValueError('bash not found')
        argv = [BASH_EXE, '-lc', command]
        return (_bwrap_wrap(argv, sandbox_roots, sandbox_cwd) if sandbox_roots else argv), None
    if shell == 'sh':
        if IS_WIN:
            raise ValueError('sh is only available on posix systems; use bash')
        argv = ['/bin/sh', '-c', command]
        return (_bwrap_wrap(argv, sandbox_roots, sandbox_cwd) if sandbox_roots else argv), None
    raise ValueError(f'unknown shell {shell!r} (use powershell, pwsh, cmd, bash or sh)')


def remove_quietly(path):
    if path:
        try:
            os.remove(path)
        except OSError:
            pass


_CLIXML_S = re.compile(r'<S S="Error">(.*?)</S>', re.S)


def clean_stderr(se):
    if se.startswith('#< CLIXML'):
        import html
        parts = [html.unescape(m).replace('_x000D__x000A_', '\n').replace('_x000A_', '\n')
                 for m in _CLIXML_S.findall(se)]
        se = ''.join(parts)
    return se


CHILD_DEFAULTS = {'CI': '1', 'GIT_TERMINAL_PROMPT': '0', 'GIT_PAGER': 'cat', 'PAGER': 'cat',
                  'NO_COLOR': '1', 'FORCE_COLOR': '0', 'TERM': 'dumb', 'PYTHONUTF8': '1',
                  'PYTHONIOENCODING': 'utf-8', 'GCM_INTERACTIVE': 'never'}

_BRIDGE_TOKENS = ('FLYING_BRIDGE_TOKEN', 'QSM_BRIDGE_TOKEN')


def build_env(extra_path_list, env=None):
    '''Child environment: ours minus Flying secrets, plus non-interactive defaults.

    Inherited FLYING_*/QSM_* variables are stripped so shell children and
    code-mode workers cannot read the server's auth token or OAuth secret
    from their environment. Explicit per-call/worker overrides are applied
    afterwards, so the worker still receives its own bridge variables.'''
    e = {k: v for k, v in os.environ.items() if not k.startswith(('FLYING_', 'QSM_'))}
    e.update(CHILD_DEFAULTS)
    if extra_path_list:
        e['PATH'] = os.pathsep.join(list(extra_path_list) + [e.get('PATH', '')])
    e.update({str(k): str(v) for k, v in (env or {}).items()})
    return e


def utf8_safe_end(data):
    '''Number of bytes of data that end on a complete UTF-8 sequence.'''
    n = len(data)
    i = n - 1
    k = 0
    while i >= 0 and k < 4 and (data[i] & 0xC0) == 0x80:
        i -= 1
        k += 1
    if i < 0:
        return n
    b = data[i]
    need = 1 if b < 0x80 else 2 if (b & 0xE0) == 0xC0 else 3 if (b & 0xF0) == 0xE0 else 4 if (b & 0xF8) == 0xF0 else 1
    return n if n - i >= need else i


def read_tail_bytes(path, nbytes=65536):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - nbytes))
            data = f.read()
    except OSError:
        return ''
    if size > nbytes:  # drop the (likely partial) first line
        nl = data.find(b'\n')
        data = data[nl + 1:] if nl >= 0 else data
    return strip_ansi(dec(data))
