'''Code-mode worker for Flying MCP.

Spawned by codemode.py, one process per session. It talks to the server over its
own stdin/stdout using length-prefixed JSON (4-byte big-endian length + UTF-8
JSON). Script output never touches the real stdout: the protocol uses a private
dup of fd 1, and fd 1 is then pointed at devnull.

The helper API (sh, start_job, ..., read, write, ..., result) is injected as
globals into each session namespace. Commands and jobs go through the server's
loopback bridge (shared job table, deny list and audit log). File helpers run
here, with the shared safety.py checks.

The audit hook below is a best-effort guardrail, NOT a sandbox: code runs as
the server's user and can bypass the hook (e.g. ctypes). Env names are the
FLYING_* canonical ones; the old QSM_* spellings are still accepted.
'''
from __future__ import annotations

import io
import json
import os
import socket
import struct
import sys
import sysconfig
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from . import safety  # noqa: E402
    from .safety import EditError, SafetyError  # noqa: E402
except ImportError:  # launched as a script file by server.py
    import safety  # noqa: E402
    from safety import EditError, SafetyError  # noqa: E402

DEFAULT_SHELL = 'powershell' if os.name == 'nt' else 'bash'

def _alt(name):
    return os.environ.get('FLYING_' + name) or os.environ.get('QSM_' + name, '')


BRIDGE_PORT = int(_alt('BRIDGE_PORT') or 0)
BRIDGE_TOKEN = _alt('BRIDGE_TOKEN')
SESSION = _alt('SESSION') or 'default'
SESSION_TMP = _alt('SESSION_TMP') or os.path.join(
    os.environ.get('TMPDIR') or os.environ.get('TEMP') or os.environ.get('TMP') or '.', 'flying-' + SESSION)
os.makedirs(SESSION_TMP, exist_ok=True)

CFG = safety.Config(extra_write_dirs=[SESSION_TMP])
_CUR = {'cwd': CFG.default_cwd, 'run_id': None, 'calls': [], 'result': None,
        'has_result': False, 'deadline': None}


class CommandError(RuntimeError):
    def __init__(self, run):
        self.run = run
        super().__init__(f'command failed (exit {run.exit_code}): {run.command}\n{run.stderr[-2000:]}')


class BridgeError(RuntimeError):
    pass


class Run:
    def __init__(self, d):
        self.command = d.get('command', '')
        self.ok = bool(d.get('ok'))
        self.exit_code = d.get('exit_code')
        self.stdout = d.get('stdout', '')
        self.stderr = d.get('stderr', '')
        self.timed_out = bool(d.get('timed_out'))
        self.duration_ms = d.get('duration_ms', 0)
        self.full_output_path = d.get('full_output_path')

    def __str__(self):
        state = 'timed out' if self.timed_out else f'exit {self.exit_code}'
        first = (self.stdout.strip().splitlines() or [''])[0][:120]
        return f'Run({state}, {self.duration_ms}ms, {len(self.stdout)} chars out) {first}'

    __repr__ = __str__

    def __bool__(self):
        return self.ok


def _track(fn, summary, func):
    t = time.perf_counter()
    ok = False
    try:
        out = func()
        ok = True
        return out
    finally:
        if len(_CUR['calls']) < 50:
            _CUR['calls'].append({'fn': fn, 'summary': str(summary)[:200], 'ok': ok,
                                  'ms': int((time.perf_counter() - t) * 1000)})


def _bridge(method, **params):
    if not BRIDGE_PORT:
        raise BridgeError('bridge not configured')
    req = {'token': BRIDGE_TOKEN, 'method': method, 'params': params, 'run_id': _CUR['run_id']}
    with safety.internal():
        s = socket.create_connection(('127.0.0.1', BRIDGE_PORT), timeout=10)
    try:
        s.settimeout(None)
        s.sendall(json.dumps(req).encode() + b'\n')
        buf = bytearray()
        while not buf.endswith(b'\n'):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    resp = json.loads(bytes(buf) or b'{}')
    if not resp.get('ok'):
        msg = resp.get('error', 'bridge error')
        if resp.get('type') == 'SafetyError':
            raise SafetyError(msg)
        raise BridgeError(msg)
    return resp.get('result')


def _cwd(cwd):
    return CFG.resolve(cwd, _CUR['cwd']) if cwd else _CUR['cwd']


def _remaining():
    d = _CUR['deadline']
    return max(1, int(d - time.time())) if d else None


def sh(command, cwd=None, timeout=120, shell=DEFAULT_SHELL, env=None, check=False, background_on_timeout=False, workdir=None, timeout_ms=None):
    cwd = workdir if workdir is not None else cwd
    if timeout_ms is not None:
        timeout = int(timeout_ms) // 1000
    '''Run a command. background_on_timeout=True: if it outlives timeout, returns the job dict
    (with 'job_id', 'backgrounded': True) instead of killing it.'''
    def go():
        t = timeout
        rem = _remaining()
        if rem is not None:
            t = min(t, rem)
        if background_on_timeout:
            d = _bridge('sh', command=command, cwd=_cwd(cwd), timeout=t, shell=shell, env=env,
                        background_on_timeout=True)
            if d.get('backgrounded'):
                return d
            r = Run(d)
            if check and not r.ok:
                raise CommandError(r)
            return r
        r = Run(_bridge('sh', command=command, cwd=_cwd(cwd), timeout=t, shell=shell, env=env))
        if check and not r.ok:
            raise CommandError(r)
        return r
    return _track('sh', command, go)


def start_job(command, cwd=None, name=None, shell=DEFAULT_SHELL, env=None, max_runtime_s=None, workdir=None):
    cwd = workdir if workdir is not None else cwd
    return _track('start_job', command, lambda: _bridge(
        'start_job', command=command, cwd=_cwd(cwd), name=name, shell=shell, env=env,
        max_runtime_s=max_runtime_s)['job_id'])


def job_status(job_id, tail_lines=20):
    return _track('job_status', job_id, lambda: _bridge('job_status', job_id=job_id, tail_lines=tail_lines))


def wait_job(job_id, wait_s=30, tail_lines=40):
    rem = _remaining()
    w = min(wait_s, max(rem - 1, 0)) if rem is not None else wait_s
    return _track('wait_job', job_id, lambda: _bridge('wait_job', job_id=job_id, wait_s=w,
                                                      tail_lines=tail_lines))


def read_job_output(job_id, offset=0, max_bytes=30000, from_end=False, grep=None):
    return _track('read_job_output', job_id, lambda: _bridge(
        'read_job_output', job_id=job_id, offset=offset, max_bytes=max_bytes, from_end=from_end, grep=grep))


def list_jobs(include_finished=True):
    return _track('list_jobs', '', lambda: _bridge('list_jobs', include_finished=include_finished))


def stop_job(job_id):
    return _track('stop_job', job_id, lambda: _bridge('stop_job', job_id=job_id))


def _audited(fn, summary, func, **fields):
    def go():
        try:
            out = func()
            CFG.audit('code:' + fn, session=SESSION, ok=True, **fields)
            return out
        except Exception as e:
            CFG.audit('code:' + fn, session=SESSION, ok=False, error=str(e)[:500], **fields)
            raise
    return _track(fn, summary, go)


def read(path, start_line=1, limit=None):
    p = CFG.check_read(path, _CUR['cwd'])

    def go():
        with safety.internal():
            return safety.read_text(p, start_line, limit)[0]
    return _audited('read', p, go, path=p)


def write(path, text):
    p = CFG.resolve(path, _CUR['cwd'])

    def go():
        CFG.check_write(p)
        with safety.internal():
            safety.write_text(p, text)
    return _audited('write', p, go, path=p, chars=len(text))


def str_replace(path, old, new, replace_all=False):
    '''Exact-text edit. Returns {'path', 'replacements', 'diff'}.'''
    p = CFG.resolve(path, _CUR['cwd'])

    def go():
        CFG.check_write(p)
        with safety.internal():
            return safety.str_replace(p, old, new, replace_all)
    return _audited('str_replace', p, go, path=p)


def multi_edit(path, edits):
    '''All-or-nothing edits. Returns {'path', 'edits', 'replacements', 'diff'}.'''
    p = CFG.resolve(path, _CUR['cwd'])

    def go():
        CFG.check_write(p)
        with safety.internal():
            return safety.multi_edit(p, edits)
    return _audited('multi_edit', p, go, path=p, n=len(edits or []))


def patch(text, dry_run=False):
    '''Atomic multi-file patch (*** Begin Patch ... *** End Patch). Returns {'files', 'diff'}.'''
    def check(p):
        return CFG.check_write(p)

    def go():
        with safety.internal():
            return safety.apply_patch(text, lambda p: CFG.resolve(p, _CUR['cwd']), check, dry_run=dry_run)
    return _audited('patch', f'{text.count(chr(10) + "*** ")} op(s)', go, dry_run=dry_run)


def glob(pattern, root=None):
    r = CFG.check_read(_cwd(root))
    return _audited('glob', pattern, lambda: safety.glob_files(pattern, r), pattern=pattern, root=r)


def grep(pattern, path=None, glob=None, ignore_case=False, max_results=200, literal=False):
    r = CFG.check_read(_cwd(path))

    def go():
        with safety.internal():
            return safety.grep(pattern, r, glob, ignore_case, max_results, literal=literal)
    return _audited('grep', pattern, go, pattern=pattern, path=r)


def ls(path=None):
    r = CFG.check_read(_cwd(path))
    return _audited('ls', r, lambda: safety.list_dir(r), path=r)


def exists(path):
    try:
        p = CFG.check_read(path, _CUR['cwd'])
    except SafetyError:
        return False
    return os.path.exists(p)


def result(value):
    json.dumps(value)
    _CUR['result'] = value
    _CUR['has_result'] = True


API = {f.__name__: f for f in (sh, start_job, job_status, wait_job, read_job_output, list_jobs, stop_job,
                               read, write, str_replace, multi_edit, patch, glob, grep, ls, exists, result)}
API.update(Run=Run, CommandError=CommandError, EditError=EditError, SafetyError=SafetyError)


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
_BLOCK_EXEC = ('subprocess.Popen', 'os.system', 'os.startfile', 'os.spawn', 'os.exec', 'os.posix_spawn',
               '_winapi.CreateProcess', 'os.fork')
_PATH_EVENTS = {'os.remove': (0,), 'os.rename': (0, 1), 'os.replace': (0, 1), 'os.rmdir': (0,),
                'os.mkdir': (0,), 'shutil.rmtree': (0,), 'os.truncate': (0,)}


def _guard_path(p, what):
    if isinstance(p, int) or p is None:
        return
    try:
        p = os.fsdecode(p)
    except TypeError:
        return
    if not CFG.is_allowed(CFG.resolve(p, _CUR['cwd'])):
        raise SafetyError(f'{what} blocked: {p} is outside the allowed roots and session temp dir')


def _system_read_prefixes():
    prefs = {os.path.realpath(p) for p in (
        sysconfig.get_path('stdlib'), sysconfig.get_path('purelib'),
        sysconfig.get_path('platlib'), sys.prefix, sys.base_prefix,
        '/usr/lib', '/usr/local/lib', '/lib', '/usr/share', '/etc/ssl', '/proc/self')
        if p}
    prefs.update(os.path.realpath(e) for e in sys.path if e)
    return sorted(prefs)


_SYSTEM_READ_PREFIXES = _system_read_prefixes()
_SYSTEM_READ_FILES = {'/dev/null', '/dev/random', '/dev/urandom', '/dev/zero'}


def _guard_read_path(p, what):
    if isinstance(p, int) or p is None or CFG.allow_read_anywhere:
        return
    try:
        p = os.fsdecode(p)
    except TypeError:
        return
    real = os.path.realpath(CFG.resolve(p, _CUR['cwd']))
    if CFG.is_allowed(real) or real in _SYSTEM_READ_FILES:
        return
    if any(real == pre or real.startswith(pre + os.sep) for pre in _SYSTEM_READ_PREFIXES):
        return
    raise SafetyError(f'{what} blocked: {p} is outside the allowed roots and system paths')


def _hook(event, args):
    if safety.is_internal():
        return
    if event.startswith('ctypes.dlopen') or event == 'ctypes.dlsym':
        raise SafetyError('ctypes native library loading is blocked in code mode; use sh() to run commands')
    if event in ('os.listdir', 'os.scandir'):
        _guard_read_path(args[0] if args else None, event)
        return
    if event == 'open':
        path, mode, flags = (list(args) + [None, None, None])[:3]
        if mode is not None:
            writing = any(c in str(mode) for c in 'wax+')
        else:
            writing = isinstance(flags, int) and bool(flags & _WRITE_FLAGS)
        if writing:
            _guard_path(path, f'open(mode={mode!r})')
        else:
            _guard_read_path(path, 'open(read)')
    elif event in _PATH_EVENTS:
        for i in _PATH_EVENTS[event]:
            if i < len(args):
                _guard_path(args[i], event)
    elif event.startswith(_BLOCK_EXEC):
        raise SafetyError(f'{event} is blocked in code mode; use sh() to run commands')


def _recv(f):
    hdr = f.read(4)
    if len(hdr) < 4:
        return None
    (n,) = struct.unpack('>I', hdr)
    return json.loads(f.read(n).decode('utf-8'))


def _send(f, obj):
    data = json.dumps(obj, default=str, ensure_ascii=False).encode('utf-8')
    f.write(struct.pack('>I', len(data)) + data)
    f.flush()


def _run(msg, ns):
    try:
        cwd = CFG.check_cwd(msg.get('cwd'))
    except SafetyError as e:
        return {'ok': False, 'stdout': '', 'stderr': '', 'result': None,
                'error': {'type': 'SafetyError', 'message': str(e), 'traceback': ''},
                'duration_ms': 0, 'calls': [], 'full_output_path': None}
    _CUR.update(cwd=cwd, run_id=msg.get('run_id'), calls=[],
                result=None, has_result=False,
                deadline=time.time() + msg['timeout_s'] if msg.get('timeout_s') else None)
    out, err = io.StringIO(), io.StringIO()
    old = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = out, err
    error = None
    t = time.perf_counter()
    try:
        exec(compile(msg.get('code', ''), '<code>', 'exec'), ns)
    except BaseException as e:  # noqa: BLE001
        lines = ''.join(traceback.format_exception(type(e), e, e.__traceback__)).splitlines()
        error = {'type': type(e).__name__, 'message': str(e), 'traceback': '\n'.join(lines[-30:])}
    finally:
        sys.stdout, sys.stderr = old
    dur = int((time.perf_counter() - t) * 1000)
    so, se = out.getvalue(), err.getvalue()
    full = None
    if len(so) > CFG.max_output or len(se) > CFG.max_output:
        full = CFG.save_log(f'code-{SESSION}', f'=== stdout ===\n{so}\n=== stderr ===\n{se}')
        so = CFG.clip(so, full) if len(so) > CFG.max_output else so
        se = CFG.clip(se, full) if len(se) > CFG.max_output else se
    res = _CUR['result'] if _CUR['has_result'] else None
    try:
        json.dumps(res)
    except (TypeError, ValueError):
        res = repr(res)
    return {'ok': error is None, 'stdout': so, 'stderr': se, 'result': res, 'error': error,
            'duration_ms': dur, 'calls': _CUR['calls'][:50], 'full_output_path': full}


def main():
    proto_in = os.fdopen(os.dup(0), 'rb')
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    proto_out = os.fdopen(os.dup(1), 'wb')
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 1)
    sys.stdout = open(os.devnull, 'w', encoding='utf-8')
    sys.stdin = io.StringIO('')
    ns = {'__name__': '__main__', '__builtins__': __builtins__, **API}
    sys.addaudithook(_hook)
    _send(proto_out, {'ready': True, 'pid': os.getpid()})
    while True:
        msg = _recv(proto_in)
        if msg is None or msg.get('op') == 'exit':
            break
        if msg.get('op') == 'run':
            try:
                reply = _run(msg, ns)
            except BaseException as e:  # noqa: BLE001
                reply = {'ok': False, 'error': {'type': type(e).__name__, 'message': str(e),
                                                'traceback': traceback.format_exc()[-4000:]}}
            _send(proto_out, reply)
        elif msg.get('op') == 'ping':
            _send(proto_out, {'pong': True})


if __name__ == '__main__':
    main()
