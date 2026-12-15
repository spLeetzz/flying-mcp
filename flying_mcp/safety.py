'''Shared safety checks, audit log and file helpers for Flying MCP.

Imported by the server (tools + bridge) and worker.py (code-mode workers),
so both enforce the same allowed roots, deny list, edit rules and audit
format. Env names are FLYING_*; the old QSM_* spellings are read as aliases.
'''
from __future__ import annotations

import codecs
import contextlib
import datetime as _dt
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

IS_WIN = os.name == 'nt'
NO_WINDOW = 0x08000000 if IS_WIN else 0
DEFAULT_SKIPS = frozenset({'.git', 'node_modules', 'dist', '.venv'})

# Case-insensitive regexes. Extend with QSM_DENY_EXTRA (one regex per line).
DEFAULT_DENY = [
    r'\bshutdown(\.exe)?\b',
    r'\b(Restart|Stop)-Computer\b',
    r'\blogoff(\.exe)?\b',
    r'\bformat(\.com)?\s+[a-z]:',
    r'\b(Format-Volume|Clear-Disk|Initialize-Disk|Remove-Partition)\b',
    r'\bdiskpart\b',
    r'\bbcdedit\b',
    r'\bvssadmin\b.*\bdelete\b',
    r'\bwbadmin\b.*\bdelete\b',
    r'\bcipher(\.exe)?\s+/w',
    r'\breg(\.exe)?\s+delete\s+HK(LM|EY_LOCAL_MACHINE)\b',
    r'\brm\s+-[a-z]*r[a-z]*\s+(/|~|[a-z]:\\?)(\s|$)',
    r'\b(rd|rmdir)\b.*\s/s\b.*\s\W?[a-z]:\\?\W?(\s|$)',
    r'\b(del|erase)\b.*\s/s\b.*\s\W?[a-z]:\\\*?\W?(\s|$)',
    r'\bRemove-Item\b(?=.*-Recurse).*\s\W?[a-z]:\\?\*?\W?(\s|$)',
    # Linux (the remote-agent danger list; sudo is denied so a leaked token is
    # your user, not root -- remove these lines if you really need them).
    r'\b(reboot|poweroff|halt)\b',
    r'\b(sudo|doas)\b',
    r'\bsu\s+(-|root\b)',
    r'\bsystemctl\s+(reboot|poweroff|halt|isolate)\b',
    r'\binit\s+[06]\b',
    r'\bmkfs\b',
    r'\bdd\b[^|;]*\bof=/dev/',
    r'>\s*/dev/(sd|nvme|hd|mmcblk|xvd)[a-z0-9]*\b',
    r':\(\)\s*\{',
    r'\brm\s+-[a-z]*r[a-z]*\s+/\*',
    r'\brm\s+--no-preserve-root\b',
    r'\bfind\s+/(\s|$)',
    r'\bchmod\b.*\b777\s+/(\s|$)',
]

LINUX_SYSTEM_DIRS = ('/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/boot', '/sys', '/proc', '/dev')


class SafetyError(PermissionError):
    '''A path or command was blocked by the server's safety rules.'''


class EditError(ValueError):
    '''An exact-text edit could not be applied.'''


_tls = threading.local()


@contextlib.contextmanager
def internal():
    '''Mark helper-internal I/O so the worker's audit hook lets it through.'''
    prev = getattr(_tls, 'on', False)
    _tls.on = True
    try:
        yield
    finally:
        _tls.on = prev


def is_internal():
    return getattr(_tls, 'on', False)


def _split_env(name, sep=os.pathsep):
    v = os.environ.get(name, '')
    return [p.strip() for p in v.split(sep) if p.strip()]


def _env_any(*names, default=''):
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return default


def _state_home():
    new = Path.home() / '.flying-mcp'
    legacy = Path.home() / '.quick-shell-mcp'
    return legacy if legacy.exists() and not new.exists() else new


def _real(p):
    return os.path.realpath(os.path.abspath(os.path.expanduser(os.fspath(p))))


def _inside(path, root):
    p = os.path.normcase(path)
    r = os.path.normcase(root).rstrip('\\/')
    return p == r or p.startswith(r + os.sep)


class Config:
    def __init__(self, roots=None, default_cwd=None, log_dir=None, audit_log=None,
                 max_output=None, extra_deny=None, extra_write_dirs=None, allow_broad_root=False,
                 allow_read_anywhere=None):
        roots = roots or _split_env('FLYING_ROOTS') or _split_env('QSM_ROOTS')
        if not roots:
            raise SafetyError('no allowed roots: pass --root or set QSM_ROOTS')
        self.roots = [_real(r) for r in roots]
        if not allow_broad_root:
            sysroot = _real(os.environ.get('SystemRoot', r'C:\Windows')) if IS_WIN else None
            for r in self.roots:
                if os.path.dirname(r) == r or re.fullmatch(r'[A-Za-z]:[\\/]?', r):
                    raise SafetyError(f'refusing broad root {r} (drive root); pass --allow-broad-root to override')
                if sysroot and _inside(r, sysroot):
                    raise SafetyError(f'refusing root {r} under {sysroot}; pass --allow-broad-root to override')
                if not IS_WIN:
                    for d in LINUX_SYSTEM_DIRS:
                        if _inside(r, d):
                            raise SafetyError(f'refusing root {r} under system dir {d}; '
                                              'pass --allow-broad-root to override')
        self.default_cwd = _real(default_cwd or _env_any('FLYING_DEFAULT_CWD', 'QSM_DEFAULT_CWD') or self.roots[0])
        home = _state_home()
        self.log_dir = _real(log_dir or _env_any('FLYING_LOG_DIR', 'QSM_LOG_DIR') or home / 'logs')
        self.audit_log = _real(audit_log or _env_any('FLYING_AUDIT_LOG', 'QSM_AUDIT_LOG') or home / 'audit.jsonl')
        self.max_output = int(max_output or _env_any('FLYING_MAX_OUTPUT_CHARS', 'QSM_MAX_OUTPUT_CHARS') or 30000)
        pats = (list(DEFAULT_DENY) + list(extra_deny or []) + _split_env('FLYING_DENY_EXTRA', '\n')
                + _split_env('QSM_DENY_EXTRA', '\n'))
        self.deny = [re.compile(p, re.I) for p in pats]
        self.extra_write_dirs = [_real(d) for d in (extra_write_dirs or [])]
        if allow_read_anywhere is None:
            allow_read_anywhere = _env_any('FLYING_ALLOW_READ_ANYWHERE',
                                           'QSM_ALLOW_READ_ANYWHERE').strip().lower() in \
                ('1', 'true', 'yes', 'on')
        self.allow_read_anywhere = bool(allow_read_anywhere)
        self._lock = threading.Lock()
        with internal():
            os.makedirs(self.log_dir, exist_ok=True)
            os.makedirs(os.path.dirname(self.audit_log), exist_ok=True)

    # ---- paths -------------------------------------------------------------
    def resolve(self, path, cwd=None):
        p = os.path.expanduser(os.fspath(path))
        if not os.path.isabs(p):
            p = os.path.join(cwd or self.default_cwd, p)
        return os.path.abspath(p)

    def is_allowed(self, path, extra=()):
        rp = _real(path)
        roots = [*self.roots, *self.extra_write_dirs, *[_real(e) for e in extra]]
        return any(_inside(rp, r) for r in roots)

    def check_write(self, path, cwd=None, extra=()):
        p = self.resolve(path, cwd)
        if not self.is_allowed(p, extra):
            roots = '; '.join(self.roots)
            raise SafetyError(f'write blocked: {p} is outside the allowed roots ({roots})')
        return p

    def check_read(self, path, cwd=None, extra=()):
        '''Resolve a read target, enforcing root containment unless explicitly disabled.'''
        p = self.resolve(path, cwd)
        if self.allow_read_anywhere or self.is_allowed(p, extra):
            return p
        roots = '; '.join(self.roots)
        raise SafetyError(f'read blocked: {p} is outside the allowed roots ({roots})')

    def check_cwd(self, cwd=None):
        p = self.resolve(cwd) if cwd else self.default_cwd
        if not self.is_allowed(p):
            roots = '; '.join(self.roots)
            raise SafetyError(f'cwd blocked: {p} is outside the allowed roots ({roots})')
        if not os.path.isdir(p):
            raise SafetyError(f'cwd does not exist: {p}')
        return p

    def check_command(self, command):
        for rx in self.deny:
            if rx.search(command or ''):
                raise SafetyError(f'command blocked by deny list (matched {rx.pattern!r})')

    # ---- audit / output ----------------------------------------------------
    def audit(self, tool, **fields):
        rec = {'ts': _dt.datetime.now().astimezone().isoformat(timespec='milliseconds'),
               'pid': os.getpid(), 'tool': tool}
        for k, v in fields.items():
            if isinstance(v, str) and len(v) > 1000:
                v = v[:1000] + '...'
            rec[k] = v
        line = json.dumps(rec, default=str, ensure_ascii=False)
        with self._lock, internal():
            try:
                with open(self.audit_log, 'a', encoding='utf-8') as f:
                    f.write(line + '\n')
            except OSError:
                pass

    def save_log(self, label, text):
        stamp = time.strftime('%Y%m%d-%H%M%S')
        name = re.sub(r'[^\w.-]', '_', f'{label}-{stamp}-{uuid.uuid4().hex[:8]}.log')
        path = os.path.join(self.log_dir, name)
        with internal():
            with open(path, 'w', encoding='utf-8', errors='replace') as f:
                f.write(text)
        return path

    def clip(self, text, full_path):
        '''Keep the first 1/3 and last 2/3 of the limit, with a marker in between.'''
        lim = self.max_output
        if len(text) <= lim:
            return text
        head = lim // 3
        tail = lim - head
        omitted = len(text) - head - tail
        return (f'{text[:head]}\n...[truncated {omitted} chars; full output: {full_path}]...\n'
                f'{text[-tail:]}')

    def clip_and_save(self, text, label):
        if len(text) <= self.max_output:
            return text, None
        p = self.save_log(label, text)
        return self.clip(text, p), p


# ---- file locks ----------------------------------------------------------------
# One lock per file, shared by the server and every code-mode worker (lock files
# in the system temp dir). Re-entrant per thread, acquired in sorted order so
# multi-file patches cannot deadlock.
LOCK_DIR = os.path.join(tempfile.gettempdir(), 'flying-mcp-locks')
LOCK_TIMEOUT_S = 30
_held = threading.local()
_tlocks = {}
_tlocks_guard = threading.Lock()

if IS_WIN:
    import msvcrt

    def _os_lock(fh):
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)

    def _os_unlock(fh):
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _os_lock(fh):
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _os_unlock(fh):
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _lock_key(path):
    return hashlib.sha1(os.path.normcase(_real(path)).encode('utf-8', 'surrogatepass')).hexdigest()[:24]


@contextlib.contextmanager
def file_locks(paths, timeout=LOCK_TIMEOUT_S):
    """Hold an exclusive lock on every path (cross-thread and cross-process)."""
    held = getattr(_held, 'keys', None)
    if held is None:
        held = _held.keys = set()
    keys = sorted({_lock_key(p) for p in paths} - held)
    acquired = []
    deadline = time.time() + timeout
    try:
        with internal():
            os.makedirs(LOCK_DIR, exist_ok=True)
        for k in keys:
            with _tlocks_guard:
                tl = _tlocks.setdefault(k, threading.Lock())
            if not tl.acquire(timeout=max(0.01, deadline - time.time())):
                raise EditError(f'file is busy: another edit held its lock for over {timeout}s')
            try:
                with internal():
                    fh = open(os.path.join(LOCK_DIR, k + '.lock'), 'a+b')
                while True:
                    try:
                        _os_lock(fh)
                        break
                    except OSError:
                        if time.time() > deadline:
                            fh.close()
                            raise EditError(f'file is busy: another process held its lock for over {timeout}s')
                        time.sleep(0.02)
            except BaseException:
                tl.release()
                raise
            acquired.append((k, tl, fh))
            held.add(k)
        yield
    finally:
        for k, tl, fh in reversed(acquired):
            with contextlib.suppress(OSError):
                _os_unlock(fh)
            fh.close()
            held.discard(k)
            tl.release()


# ---- fuzzy-ish matching (each tier keeps offsets 1:1 with the real text) -----------
_LOOKALIKE = str.maketrans({
    '\u2018': "'", '\u2019': "'", '\u201a': "'", '\u201b': "'", '\u2032': "'",
    '\u201c': '"', '\u201d': '"', '\u201e': '"', '\u201f': '"', '\u2033': '"',
    '\u00a0': ' ', '\u2002': ' ', '\u2003': ' ', '\u2007': ' ', '\u2008': ' ', '\u2009': ' ',
    '\u200a': ' ', '\u202f': ' ', '\u205f': ' ', '\u3000': ' ',
    '\u2010': '-', '\u2011': '-', '\u2012': '-', '\u2013': '-', '\u2014': '-', '\u2212': '-',
})


def _occ(text, s):
    out, i = [], text.find(s)
    while i != -1 and s:
        out.append((i, i + len(s)))
        i = text.find(s, i + len(s))
    return out


def _line_occ(text, s):
    """Whole-line match ignoring trailing whitespace on each line."""
    want = s.split('\n')
    nl = len(want) > 1 and want[-1] == ''
    if nl:
        want = want[:-1]
    key = [w.rstrip() for w in want]
    if not any(key):
        return []
    lines = text.split('\n')
    starts, pos = [], 0
    for ln in lines:
        starts.append(pos)
        pos += len(ln) + 1
    out, i, k = [], 0, len(key)
    while i + k <= len(lines):
        if all(lines[i + j].rstrip() == key[j] for j in range(k)):
            end = starts[i + k - 1] + len(lines[i + k - 1]) + (1 if nl and i + k < len(lines) else 0)
            out.append((starts[i], end))
            i += k
        else:
            i += 1
    return out


def find_spans(text, old):
    """[(start, end)], tier. Tiers: exact, unicode (look-alike quotes/dashes/spaces), trailing_ws."""
    occ = _occ(text, old)
    if occ:
        return occ, 'exact'
    tn, on = text.translate(_LOOKALIKE), old.translate(_LOOKALIKE)
    occ = _occ(tn, on)
    if occ:
        return occ, 'unicode'
    occ = _line_occ(tn, on)
    if occ:
        return occ, 'trailing_ws'
    return [], None


# ---- "did you mean" for missing paths -------------------------------------------
def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _similar(names, want, n=5):
    w = want.lower()
    stem = os.path.splitext(w)[0] or w
    typos = 0 if len(stem) < 3 else 1 if len(stem) < 5 else 2
    ranked = []
    for name in names:
        low = name.lower()
        s = os.path.splitext(low)[0] or low
        if low == w:
            t = 0
        elif s == stem:
            t = 1
        elif len(w) >= 3 and len(low) >= 3 and (w in low or low in w):
            t = 2
        elif typos and abs(len(s) - len(stem)) <= typos and _lev(s, stem) <= typos:
            t = 3
        else:
            continue
        ranked.append((t, name.lower(), name))
    return [r[2] for r in sorted(ranked)[:n]]


def missing_hint(path):
    """Text naming the first missing folder and close matches for the missing name."""
    p = os.path.abspath(path)
    parent, child, missing_dir = os.path.dirname(p), os.path.basename(p), None
    with internal():
        while not os.path.isdir(parent):
            up = os.path.dirname(parent)
            if up == parent:
                return ''
            missing_dir, child, parent = parent, os.path.basename(parent), up
        try:
            names = os.listdir(parent)
        except OSError:
            return ''
    msg = ''
    if missing_dir:
        msg += f' Folder {missing_dir} does not exist (nearest existing folder: {parent}).'
    sug = [os.path.join(parent, s) for s in _similar(names, child)]
    if sug:
        msg += ' Did you mean: ' + ', '.join(sug) + '?'
    return msg


# ---- text files ----------------------------------------------------------------
def _decode(data):
    if data.startswith(codecs.BOM_UTF8):
        return data[3:].decode('utf-8', errors='replace'), 'utf-8-sig'
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode('utf-16', errors='replace'), 'utf-16'
    try:
        return data.decode('utf-8'), 'utf-8'
    except UnicodeDecodeError:
        return data.decode('cp1252', errors='replace'), 'cp1252'


def _decode_strict(data):
    '''Decode for editing: never lossy. Raises EditError on binary or undecodable data.'''
    if b'\0' in data[:8192] and not data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise EditError('binary file, refusing to edit')
    if data.startswith(codecs.BOM_UTF8):
        try:
            return data[3:].decode('utf-8'), 'utf-8-sig'
        except UnicodeDecodeError:
            raise EditError('unsupported encoding') from None
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            return data.decode('utf-16'), 'utf-16'
        except UnicodeDecodeError:
            raise EditError('unsupported encoding') from None
    for enc in ('utf-8', 'cp1252'):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            pass
    raise EditError('unsupported encoding')


def _encode(text, enc):
    try:
        if enc == 'utf-8-sig':
            return codecs.BOM_UTF8 + text.encode('utf-8')
        if enc == 'utf-16':
            return text.encode('utf-16')
        return text.encode(enc)
    except UnicodeEncodeError as e:
        ch = e.object[e.start:e.end]
        raise EditError(f'cannot encode {ch!r} (U+{ord(ch[0]):04X}) at position {e.start} in the file encoding '
                        f'{enc}') from None


def _eol_kind(text):
    crlf = text.count('\r\n')
    lf = text.count('\n') - crlf
    if crlf and lf:
        return 'mixed'
    return 'crlf' if crlf else 'lf'


def load_raw(path):
    '''For edits: (raw text, encoding, eol kind). Strict decoding.'''
    with open(path, 'rb') as f:
        data = f.read()
    text, enc = _decode_strict(data)
    return text, enc, _eol_kind(text)


def load_text(path):
    '''Return (text with \\n line endings, encoding, original eol).'''
    with open(path, 'rb') as f:
        data = f.read()
    text, enc = _decode(data)
    eol = '\r\n' if '\r\n' in text else '\n'
    return text.replace('\r\n', '\n'), enc, eol


def _replace_retry(tmp, path):
    for i in range(10):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:
            if i == 9:
                raise
            time.sleep(0.05 * (i + 1))


def _atomic_write_bytes(path, data):
    d = os.path.dirname(path) or '.'
    with internal():
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='.flying-', suffix='.tmp', dir=d)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            _replace_retry(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise


def read_text(path, start_line=1, limit=None):
    '''Return (selected lines joined by \\n, total line count).'''
    if not os.path.exists(path):
        raise FileNotFoundError(f'file not found: {path}.{missing_hint(path)}')
    if os.path.isdir(path):
        raise IsADirectoryError(f'{path} is a directory; list it instead')
    text, _, _ = load_text(path)
    lines = text.split('\n')
    s = max(int(start_line or 1), 1) - 1
    chunk = lines[s:s + int(limit)] if limit else lines[s:]
    return '\n'.join(chunk), len(lines)


def _prepare_write(path, text, crlf_in):
    """Encode LF text for path, keeping an existing file's encoding/BOM and line endings."""
    enc, eol = 'utf-8', ('\r\n' if crlf_in else '\n')
    if os.path.exists(path):
        _, enc, kind = load_raw(path)
        eol = '\r\n' if kind == 'crlf' else '\r\n' if (kind == 'mixed' and crlf_in) else '\n'
    return _encode(text.replace('\n', eol) if eol != '\n' else text, enc), enc, eol


def write_text(path, text):
    '''Atomic write. Keeps an existing file's encoding/BOM and line endings.'''
    crlf_in = '\r\n' in text
    text = text.replace('\r\n', '\n')
    with file_locks([path]):
        data, enc, eol = _prepare_write(path, text, crlf_in)
        _atomic_write_bytes(path, data)
    return {'path': path, 'bytes': len(data), 'encoding': enc,
            'eol': 'crlf' if eol == '\r\n' else 'lf'}


def _hints(text, old, n=3):
    lines = text.split('\n')
    k = max(len(old.split('\n')), 1)
    cands = []
    for i in range(min(max(len(lines) - k + 1, 1), 20000)):
        win = '\n'.join(lines[i:i + k])
        sm = difflib.SequenceMatcher(None, win, old, autojunk=False)
        if sm.real_quick_ratio() < 0.6 or sm.quick_ratio() < 0.6:
            continue
        r = sm.ratio()
        if r >= 0.6:
            cands.append((r, i + 1, win))
    cands.sort(key=lambda c: -c[0])
    msg = []
    squash = lambda s: re.sub(r'\s+', ' ', s).strip()
    if squash(old) and squash(old) in squash(text):
        msg.append('The text matches if whitespace/indentation is ignored; check spaces, tabs and line breaks.')
    for r, ln, win in cands[:n]:
        preview = win if len(win) <= 300 else win[:300] + '...'
        msg.append(f'Closest match at line {ln} (similarity {r:.2f}):\n{preview}')
    if not msg:
        msg.append('No similar text found (best similarity < 0.60). Re-read the file before editing.')
    return '\n' + '\n---\n'.join(msg)


def _apply(text, old, new, replace_all, path, idx=None, mixed=False):
    '''Apply one edit. text is normalized (LF) unless mixed, in which case it is raw.'''
    pre = f'edit #{idx}: ' if idx is not None else ''
    if old == '':
        raise EditError(pre + 'old text must not be empty')
    if not mixed:
        old = old.replace('\r\n', '\n')
        new = new.replace('\r\n', '\n')
        cands = [(old, new)]
    else:
        o_lf, n_lf = old.replace('\r\n', '\n'), new.replace('\r\n', '\n')

        def like(o):  # new text with the line endings of the matched old text
            return n_lf.replace('\n', '\r\n') if '\r\n' in o else n_lf
        cands = []
        for o in (old, o_lf.replace('\n', '\r\n'), o_lf):
            if o not in [c[0] for c in cands]:
                cands.append((o, like(o)))
    if old.replace('\r\n', '\n') == new.replace('\r\n', '\n'):
        raise EditError(pre + 'old and new text are identical')
    for o, n in cands:
        spans, tier = find_spans(text, o)
        if spans:
            if len(spans) > 1 and not replace_all:
                raise EditError(f'{pre}old text matches {len(spans)} times in {path}; '
                                'add more surrounding context or set replace_all=True')
            use = spans if replace_all else spans[:1]
            out, last = [], 0
            for a, b in use:
                out += [text[last:a], n]
                last = b
            out.append(text[last:])
            if tier != 'exact':
                _apply.last_tier = tier
            return ''.join(out), len(use)
    norm = text.replace('\r\n', '\n')
    n_lf = new.replace('\r\n', '\n')
    if n_lf.strip() and n_lf in norm:
        raise EditError(f'{pre}old text not found in {path}, but the new text is already there: '
                        'this edit was probably applied already. Re-read the file to confirm.')
    raise EditError(f'{pre}old text not found in {path}.{_hints(norm, old.replace(chr(13) + chr(10), chr(10)))}')


def _diff(path, before, after, limit=8000):
    d = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), path, path, n=3))
    if len(d) > limit:
        d = d[:limit] + '\n...[diff truncated]'
    return d


def _edit(path, fn):
    with file_locks([path]):
        if not os.path.isfile(path):
            raise EditError(f'file not found: {path}.{missing_hint(path)}')
        raw, enc, kind = load_raw(path)
        mixed = kind == 'mixed'
        text = raw if mixed else raw.replace('\r\n', '\n')
        _apply.last_tier = None
        out, info = fn(text, mixed)
        final = out if (mixed or kind == 'lf') else out.replace('\n', '\r\n')
        _atomic_write_bytes(path, _encode(final, enc))
    res = {'path': path, **info, 'diff': _diff(path, raw, final)}
    if _apply.last_tier:
        res['matched'] = _apply.last_tier
    return res


def str_replace(path, old, new, replace_all=False):
    def fn(text, mixed):
        out, n = _apply(text, old, new, replace_all, path, mixed=mixed)
        return out, {'replacements': n}
    return _edit(path, fn)


def multi_edit(path, edits):
    '''Apply edits in order, in memory; write only if all succeed.'''
    if not edits:
        raise EditError('edits must be a non-empty list')

    def fn(text, mixed):
        total = 0
        for i, e in enumerate(edits, 1):
            if not isinstance(e, dict) or 'old' not in e or 'new' not in e:
                raise EditError(f'edit #{i}: each edit needs "old" and "new"')
            text, n = _apply(text, e['old'], e['new'], bool(e.get('replace_all')), path, i, mixed=mixed)
            total += n
        return text, {'edits': len(edits), 'replacements': total}
    return _edit(path, fn)


# ---- multi-file patch -------------------------------------------------------------
PATCH_GRAMMAR = """*** Begin Patch
*** Add File: <path>        then every line prefixed with +
*** Delete File: <path>
*** Update File: <path>
*** Move to: <new path>     (optional, right after Update File)
@@ <optional context line, e.g. def foo():>
 context line (leading space)
-removed line
+added line
*** End of File             (optional: anchor the last hunk at the end)
*** End Patch"""


def parse_patch(text):
    lines = text.replace('\r\n', '\n').split('\n')
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines or lines[0].strip() != '*** Begin Patch':
        raise EditError('patch must start with "*** Begin Patch"')
    if lines[-1].strip() != '*** End Patch':
        raise EditError('patch must end with "*** End Patch"')
    ops, i, body = [], 1, lines[1:-1]
    i = 0
    while i < len(body):
        ln = body[i]
        if ln.startswith('*** Add File: '):
            path = ln[14:].strip()
            i += 1
            content = []
            while i < len(body) and not body[i].startswith('*** '):
                if not body[i].startswith('+'):
                    raise EditError(f'Add File {path}: every line must start with "+" (got {body[i][:60]!r})')
                content.append(body[i][1:])
                i += 1
            ops.append({'op': 'add', 'path': path, 'text': '\n'.join(content) + '\n'})
        elif ln.startswith('*** Delete File: '):
            ops.append({'op': 'delete', 'path': ln[17:].strip()})
            i += 1
        elif ln.startswith('*** Update File: '):
            path = ln[17:].strip()
            i += 1
            move = None
            if i < len(body) and body[i].startswith('*** Move to: '):
                move = body[i][13:].strip()
                i += 1
            hunks, cur = [], None
            while i < len(body) and not (body[i].startswith('*** ') and body[i] != '*** End of File'):
                ln = body[i]
                if ln.startswith('@@'):
                    cur = {'ctx': ln[2:].strip(), 'lines': [], 'eof': False}
                    hunks.append(cur)
                elif ln == '*** End of File':
                    if cur is None:
                        raise EditError(f'Update File {path}: "*** End of File" before any change')
                    cur['eof'] = True
                else:
                    if cur is None:
                        cur = {'ctx': '', 'lines': [], 'eof': False}
                        hunks.append(cur)
                    tag = ln[:1] if ln else ' '
                    if tag not in ' +-':
                        raise EditError(f'Update File {path}: change lines must start with " ", "+" or "-" '
                                        f'(got {ln[:60]!r})')
                    cur['lines'].append((tag, ln[1:]))
                i += 1
            hunks = [h for h in hunks if h['lines']]
            if not hunks and not move:
                raise EditError(f'Update File {path}: no changes')
            ops.append({'op': 'update', 'path': path, 'move': move, 'hunks': hunks})
        else:
            raise EditError(f'unexpected patch line {ln[:80]!r}; expected an "*** Add/Delete/Update File:" header')
    if not ops:
        raise EditError('patch has no file operations')
    return ops


def _seek(lines, pat, start, eof):
    """Index where pat (list of lines) matches lines at or after start; tries exact, rstrip, look-alike+strip."""
    if not pat:
        return len(lines) if eof else start
    keys = (lambda s: s, lambda s: s.rstrip(), lambda s: s.translate(_LOOKALIKE).strip())
    for key in keys:
        p = [key(x) for x in pat]
        rng = [len(lines) - len(pat)] if eof else range(start, len(lines) - len(pat) + 1)
        for i in rng:
            if i >= start and all(key(lines[i + j]) == p[j] for j in range(len(pat))):
                return i
    return -1


def _apply_hunks(path, text, hunks):
    lines = text.split('\n')
    trailing = bool(lines) and lines[-1] == ''
    if trailing:
        lines = lines[:-1]
    pos = 0
    for n, h in enumerate(hunks, 1):
        if h['ctx']:
            k = _seek(lines, [h['ctx']], pos, False)
            if k == -1:
                raise EditError(f'{path}: hunk {n}: context "@@ {h["ctx"][:80]}" not found')
            pos = k
        old = [s for t, s in h['lines'] if t in ' -']
        new = [s for t, s in h['lines'] if t in ' +']
        k = _seek(lines, old, pos, h['eof'])
        if k == -1:
            want = '\n'.join(old)
            raise EditError(f'{path}: hunk {n} did not match.{_hints(chr(10).join(lines), want)}')
        lines[k:k + len(old)] = new
        pos = k + len(new)
    return '\n'.join(lines) + ('\n' if trailing else '')


def _same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def apply_patch(patch_text, resolve, check_write, dry_run=False):
    """Apply a multi-file patch atomically: lock every file, compute all results in memory,
    then write; if any write fails, restore every file already touched."""
    ops = parse_patch(patch_text)
    for o in ops:
        o['abs'] = check_write(resolve(o['path']))
        if o.get('move'):
            o['move_abs'] = check_write(resolve(o['move']))
    paths = [o['abs'] for o in ops] + [o['move_abs'] for o in ops if o.get('move_abs')]
    with file_locks(paths):
        state = {}  # abs path (normcased) -> new LF text or None for delete
        orig = {}   # abs path -> original bytes or None if absent

        def cur(p):
            k = os.path.normcase(p)
            if k in state:
                if state[k] is None:
                    raise EditError(f'{p}: already deleted earlier in this patch')
                return state[k]
            if not os.path.isfile(p):
                raise EditError(f'file not found: {p}.{missing_hint(p)}')
            return load_raw(p)[0].replace('\r\n', '\n')

        targets = {}
        for o in ops:
            p, k = o['abs'], os.path.normcase(o['abs'])
            if o['op'] == 'add':
                if (k in state and state[k] is not None) or (k not in state and os.path.exists(p)):
                    raise EditError(f'Add File: {p} already exists; use Update File')
                state[k] = o['text']
                targets[k] = p
            elif o['op'] == 'delete':
                cur(p)
                state[k] = None
                targets[k] = p
            else:
                new = _apply_hunks(o['path'], cur(p), o['hunks']) if o['hunks'] else cur(p)
                mp = o.get('move_abs')
                if mp and os.path.normcase(mp) != k:
                    mk = os.path.normcase(mp)
                    if (mk in state and state[mk] is not None) or (mk not in state and os.path.exists(mp)):
                        raise EditError(f'Move to: {mp} already exists')
                    state[k], state[mk] = None, new
                    targets[k], targets[mk] = p, mp
                elif mp and mp != p:  # case-only rename (same file on Windows/macOS)
                    o['recase'] = True
                    state[k] = new
                    targets[k] = p
                else:
                    state[k] = new
                    targets[k] = p
        files, diffs = [], []
        for k, p in targets.items():
            before = cur_before = None
            if os.path.isfile(p):
                with open(p, 'rb') as f:
                    orig[k] = f.read()
                cur_before = load_raw(p)[0].replace('\r\n', '\n')
            else:
                orig[k] = None
            after = state[k]
            act = 'delete' if after is None else 'add' if orig[k] is None else 'update'
            files.append({'path': p, 'action': act})
            diffs.append(_diff(p, cur_before or '', after or '', limit=4000))
        if dry_run:
            return {'files': files, 'diff': ''.join(diffs)[:16000], 'dry_run': True}
        done = []
        try:
            for k, p in targets.items():
                after = state[k]
                if after is None:
                    with internal():
                        os.remove(p)
                else:
                    data = _prepare_write(p, after, False)[0] if orig[k] is not None else _encode(after, 'utf-8')
                    _atomic_write_bytes(p, data)
                done.append(k)
            for o in ops:
                if o.get('recase'):
                    with internal():
                        tmp = o['abs'] + '.flying-recase'
                        os.replace(o['abs'], tmp)
                        os.replace(tmp, o['move_abs'])
                    for f in files:
                        if f['path'] == o['abs']:
                            f['path'], f['action'] = o['move_abs'], 'rename'
        except BaseException as e:
            failed = []
            for k in done:
                p = targets[k]
                try:
                    if orig[k] is None:
                        with internal():
                            os.remove(p)
                    else:
                        _atomic_write_bytes(p, orig[k])
                except OSError:
                    failed.append(p)
            msg = f'patch write failed ({type(e).__name__}: {e}); rolled back {len(done) - len(failed)} file(s)'
            if failed:
                msg += f'; could NOT restore: {failed}'
            raise EditError(msg) from None
    return {'files': files, 'diff': ''.join(diffs)[:16000]}


# ---- search --------------------------------------------------------------------
def _glob_body(pat):
    pat = pat.replace('\\', '/')
    out = []
    i = 0
    while i < len(pat):
        if pat.startswith('**/', i):
            out.append('(?:.*/)?')
            i += 3
            continue
        if pat.startswith('**', i):
            out.append('.*')
            i += 2
            continue
        c = pat[i]
        if c == '*':
            out.append('[^/]*')
        elif c == '?':
            out.append('[^/]')
        elif c == '{' and pat.find('}', i) > i:
            j = pat.find('}', i)
            out.append('(?:' + '|'.join(_glob_body(a) for a in pat[i + 1:j].split(',')) + ')')
            i = j + 1
            continue
        else:
            out.append(re.escape(c))
        i += 1
    return ''.join(out)


def _glob_re(pat):
    return re.compile('^' + _glob_body(pat) + '$', re.I if IS_WIN else 0)


def glob_files(pattern, root, skips=DEFAULT_SKIPS, limit=5000):
    pat = pattern.replace('\\', '/')
    if os.path.isabs(pattern) or re.match(r'^[A-Za-z]:/', pat):
        segs = pat.split('/')
        k = next((i for i, s in enumerate(segs) if any(c in s for c in '*?[{')), len(segs))
        root = '/'.join(segs[:k]) or '/'
        if re.fullmatch(r'[A-Za-z]:', root):
            root += '/'
        pat = '/'.join(segs[k:]) or '*'
    rx = _glob_re(pat)
    max_depth = None if '**' in pat else pat.count('/')
    root = os.path.abspath(root)
    out = []
    for dp, dns, fns in os.walk(root):
        rel = os.path.relpath(dp, root)
        depth = 0 if rel == '.' else rel.count(os.sep) + 1
        prefix = '' if rel == '.' else rel.replace(os.sep, '/') + '/'
        dns[:] = [d for d in dns if d not in skips]
        for name in fns + dns:
            if rx.match(prefix + name):
                out.append(os.path.join(dp, name))
                if len(out) >= limit:
                    return sorted(out)
        if max_depth is not None and depth >= max_depth:
            dns[:] = []
    return sorted(out)


def _walk_files(root, skips):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in skips]
        for f in fns:
            yield os.path.join(dp, f)


def _grep_rg(rg, pattern, root, file_glob, ignore_case, max_results, skips, literal=False):
    args = [rg, '--json', '--max-columns', '400']
    if literal:
        args.append('-F')
    if ignore_case:
        args.append('-i')
    if file_glob:
        args += ['-g', file_glob]
    for s in skips:
        args += ['-g', f'!{s}']
    args += ['-e', pattern, '--', root]
    out = []
    with internal():
        kw = {'start_new_session': True} if not IS_WIN else {'creationflags': NO_WINDOW}
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL, **kw)
    try:
        for raw in p.stdout:
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            if ev.get('type') != 'match':
                continue
            d = ev['data']
            line = (d.get('lines', {}).get('text') or '').rstrip('\r\n')
            out.append((d.get('path', {}).get('text') or '', d.get('line_number'), line[:400]))
            if len(out) >= max_results:
                break
    finally:
        with contextlib.suppress(OSError):
            p.kill()
        p.wait()
    return out


def _grep_py(pattern, root, file_glob, ignore_case, max_results, skips, literal=False):
    rx = re.compile(re.escape(pattern) if literal else pattern, re.I if ignore_case else 0)
    gx = _glob_re(file_glob) if file_glob else None
    is_file = os.path.isfile(root)
    files = [root] if is_file else _walk_files(root, skips)
    out = []
    for fp in files:
        if gx and not is_file:
            rel = os.path.relpath(fp, root).replace(os.sep, '/')
            if not (gx.match(os.path.basename(fp)) or gx.match(rel)):
                continue
        try:
            if os.path.getsize(fp) > 10_000_000:
                continue
            with open(fp, 'rb') as f:
                data = f.read()
        except OSError:
            continue
        if b'\0' in data[:8192]:
            continue
        text, _ = _decode(data)
        for i, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                out.append((fp, i, line[:400]))
                if len(out) >= max_results:
                    return out
    return out


def grep_engine():
    '''"rg" (respects .gitignore, Rust regex syntax) or "python" (re syntax, ignores .gitignore).'''
    return 'rg' if shutil.which('rg') else 'python'


def grep(pattern, root, file_glob=None, ignore_case=False, max_results=200, skips=DEFAULT_SKIPS, literal=False):
    '''Return [(path, line_number, line)]. Uses rg when on PATH, else pure Python.
    literal=True matches pattern as exact text. Fetches one extra hit so callers can tell it was cut off.'''
    max_results = max(1, int(max_results))
    if not os.path.exists(root):
        raise FileNotFoundError(f'path not found: {root}.{missing_hint(root)}')
    rg = shutil.which('rg')
    if rg:
        return _grep_rg(rg, pattern, root, file_glob, ignore_case, max_results, skips, literal)
    return _grep_py(pattern, root, file_glob, ignore_case, max_results, skips, literal)


def list_dir(path):
    out = []
    with os.scandir(path) as it:
        for e in it:
            try:
                st = e.stat(follow_symlinks=False)
                typ = 'link' if e.is_symlink() else 'dir' if e.is_dir() else 'file'
                out.append({'name': e.name, 'type': typ,
                            'size': st.st_size if typ == 'file' else None,
                            'mtime': _dt.datetime.fromtimestamp(st.st_mtime).isoformat(timespec='seconds')})
            except OSError:
                out.append({'name': e.name, 'type': 'unknown', 'size': None, 'mtime': None})
    out.sort(key=lambda d: (d['type'] != 'dir', d['name'].lower()))
    return out
