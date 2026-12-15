'''Code mode: long-lived Python worker sessions behind execute_code.

One worker process per session (see worker.py). Variables persist between
calls in a session. sh()/job helpers in the worker call back into this
process over a token-authenticated loopback bridge, so they share the job
table, deny list, audit log and cancellation registry with the MCP tools.
'''
from __future__ import annotations

import json
import os
import re
import secrets
import socketserver
import struct
import subprocess
import threading
import time
import uuid

from .jobs import cancel_run, run_command, run_or_background
from .procutil import DEFAULT_SHELL, ProcGuard, build_env, dec, kill_proc, popen


# ---- loopback bridge: workers call back into the server --------------------------

def _bridge_dispatch(app, method, p, run_id):
    tag = f'code:{method}'
    if method == 'sh' and p.get('background_on_timeout'):
        return run_or_background(app, p['command'], p.get('cwd'), p.get('timeout', 120),
                                 p.get('shell') or DEFAULT_SHELL, p.get('env'), tool=tag)
    if method == 'sh':
        return run_command(app, p['command'], p.get('cwd'), p.get('timeout', 120),
                           p.get('shell') or DEFAULT_SHELL, p.get('env'), run_id=run_id, tool=tag)
    if method == 'start_job':
        return app.jobs.start(p['command'], p.get('cwd'), p.get('name'),
                              p.get('shell') or DEFAULT_SHELL, p.get('env'),
                              p.get('max_runtime_s'), tool=tag)
    if method == 'job_status':
        return app.jobs.status(p['job_id'], p.get('tail_lines', 20))
    if method == 'wait_job':
        return app.jobs.wait(p['job_id'], p.get('wait_s', 30), p.get('tail_lines', 40))
    if method == 'read_job_output':
        return app.jobs.read_output(p['job_id'], p.get('offset', 0), p.get('max_bytes', 30000),
                                     p.get('from_end', False), p.get('grep'))
    if method == 'list_jobs':
        return app.jobs.list(p.get('include_finished', True))
    if method == 'stop_job':
        return app.jobs.stop(p['job_id'])
    raise ValueError(f'unknown bridge method {method!r}')


def cancel_request(app, req_id):
    '''notifications/cancelled: kill whatever that MCP request is running.'''
    with app.req_lock:
        t = app.req_procs.pop(req_id, None)
    if t is None:
        return
    if isinstance(t, tuple) and t and t[0] == 'run':
        cancel_run(app, t[1])
        try:
            t[2].kill()
        except Exception:  # noqa: BLE001
            pass
    else:
        kill_proc(t, getattr(t, '_flying_guard', None))
    app.cfg.audit('cancel', request_id=req_id)


class _BridgeHandler(socketserver.StreamRequestHandler):
    # app/sessions are bound on the server instance by Sessions.__init__.
    def handle(self):
        app, sessions = self.server.app, self.server.sessions
        try:
            req = json.loads(self.rfile.readline())
            tok = req.get('token')
            ok = isinstance(tok, str) and tok and any(
                secrets.compare_digest(tok, t) for t in list(sessions.tokens))
            if not ok:
                app.cfg.audit('bridge', ok=False, error='missing or invalid token')
                resp = {'ok': False, 'error': 'unauthorized: missing or invalid token'}
            else:
                try:
                    resp = {'ok': True, 'result': _bridge_dispatch(
                        app, req.get('method'), req.get('params') or {}, req.get('run_id'))}
                except Exception as e:  # noqa: BLE001
                    resp = {'ok': False, 'type': type(e).__name__, 'error': str(e)}
        except Exception as e:  # noqa: BLE001
            resp = {'ok': False, 'error': f'bad request: {e}'}
        try:
            self.wfile.write(json.dumps(resp, default=str).encode() + b'\n')
        except OSError:
            pass


class _Bridge(socketserver.ThreadingTCPServer):
    daemon_threads = True


# ---- workers ---------------------------------------------------------------------

WORKER_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'worker.py')


class Worker:
    def __init__(self, app, sessions, name, port):
        self.app = app
        self.name = name
        self.token = secrets.token_urlsafe(32)
        safe = re.sub(r'[^\w.-]', '_', name)
        self.tmp = os.path.abspath(os.path.join(app.cfg.log_dir, '..', 'sessions', safe))
        os.makedirs(self.tmp, exist_ok=True)
        cfg = app.cfg
        env = build_env(app.args.extra_path_list, {
            'FLYING_BRIDGE_PORT': port, 'QSM_BRIDGE_PORT': port, 'FLYING_SESSION': name,
            'QSM_SESSION': name, 'FLYING_SESSION_TMP': self.tmp, 'QSM_SESSION_TMP': self.tmp,
            'FLYING_ROOTS': os.pathsep.join(cfg.roots), 'QSM_ROOTS': os.pathsep.join(cfg.roots),
            'FLYING_ALLOW_READ_ANYWHERE': '1' if app.args.allow_read_anywhere else '0',
            'QSM_ALLOW_READ_ANYWHERE': '1' if app.args.allow_read_anywhere else '0',
            'FLYING_DEFAULT_CWD': cfg.default_cwd, 'QSM_DEFAULT_CWD': cfg.default_cwd,
            'FLYING_LOG_DIR': cfg.log_dir, 'QSM_LOG_DIR': cfg.log_dir,
            'FLYING_AUDIT_LOG': cfg.audit_log, 'QSM_AUDIT_LOG': cfg.audit_log,
            'FLYING_MAX_OUTPUT_CHARS': cfg.max_output, 'QSM_MAX_OUTPUT_CHARS': cfg.max_output,
            'PYTHONUNBUFFERED': '1', 'TEMP': self.tmp, 'TMP': self.tmp, 'TMPDIR': self.tmp})
        env['FLYING_BRIDGE_TOKEN'] = self.token
        env['QSM_BRIDGE_TOKEN'] = self.token
        sessions.tokens[self.token] = name
        self._sessions = sessions
        self.stderr_log = os.path.join(self.tmp, 'worker.stderr.log')
        self._errf = open(self.stderr_log, 'ab')
        try:
            self.proc = popen([app.args.code_python, '-u', WORKER_PATH],
                              cwd=cfg.default_cwd, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=self._errf)
        except BaseException:
            self._errf.close()
            sessions.tokens.pop(self.token, None)
            raise
        self.guard = ProcGuard(self.proc)
        self.busy = True
        self.last = time.time()

    def wait_ready(self):
        hello = self.recv(timeout=30)
        if not isinstance(hello, dict) or not hello.get('ready'):
            self.kill()
            raise RuntimeError('code worker failed to start' + self.stderr_tail())

    def stderr_tail(self, n=20):
        try:
            with open(self.stderr_log, 'rb') as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 16384))
                lines = dec(f.read()).splitlines()[-n:]
        except OSError:
            return ''
        return ('\n--- worker stderr (last %d lines) ---\n' % len(lines) + '\n'.join(lines)) if lines else ''

    @property
    def pid(self):
        return self.proc.pid

    def alive(self):
        return self.proc.poll() is None

    def send(self, obj):
        data = json.dumps(obj).encode('utf-8')
        self.proc.stdin.write(struct.pack('>I', len(data)) + data)
        self.proc.stdin.flush()

    def recv(self, timeout):
        box = {}

        def rd():
            try:
                hdr = self.proc.stdout.read(4)
                if len(hdr) == 4:
                    (n,) = struct.unpack('>I', hdr)
                    box['msg'] = json.loads(self.proc.stdout.read(n).decode('utf-8'))
            except Exception:  # noqa: BLE001
                pass

        t = threading.Thread(target=rd, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            return 'TIMEOUT'
        return box.get('msg')

    def kill(self):
        self._sessions.tokens.pop(self.token, None)
        if self.alive():
            kill_proc(self.proc, self.guard)
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        self.guard.close()
        try:
            self._errf.close()
        except OSError:
            pass


class Sessions:
    def __init__(self, app):
        self.app = app
        self.workers = {}
        self.tokens = {}
        self.reset_pending = set()
        self.lock = threading.Lock()
        self.bridge = _Bridge(('127.0.0.1', 0), _BridgeHandler)
        self.bridge.app = app
        self.bridge.sessions = self
        self.port = self.bridge.server_address[1]
        threading.Thread(target=self.bridge.serve_forever, daemon=True).start()
        threading.Thread(target=self._reaper, daemon=True).start()

    def _reaper(self):
        while True:
            time.sleep(15)
            with self.lock:
                for n, w in list(self.workers.items()):
                    if not w.busy and (time.time() - w.last > self.app.args.code_idle_ttl
                                       or not w.alive()):
                        w.kill()
                        self.workers.pop(n, None)

    def _acquire(self, name):
        with self.lock:
            w = self.workers.get(name)
            if w and w.busy:
                return None
            if w and not w.alive():
                self.workers.pop(name)
                self.reset_pending.add(name)
                w = None
            if w is None:
                if len(self.workers) >= self.app.args.max_sessions:
                    idle = [x for x in self.workers.values() if not x.busy]
                    if not idle:
                        raise RuntimeError(
                            f'max sessions ({self.app.args.max_sessions}) reached and all are busy')
                    old = min(idle, key=lambda x: x.last)
                    old.kill()
                    self.workers.pop(old.name, None)
                w = Worker(self.app, self, name, self.port)  # starts busy, name reserved
                self.workers[name] = w
                fresh = True
            else:
                fresh = False
            w.busy = True
        if fresh:
            try:
                w.wait_ready()  # up to 30 s, outside the lock
            except BaseException:
                with self.lock:
                    if self.workers.get(name) is w:
                        self.workers.pop(name)
                raise
        return w

    def execute(self, code, session='default', cwd=None, timeout_s=None):
        app, cfg = self.app, self.app.cfg
        session = session or 'default'
        timeout_s = max(1, min(int(timeout_s or app.args.code_timeout), app.args.max_timeout))
        cwd = cfg.check_cwd(cwd)
        w = self._acquire(session)
        if w is None:
            return {'ok': False, 'error': 'session busy', 'session': session}
        reset_flag = session in self.reset_pending
        self.reset_pending.discard(session)
        run_id = uuid.uuid4().hex
        req_id = getattr(app.current_req, 'id', None)
        if req_id is not None:
            with app.req_lock:
                app.req_procs[req_id] = ('run', run_id, w)
        t0 = time.perf_counter()
        cfg.audit('execute_code', session=session, cwd=cwd, code=code)
        try:
            w.send({'op': 'run', 'code': code, 'cwd': cwd, 'timeout_s': timeout_s, 'run_id': run_id})
            msg = w.recv(timeout=timeout_s + 1)
        except OSError:
            msg = None
        finally:
            if req_id is not None:
                with app.req_lock:
                    app.req_procs.pop(req_id, None)
        w.last = time.time()
        if not isinstance(msg, dict):
            timed_out = msg == 'TIMEOUT'
            tail = '' if timed_out else w.stderr_tail()
            cancel_run(app, run_id)
            w.kill()
            with self.lock:
                if self.workers.get(session) is w:
                    self.workers.pop(session)
                self.reset_pending.add(session)
            w.busy = False
            err = (f'script exceeded timeout of {timeout_s}s; worker killed, session will be reset'
                   if timed_out else 'worker process died; session will be reset' + tail)
            cfg.audit('execute_code', session=session, ok=False, timed_out=timed_out)
            return {'ok': False, 'stdout': '', 'stderr': '', 'result': None,
                    'error': {'type': 'TimeoutError' if timed_out else 'WorkerDied', 'message': err,
                              'traceback': ''},
                    'timed_out': timed_out, 'duration_ms': int((time.perf_counter() - t0) * 1000),
                    'session': session, 'session_reset': reset_flag, 'calls': [],
                    'full_output_path': None}
        w.busy = False
        return {'ok': bool(msg.get('ok')), 'stdout': msg.get('stdout', ''),
                'stderr': msg.get('stderr', ''), 'result': msg.get('result'),
                'error': msg.get('error'), 'timed_out': False,
                'duration_ms': msg.get('duration_ms', int((time.perf_counter() - t0) * 1000)),
                'session': session, 'session_reset': reset_flag, 'calls': msg.get('calls') or [],
                'full_output_path': msg.get('full_output_path')}

    def reset(self, session='default', all_=False):
        with self.lock:
            names = list(self.workers) if all_ else [session or 'default']
            done = []
            for n in names:
                w = self.workers.pop(n, None)
                if w:
                    w.kill()
                    done.append(n)
                self.reset_pending.discard(n)
        self.app.cfg.audit('reset_session', reset=done)
        return {'ok': True, 'reset': done}

    def info(self):
        return [{'name': w.name, 'pid': w.pid, 'busy': w.busy,
                 'idle_s': round(time.time() - w.last, 1)}
                for w in list(self.workers.values())]

    def shutdown(self):
        for w in list(self.workers.values()):
            w.kill()
        self.workers.clear()
        try:
            self.bridge.shutdown()
        except Exception:  # noqa: BLE001
            pass
