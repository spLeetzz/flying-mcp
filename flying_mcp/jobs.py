'''Foreground commands and background jobs.

run_command() blocks up to a timeout (optionally backgrounding past it);
start_job() returns a job_id whose output lands in a per-job log file that
job_status / wait_job / read_job_output page through. Every child runs in
its own process group / Windows Job Object (see procutil) so timeouts and
stop_job kill the whole tree.
'''
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import uuid

from .procutil import (DEFAULT_SHELL, ProcGuard, build_argv, build_env, clean_stderr, dec,
                       kill_proc, popen, read_tail_bytes, remove_quietly, strip_ansi, utf8_safe_end)
from .safety import SafetyError


def run_command(app, command, cwd=None, timeout=120, shell=DEFAULT_SHELL, env=None,
                run_id=None, tool='run_command', req_id=None):
    cfg = app.cfg
    try:
        cfg.check_command(command)
    except SafetyError as e:
        cfg.audit(tool, command=command, ok=False, error=str(e))
        raise
    cwd = cfg.check_cwd(cwd)
    timeout = max(1, min(int(timeout or 120), app.args.max_timeout))
    t0 = time.perf_counter()
    argv, tmp_script = build_argv(command, shell, cfg.log_dir,
                                  sandbox_roots=cfg.roots if getattr(app.args, 'sandbox_shell', False) else None,
                                  sandbox_cwd=cwd)
    try:
        p = popen(argv, cwd=cwd, env=build_env(app.args.extra_path_list, env),
                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except BaseException:
        remove_quietly(tmp_script)
        raise
    guard = ProcGuard(p)
    p._flying_guard = guard
    if run_id:
        with app.run_lock:
            app.run_procs.setdefault(run_id, set()).add(p)
    if req_id is not None:
        with app.req_lock:
            app.req_procs[req_id] = p
    timed_out = False
    pipes_closed = False
    out = err = b''
    try:
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_proc(p, guard)
            try:
                out, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pipes_closed = True
                for s in (p.stdout, p.stderr):
                    try:
                        s.close()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
                out, err = out or b'', err or b''
    finally:
        if run_id:
            with app.run_lock:
                app.run_procs.get(run_id, set()).discard(p)
        if req_id is not None:
            with app.req_lock:
                app.req_procs.pop(req_id, None)
        guard.close()
        remove_quietly(tmp_script)
    so, se = strip_ansi(dec(out)), strip_ansi(clean_stderr(dec(err)))
    if pipes_closed:
        se += '\n[flying-mcp] output pipes closed after kill'
    full = None
    if len(so) > cfg.max_output or len(se) > cfg.max_output:
        full = cfg.save_log('cmd', f'$ {command}\n=== stdout ===\n{so}\n=== stderr ===\n{se}')
        so = cfg.clip(so, full) if len(so) > cfg.max_output else so
        se = cfg.clip(se, full) if len(se) > cfg.max_output else se
    res = {'command': command, 'ok': p.returncode == 0 and not timed_out, 'exit_code': p.returncode,
           'stdout': so, 'stderr': se, 'timed_out': timed_out,
           'duration_ms': int((time.perf_counter() - t0) * 1000), 'cwd': cwd, 'full_output_path': full}
    cfg.audit(tool, command=command, cwd=cwd, exit_code=p.returncode, timed_out=timed_out,
              ms=res['duration_ms'])
    return {k: v for k, v in res.items() if v is not None and v != ''}


def cancel_run(app, run_id):
    with app.run_lock:
        procs = list(app.run_procs.pop(run_id, ()))
    for p in procs:
        kill_proc(p, getattr(p, '_flying_guard', None))


class Job:
    def __init__(self, app, command, cwd, name, shell, env, max_runtime_s):
        self.app = app
        self.id = 'job_' + uuid.uuid4().hex[:8]
        self.command, self.cwd, self.name = command, cwd, name or self.id
        self.log_path = os.path.join(app.cfg.log_dir, f'{self.id}.log')
        self.started = time.time()
        self.ended = None
        self.stopped = False
        self.timed_out = False
        self.orphaned = False
        self.max_runtime_s = max_runtime_s
        self.guard = None
        self._exit = None
        self._pid = None
        if command is None:  # placeholder for orphaned jobs loaded from jobs.json
            self.proc = None
            return
        argv, self._tmp_script = build_argv(
            command, shell, app.cfg.log_dir,
            sandbox_roots=app.cfg.roots if getattr(app.args, 'sandbox_shell', False) else None,
            sandbox_cwd=cwd)
        self._f = open(self.log_path, 'wb')
        try:
            self.proc = popen(argv, cwd=cwd, env=build_env(app.args.extra_path_list, env),
                              stdin=subprocess.DEVNULL, stdout=self._f, stderr=subprocess.STDOUT)
        except BaseException:
            self._f.close()
            remove_quietly(self._tmp_script)
            raise
        self._pid = self.proc.pid
        self.guard = ProcGuard(self.proc)
        threading.Thread(target=self._watch, daemon=True).start()

    @classmethod
    def orphan(cls, app, d):
        j = cls(app, None, d.get('cwd'), d.get('name'), None, None, None)
        j.id = d.get('job_id', j.id)
        j.command = d.get('command')
        j.name = d.get('name') or j.id
        j.log_path = d.get('log_path') or j.log_path
        j.started = d.get('started_ts') or time.time()
        j.ended = d.get('ended_ts') or j.started
        j._exit = d.get('exit_code')
        j._pid = d.get('pid')
        j.orphaned = True
        return j

    def _watch(self):
        try:
            self.proc.wait(timeout=self.max_runtime_s)
        except subprocess.TimeoutExpired:
            self.timed_out = True
            kill_proc(self.proc, self.guard)
            self.proc.wait()
        self.ended = time.time()
        self._exit = self.proc.returncode
        self._f.close()
        if self.guard:
            self.guard.close()
        remove_quietly(self._tmp_script)
        self.app.jobs.persist()

    @property
    def running(self):
        return self.ended is None

    @property
    def state(self):
        if self.orphaned:
            return 'orphaned'
        if self.running:
            return 'running'
        if self.timed_out:
            return 'timed_out'
        if self.stopped:
            return 'killed'
        return 'exited'

    def summary(self):
        return {'job_id': self.id, 'name': self.name, 'command': self.command, 'cwd': self.cwd,
                'pid': self._pid, 'log_path': self.log_path, 'started_ts': self.started,
                'ended_ts': self.ended, 'exit_code': self._exit, 'state': self.state}

    def info(self, tail_lines=0):
        d = {'job_id': self.id, 'name': self.name, 'command': self.command, 'cwd': self.cwd,
             'pid': self._pid, 'running': self.running, 'state': self.state,
             'exit_code': None if self.running else self._exit,
             'stopped': self.stopped or self.timed_out,
             'started': time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(self.started)),
             'elapsed_s': round((self.ended or time.time()) - self.started, 1), 'log_path': self.log_path}
        if tail_lines:
            d['tail'] = '\n'.join(read_tail_bytes(self.log_path).splitlines()[-int(tail_lines):])[-self.app.cfg.max_output:]
        return d


class JobManager:
    def __init__(self, app):
        self.app = app
        self.jobs = {}
        self.lock = threading.Lock()
        self._plock = threading.Lock()

    def get(self, job_id):
        j = self.jobs.get(job_id)
        if not j:
            raise KeyError(f'unknown job_id {job_id!r}')
        return j

    def _jobs_file(self):
        return os.path.join(self.app.cfg.log_dir, 'jobs.json')

    def persist(self):
        with self._plock:
            data = [j.summary() for j in list(self.jobs.values())][-200:]
            tmp = self._jobs_file() + '.tmp'
            try:
                with open(tmp, 'w', encoding='utf-8') as f:
                    json.dump(data, f)
                os.replace(tmp, self._jobs_file())
            except OSError:
                pass

    def load_orphans(self):
        try:
            with open(self._jobs_file(), encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            return
        for d in data if isinstance(data, list) else []:
            if isinstance(d, dict) and d.get('job_id') and d['job_id'] not in self.jobs:
                if os.path.exists(d.get('log_path') or ''):
                    self.jobs[d['job_id']] = Job.orphan(self.app, d)

    def running_count(self):
        return sum(1 for j in list(self.jobs.values()) if j.running)

    def start(self, command, cwd=None, name=None, shell=DEFAULT_SHELL, env=None,
              max_runtime_s=None, tool='start_job'):
        cfg = self.app.cfg
        try:
            cfg.check_command(command)
        except SafetyError as e:
            cfg.audit(tool, command=command, ok=False, error=str(e))
            raise
        cwd = cfg.check_cwd(cwd)
        with self.lock:
            if self.running_count() >= self.app.args.max_jobs:
                raise RuntimeError(f'max running jobs ({self.app.args.max_jobs}) reached; stop one first')
            j = Job(self.app, command, cwd, name, shell, env, max_runtime_s)
            self.jobs[j.id] = j
        cfg.audit(tool, command=command, cwd=cwd, job_id=j.id)
        self.persist()
        return {'job_id': j.id, 'pid': j._pid, 'log_path': j.log_path}

    def status(self, job_id, tail_lines=20):
        return self.get(job_id).info(tail_lines)

    def wait(self, job_id, wait_s=30, tail_lines=40, cap=None):
        j = self.get(job_id)
        t0 = time.time()
        lim = self.app.args.max_timeout if cap is None else min(cap, self.app.args.max_timeout)
        deadline = t0 + max(0.0, min(float(wait_s), lim))
        while j.running and time.time() < deadline:
            time.sleep(0.1)
        d = j.info(tail_lines)
        d['waited_s'] = round(time.time() - t0, 1)
        return d

    def read_output(self, job_id, offset=0, max_bytes=30000, from_end=False, grep=None):
        j = self.get(job_id)
        mb = max(1, int(max_bytes))
        if grep:
            rx = re.compile(grep, re.I)
            try:
                with open(j.log_path, 'rb') as f:
                    text = strip_ansi(dec(f.read()))
            except OSError:
                text = ''
            lines = [f'{i}: {ln}' for i, ln in enumerate(text.splitlines(), 1) if rx.search(ln)]
            return {'job_id': job_id, 'matches': len(lines), 'text': '\n'.join(lines)[-mb:],
                    'running': j.running}
        try:
            with open(j.log_path, 'rb') as f:
                f.seek(0, 2)
                total = f.tell()
                start = max(0, total - mb) if from_end else min(max(0, int(offset or 0)), total)
                f.seek(start)
                data = f.read(mb)
        except OSError:
            total, start, data = 0, 0, b''
        if from_end:  # skip leading continuation bytes
            k = 0
            while k < len(data) and k < 3 and (data[k] & 0xC0) == 0x80:
                k += 1
            data, start = data[k:], start + k
        keep = utf8_safe_end(data)
        if keep == 0 and data and len(data) >= 4:
            keep = len(data)
        data = data[:keep]
        nxt = start + len(data)
        return {'job_id': job_id, 'offset': start, 'next_offset': nxt, 'total': total,
                'eof': nxt >= total, 'text': strip_ansi(dec(data)), 'running': j.running,
                'state': j.state}

    def list(self, include_finished=True):
        return [j.info() for j in list(self.jobs.values()) if include_finished or j.running]

    def stop(self, job_id):
        j = self.get(job_id)
        if j.orphaned:
            raise RuntimeError(f'job {job_id} is orphaned (from a previous server run) and cannot be stopped')
        if j.running:
            j.stopped = True
            kill_proc(j.proc, j.guard)
            for _ in range(50):
                if not j.running:
                    break
                time.sleep(0.1)
        self.app.cfg.audit('stop_job', job_id=job_id)
        return j.info(10)

    def stop_all(self):
        for j in list(self.jobs.values()):
            if j.running and not j.orphaned:
                kill_proc(j.proc, j.guard)


def run_or_background(app, command, cwd=None, timeout=120, shell=DEFAULT_SHELL, env=None,
                      tool='run_command'):
    '''Run as a job and wait up to timeout; if it outlives it, keep it running
    as a background job and return its job_id instead of killing it.'''
    timeout = max(1, min(int(timeout or 120), app.args.max_timeout))
    j = app.jobs.start(command, cwd, None, shell, env, None, tool=tool)
    w = app.jobs.wait(j['job_id'], timeout, 0)
    if w['running']:
        return {'command': command, 'ok': True, 'backgrounded': True, 'job_id': j['job_id'],
                'pid': j['pid'], 'log_path': j['log_path'], 'elapsed_s': w['elapsed_s'],
                'note': f'still running after {timeout}s, moved to the background; poll with '
                        'job_status / wait_job or stop with stop_job'}
    text = strip_ansi(dec(open(j['log_path'], 'rb').read()))
    full = None
    if len(text) > app.cfg.max_output:
        full = j['log_path']
        text = app.cfg.clip(text, full)
    res = {'command': command, 'ok': w['exit_code'] == 0, 'exit_code': w['exit_code'],
           'stdout': text, 'timed_out': False, 'duration_ms': int(w['elapsed_s'] * 1000),
           'cwd': w['cwd'], 'job_id': j['job_id'], 'full_output_path': full}
    return {k: v for k, v in res.items() if v is not None and v != ''}


def cleanup_old_logs(cfg, days=7):
    cutoff = time.time() - days * 86400
    try:
        names = os.listdir(cfg.log_dir)
    except OSError:
        return
    for n in names:
        if re.match(r'^(job_|cmd-|code-).*\.(log|ps1)$', n):
            p = os.path.join(cfg.log_dir, n)
            try:
                if os.path.getmtime(p) < cutoff:
                    os.remove(p)
            except OSError:
                pass
