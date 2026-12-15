'''The one application context threaded through every layer.

Replaces the old module-level ARGS/CFG/JOBS/SESSIONS globals: transports,
tools, jobs and code mode all take the `App` and reach `app.args`, `app.cfg`,
`app.jobs`, `app.sessions` and the in-flight-request registries through it.
'''
from __future__ import annotations

import threading

from .jobs import JobManager


class App:
    def __init__(self, args, cfg):
        self.args = args
        self.cfg = cfg
        self.jobs = JobManager(self)
        self.sessions = None  # set by start_code_mode()
        self.oauth = None  # set by create_app when --oauth is enabled
        self.run_procs = {}   # code-mode run_id -> set of sh() Popens
        self.run_lock = threading.Lock()
        self.req_procs = {}   # MCP request id -> Popen or ('run', run_id, worker)
        self.req_lock = threading.Lock()
        self.current_req = threading.local()
        self._shutdown = threading.Event()

    def start_code_mode(self):
        if not self.args.no_code_mode:
            from .codemode import Sessions
            self.sessions = Sessions(self)

    def shutdown(self):
        if self._shutdown.is_set():
            return
        self._shutdown.set()
        try:
            if self.sessions:
                self.sessions.shutdown()
        finally:
            self.jobs.stop_all()
