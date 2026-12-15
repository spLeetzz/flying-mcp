"""Agent-visible tool schemas: builders, shared parameter schemas, and per-tool metadata.

Kept separate from tools.py (implementations) so the surface an agent sees —
input schemas with descriptions, titles, annotations, output schemas — can be
read and audited on its own. tools.py builds its TOOLS registry from these.
"""
from __future__ import annotations

import os
import sys

from .procutil import DEFAULT_SHELL

def P(typ, description, **kw):
    d = {'type': typ, 'description': description}
    d.update(kw)
    return d


STR = 'string'


def S(req=(), **props):
    d = {'type': 'object', 'properties': props, 'additionalProperties': False}
    if req:
        d['required'] = list(req)
    return d


ENV = {'type': 'object', 'additionalProperties': {'type': 'string'},
       'description': 'Extra environment variables for the child process (string values only)'}
SHELL = {'type': 'string', 'enum': ['powershell', 'pwsh', 'cmd', 'bash', 'sh'],
         'default': DEFAULT_SHELL,
         'description': 'Shell to run the command in (default: platform native shell). '
                        'powershell/pwsh/cmd are Windows-only; bash/sh are posix-only.'}

_OS = 'Windows' if os.name == 'nt' else 'Linux' if sys.platform.startswith('linux') else sys.platform


def _ann(read=False, idem=False, destr=False, world=False):
    return {'readOnlyHint': read, 'idempotentHint': idem,
            'destructiveHint': destr, 'openWorldHint': world}


def _obj(**props):
    return {'type': 'object', 'properties': props, 'additionalProperties': True}


_STRS = {'type': 'string'}
_INT = {'type': 'integer'}
_BOOL = {'type': 'boolean'}

META = {
    'run_command': ('Run Command', _ann(idem=False, destr=True, world=True),
                    _obj(ok=_BOOL, command=_STRS, exit_code=_INT, stdout=_STRS, stderr=_STRS,
                         timed_out=_BOOL, duration_ms=_INT, cwd=_STRS, job_id=_STRS,
                         backgrounded=_BOOL, full_output_path=_STRS, error=_STRS)),
    'start_job': ('Start Job', _ann(destr=True, world=True),
                  _obj(job_id=_STRS, pid=_INT, log_path=_STRS, error=_STRS)),
    'job_status': ('Job Status', _ann(read=True, idem=True),
                   _obj(job_id=_STRS, name=_STRS, state=_STRS, running=_BOOL, exit_code=_INT,
                        elapsed_s={'type': 'number'}, log_path=_STRS, tail=_STRS, error=_STRS)),
    'wait_job': ('Wait Job', _ann(read=True, idem=True),
                 _obj(job_id=_STRS, state=_STRS, running=_BOOL, exit_code=_INT, tail=_STRS,
                      waited_s={'type': 'number'}, error=_STRS)),
    'read_job_output': ('Read Job Output', _ann(read=True, idem=True),
                        _obj(job_id=_STRS, text=_STRS, matches=_INT, offset=_INT, next_offset=_INT,
                             total=_INT, eof=_BOOL, running=_BOOL, state=_STRS, error=_STRS)),
    'list_jobs': ('List Jobs', _ann(read=True, idem=True),
                  _obj(jobs={'type': 'array', 'items': {'type': 'object'}}, error=_STRS)),
    'stop_job': ('Stop Job', _ann(destr=True),
                 _obj(job_id=_STRS, state=_STRS, running=_BOOL, error=_STRS)),
    'read_file': ('Read File', _ann(read=True, idem=True),
                  _obj(path=_STRS, type=_STRS, text=_STRS, offset=_INT, start_line=_INT,
                       total_lines=_INT, total_entries=_INT, truncated=_BOOL, next_offset=_INT,
                       entries={'type': 'array', 'items': {'type': 'object'}}, error=_STRS)),
    'list_directory': ('List Directory', _ann(read=True, idem=True),
                       _obj(path=_STRS, type=_STRS, offset=_INT, total_entries=_INT,
                            truncated=_BOOL, next_offset=_INT,
                            entries={'type': 'array', 'items': {'type': 'object'}}, error=_STRS)),
    'write_file': ('Write File', _ann(idem=True, destr=True),
                   _obj(ok=_BOOL, created=_BOOL, path=_STRS, bytes=_INT, encoding=_STRS,
                        eol=_STRS, error=_STRS)),
    'edit_file': ('Edit File', _ann(destr=True),
                  _obj(ok=_BOOL, path=_STRS, replacements=_INT, edits=_INT, diff=_STRS,
                       matched=_STRS, error=_STRS)),
    'search_files': ('Search Files', _ann(read=True, idem=True),
                     _obj(matches={'type': 'array', 'items': {'type': 'object'}},
                          files={'type': 'array', 'items': _STRS}, count=_INT,
                          truncated=_BOOL, engine=_STRS, error=_STRS)),
    'apply_patch': ('Apply Patch', _ann(destr=True),
                    _obj(ok=_BOOL, files={'type': 'array', 'items': {'type': 'object'}},
                         diff=_STRS, dry_run=_BOOL, error=_STRS)),
    'env_info': ('Env Info', _ann(read=True, idem=True),
                 {'type': 'object', 'additionalProperties': True}),
    'execute_code': ('Execute Code', _ann(destr=True, world=True),
                     _obj(ok=_BOOL, stdout=_STRS, stderr=_STRS, result={}, error={},
                          timed_out=_BOOL, duration_ms=_INT, session=_STRS,
                          session_reset=_BOOL, calls={'type': 'array', 'items': {'type': 'object'}},
                          full_output_path=_STRS)),
    'reset_session': ('Reset Session', _ann(destr=True),
                      _obj(ok=_BOOL, reset={'type': 'array', 'items': _STRS}, error=_STRS)),
}
