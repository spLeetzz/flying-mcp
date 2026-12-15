'''MCP tool implementations and their agent-visible surface.

Shape follows the OpenCode reference: every tool carries a human `title`,
rich per-parameter descriptions (defaults and caps stated in prose), MCP
`annotations` (readOnly/idempotent/destructive/openWorld — OpenCode uses
readOnly/idempotent to mark Code-Mode calls safe to retry), and a declared
`outputSchema`. Results are returned twice: compact JSON text as content
for text-only clients, and the same object as `structuredContent` for
clients that validate/consume structured output.

Canonical parameter names mirror OpenCode's (`offset`, `content`,
`oldString`/`newString`/`replaceAll`, `workdir`, `caseSensitive`); the
older spellings (`start_line`, `text`, `old`/`new`, `cwd`, `ignore_case`,
`max_results`, `timeout_ms`, …) are accepted as aliases.
'''
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from . import VERSION
from .jobs import run_command, run_or_background
from .procutil import (BASH_EXE, DEFAULT_SHELL, PS_EXE, build_env, dec, strip_ansi)
from .safety import EditError
from . import safety


def _get(*vals, default=None):
    for v in vals:
        if v is not None:
            return v
    return default


# ---- tool implementations ---------------------------------------------------------

def t_run_command(app, command, cwd=None, workdir=None, timeout_s=120, timeout_ms=None,
                  shell=DEFAULT_SHELL, env=None, background_on_timeout=False):
    cwd = _get(workdir, cwd)
    if timeout_ms is not None:
        timeout_s = int(timeout_ms) // 1000
    if background_on_timeout:
        return run_or_background(app, command, cwd, timeout_s, shell, env)
    return run_command(app, command, cwd, timeout_s, shell, env,
                       req_id=getattr(app.current_req, 'id', None))


def t_start_job(app, command, cwd=None, workdir=None, name=None, shell=DEFAULT_SHELL, env=None,
                max_runtime_s=None):
    return app.jobs.start(command, _get(workdir, cwd), name, shell, env, max_runtime_s)


def t_read_file(app, path, offset=None, start_line=None, limit=None, line_numbers=False):
    start = int(_get(offset, start_line, default=1) or 1)
    if limit is not None and int(limit) <= 0:
        raise ValueError('limit must be a positive integer')
    p = app.cfg.check_read(path)
    if os.path.isdir(p):
        entries = safety.list_dir(p)
        page = entries[start - 1:start - 1 + int(limit)] if limit else entries[start - 1:]
        trunc = len(page) < len(entries) - (start - 1)
        res = {'path': p, 'type': 'directory', 'offset': start, 'start_line': start,
               'entries': page, 'total_entries': len(entries), 'truncated': trunc}
        if trunc:
            res['next_offset'] = start + len(page)
        app.cfg.audit('read_file', path=p, kind='directory')
        return res
    text, total = safety.read_text(p, start, limit)
    if line_numbers:
        text = '\n'.join(f'{n:>6}\t{ln}' for n, ln in enumerate(text.split('\n'), start))
    trunc = len(text) > app.cfg.max_output
    if trunc:
        text = app.cfg.clip(text, p)
    app.cfg.audit('read_file', path=p)
    return {'path': p, 'offset': start, 'start_line': start, 'total_lines': total,
            'text': text, 'truncated': trunc}


def t_list_directory(app, path=None, offset=None, limit=None):
    start = int(offset or 1)
    if limit is not None and int(limit) <= 0:
        raise ValueError('limit must be a positive integer')
    p = app.cfg.check_read(path) if path else app.cfg.default_cwd
    if not os.path.exists(p):
        raise FileNotFoundError(f'path not found: {p}.{safety.missing_hint(p)}')
    if not os.path.isdir(p):
        raise ValueError(f'not a directory: {p}; use read_file for files')
    entries = safety.list_dir(p)
    page = entries[start - 1:start - 1 + int(limit)] if limit else entries[start - 1:]
    trunc = len(page) < len(entries) - (start - 1)
    app.cfg.audit('list_directory', path=p)
    res = {'path': p, 'type': 'directory', 'offset': start, 'entries': page,
           'total_entries': len(entries), 'truncated': trunc}
    if trunc:
        res['next_offset'] = start + len(page)
    return res


def t_write_file(app, path, content=None, text=None):
    content = _get(content, text)
    if content is None:
        raise ValueError('content is required (text is accepted as an alias)')
    p = app.cfg.check_write(path)
    existed = os.path.exists(p)
    r = safety.write_text(p, content)
    app.cfg.audit('write_file', path=p, chars=len(content))
    return {'ok': True, 'created': not existed, **r}


def _norm_edits(edits):
    out = []
    for e in edits or []:
        if not isinstance(e, dict):
            out.append(e)
            continue
        ne = dict(e)
        if 'old' not in ne:
            ne['old'] = _get(ne.get('oldString'), ne.get('oldText'))
        if 'new' not in ne:
            ne['new'] = _get(ne.get('newString'), ne.get('newText'))
        if 'replace_all' not in ne and 'replaceAll' in ne:
            ne['replace_all'] = ne['replaceAll']
        out.append(ne)
    return out


def t_edit_file(app, path, oldString=None, newString=None, old=None, new=None, oldText=None,
                newText=None, replaceAll=None, replace_all=False, edits=None):
    p = app.cfg.check_write(path)
    old_v = _get(oldString, old, oldText)
    new_v = _get(newString, new, newText)
    repl = replace_all if replaceAll is None else bool(replaceAll)
    try:
        if edits:
            r = safety.multi_edit(p, _norm_edits(edits))
        else:
            if old_v is None:
                raise EditError('oldString is required (or pass edits=[{oldString,newString}])')
            r = safety.str_replace(p, old_v, new_v or '', repl)
    except EditError as e:
        app.cfg.audit('edit_file', path=p, ok=False, error=str(e)[:300])
        return {'ok': False, 'error': str(e)}
    app.cfg.audit('edit_file', path=p, ok=True)
    return {'ok': True, **r}


def t_search_files(app, pattern=None, glob=None, include=None, path=None, ignore_case=False,
                   caseSensitive=None, max_results=200, limit=None, literal=False):
    root = app.cfg.check_read(path) if path else app.cfg.default_cwd
    glob_v = _get(glob, include)
    if caseSensitive is not None:
        ignore_case = not bool(caseSensitive)
    if limit is not None:
        max_results = limit
    if not pattern and not glob_v:
        raise ValueError('give pattern (content regex) and/or glob')
    app.cfg.audit('search_files', pattern=pattern, glob=glob_v, path=root)
    mr = max(1, int(max_results))
    if pattern:
        hits = safety.grep(pattern, root, glob_v, ignore_case, mr + 1, literal=literal)
        trunc = len(hits) > mr
        hits = hits[:mr]
        return {'matches': [{'path': a, 'line': b, 'text': c} for a, b, c in hits],
                'count': len(hits), 'truncated': trunc, 'engine': safety.grep_engine()}
    if not os.path.exists(root):
        raise FileNotFoundError(f'path not found: {root}.{safety.missing_hint(root)}')
    files = safety.glob_files(glob_v, root, limit=mr + 1)
    trunc = len(files) > mr
    return {'files': files[:mr], 'count': min(len(files), mr), 'truncated': trunc}


def t_apply_patch(app, patch=None, patchText=None, dry_run=False):
    patch = _get(patchText, patch)
    if patch is None:
        raise ValueError('patchText is required (patch is accepted as an alias)')
    try:
        r = safety.apply_patch(patch, app.cfg.resolve, app.cfg.check_write, dry_run=bool(dry_run))
    except EditError as e:
        app.cfg.audit('apply_patch', ok=False, error=str(e)[:300])
        return {'ok': False, 'error': str(e)}
    app.cfg.audit('apply_patch', ok=True, files=[f['path'] for f in r['files']], dry_run=bool(dry_run))
    return {'ok': True, **r}


def _tool_version(name):
    exe = BASH_EXE if name == 'bash' else PS_EXE if name == 'powershell' else None
    path = exe or shutil.which(name, path=build_env([]).get('PATH'))
    if not path:
        return None
    if name == 'powershell':
        argv = [path, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
                '$PSVersionTable.PSVersion.ToString()']
    elif name == 'sh':
        argv = [path, '--version']
    else:
        argv = [path, '--version']
    ver = None
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, timeout=5, env=build_env([]))
        lines = strip_ansi(dec(r.stdout)).strip().splitlines()
        ver = lines[0].strip() if lines else None
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {'path': path, 'version': ver}


def t_env_info(app):
    names = ('git', 'node', 'npx', 'bun', 'python', 'pwsh', 'powershell', 'rg', 'bash', 'sh')
    with ThreadPoolExecutor(len(names)) as ex:
        tools = dict(zip(names, ex.map(_tool_version, names)))
    sessions = app.sessions
    return {'version': VERSION, 'platform': platform.platform(), 'python': sys.version.split()[0],
            'transport': app.args.transport,
            'http_auth_required': bool(app.args.auth_token),
            'default_shell': DEFAULT_SHELL,
            'allow_read_anywhere': app.cfg.allow_read_anywhere,
            'no_shell': bool(getattr(app.args, 'no_shell', False)),
            'sandbox_shell': bool(getattr(app.args, 'sandbox_shell', False)),
            'roots': app.cfg.roots, 'default_cwd': app.cfg.default_cwd,
            'log_dir': app.cfg.log_dir, 'audit_log': app.cfg.audit_log,
            'max_timeout_s': app.args.max_timeout, 'max_output_chars': app.cfg.max_output,
            'tools': tools, 'extra_path': app.args.extra_path_list,
            'ps_exe': PS_EXE, 'bash_exe': BASH_EXE, 'max_jobs': app.args.max_jobs,
            'path': build_env(app.args.extra_path_list).get('PATH', '').split(os.pathsep)[:30],
            'running_jobs': app.jobs.running_count(),
            'code_mode': {'enabled': sessions is not None, 'only': bool(app.args.code_mode_only),
                          'python': app.args.code_python, 'timeout_s': app.args.code_timeout,
                          'idle_ttl_s': app.args.code_idle_ttl, 'max_sessions': app.args.max_sessions,
                          'sessions': sessions.info() if sessions else []}}


def t_execute_code(app, code, session='default', cwd=None, workdir=None, timeout_s=None,
                   timeout_ms=None):
    if timeout_ms is not None:
        timeout_s = int(timeout_ms) // 1000
    return app.sessions.execute(code, session, _get(workdir, cwd), timeout_s)


def t_reset_session(app, session='default', all=False):  # noqa: A002
    return app.sessions.reset(session, all)


# ---- schema building blocks ---------------------------------------------------------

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

EXEC_DESC = ("Run Python on the user's PC, with helper functions loaded as globals: sh, start_job, "
             "job_status, wait_job, read_job_output, list_jobs, stop_job, read, write, str_replace, "
             "multi_edit, patch, glob, grep, ls, exists, result. Use it for multi-step work in one "
             "call: run a command, parse its output, read or edit files, then run it again. Only "
             "print() output and result(...) come back, so print summaries, not whole files. "
             "Variables persist within a session (pass a different `session` for an isolated one); "
             "reset_session kills a worker and its variables. patch(text, dry_run=False) applies "
             "an atomic multi-file patch (same format as apply_patch). grep(..., literal=True) "
             "matches exact text. sh(..., background_on_timeout=True) returns a job_id instead of "
             "killing a command that outlives its timeout. File writes and edits are locked per "
             "file, so parallel sessions cannot clobber each other. Use sh() for all commands, "
             "because subprocess and os.system are blocked in code mode. Writes outside the "
             "allowed roots are blocked. str_replace and multi_edit return a dict including 'diff' "
             "(unified diff of the change). On timeout the worker is killed and the session resets "
             "(session_reset=true on the next call); background jobs keep running. For anything "
             "over ~60 s, use start_job and poll; don't wait in the script.")
LONG = ' For anything over ~60 s, use start_job and poll job_status/wait_job.'
EXIT_DESC = (' Exit code = the last non-zero native exit code, else 1 if the last statement failed, '
             'else 0 (PowerShell/pwsh semantics; bash/sh/cmd report their own exit code).')

TOOLS = {
    'run_command': (t_run_command,
        f'Execute a shell command and wait for it. Commands run on {_OS} using {DEFAULT_SHELL} '
        'unless `shell` says otherwise. Quote file paths containing spaces or special characters. '
        'Prefer the dedicated file tools (read_file, edit_file, search_files) over shell commands '
        'for reading and editing files. When output is large, the full result is saved to a file '
        'and a truncated preview is returned (full_output_path). Rely on automatic truncation '
        'unless filtering the output is more useful. Children run non-interactively: stdin is '
        'closed and CI=1, GIT_TERMINAL_PROMPT=0, NO_COLOR=1 are set. Dangerous commands '
        '(shutdown, reboot, sudo, rm -rf /, disk formatting) are denied by a safety list.' + EXIT_DESC + LONG,
        S(['command'],
          command=P(STR, 'Shell command string to execute'),
          cwd=P(STR, 'Working directory for the command. Must be inside an allowed root. '
                     'Defaults to the server default cwd. When possible, avoid changing '
                     'directories in the command itself and set the working directory here.'),
          workdir=P(STR, 'Alias for cwd.'),
          timeout_s=P('integer', 'Seconds to wait before timing out (default 120, capped by the '
                      'server max timeout). On timeout the command is killed unless '
                      'background_on_timeout is true.', default=120, minimum=1),
          timeout_ms=P('integer', 'Alias for timeout_s, in milliseconds.'),
          shell=SHELL, env=ENV,
          background_on_timeout=P('boolean', 'If still running at timeout_s, keep it running as a '
                                  'background job and return its job_id instead of killing it '
                                  '(default false).', default=False))),
    'start_job': (t_start_job,
        'Start a shell command in the background and return immediately (useful for dev servers '
        'and long-running builds). Output goes to a log file; poll with job_status / wait_job / '
        'read_job_output instead of re-running the command. At most the server-configured number '
        'of jobs may run at once. Prefer this over run_command for anything over ~60 s.' + EXIT_DESC,
        S(['command'],
          command=P(STR, 'Shell command string to execute'),
          cwd=P(STR, 'Working directory for the command. Must be inside an allowed root.'),
          workdir=P(STR, 'Alias for cwd.'),
          name=P(STR, 'Optional human-readable job name (defaults to the job_id)'),
          shell=SHELL, env=ENV,
          max_runtime_s=P('integer', 'Seconds after which the job is killed if still running '
                            '(default: no limit beyond stop_job)'))),
    'job_status': (lambda app, job_id, tail_lines=20: app.jobs.status(job_id, tail_lines),
        'Status of a background job (running/exited/killed/timed_out/orphaned), its exit code, '
        'elapsed time, log path, and the tail of its output.',
        S(['job_id'],
          job_id=P(STR, 'Job id returned by start_job'),
          tail_lines=P('integer', 'How many output lines to include as `tail` (default 20, 0 = none)',
                       default=20, minimum=0))),
    'wait_job': (lambda app, job_id, wait_s=30, tail_lines=40: app.jobs.wait(job_id, wait_s, tail_lines, cap=55),
        'Wait up to wait_s seconds (capped at 55 per call) for a background job to finish; '
        'returns status and the output tail. For longer waits, call wait_job again or poll '
        'job_status — do not busy-loop.',
        S(['job_id'],
          job_id=P(STR, 'Job id returned by start_job'),
          wait_s=P('integer', 'Seconds to wait in this call (default 30, max 55)', default=30, minimum=0),
          tail_lines=P('integer', 'How many output lines to include as `tail` (default 40)',
                       default=40, minimum=0))),
    'read_job_output': (lambda app, job_id, offset=0, max_bytes=30000, from_end=False, grep=None:
                        app.jobs.read_output(job_id, offset, max_bytes, from_end, grep),
        'Read a background job\'s output log. Pages by byte offset (use next_offset to continue), '
        'or from the end with from_end=true, or only lines matching a regex with grep. Byte '
        'paging never splits a UTF-8 character across pages.',
        S(['job_id'],
          job_id=P(STR, 'Job id returned by start_job'),
          offset=P('integer', 'Byte offset to start reading from (default 0)', default=0, minimum=0),
          max_bytes=P('integer', 'Maximum bytes to return in this page (default 30000)', default=30000, minimum=1),
          from_end=P('boolean', 'Read the last max_bytes bytes instead of from offset (default false)', default=False),
          grep=P(STR, 'Only return lines matching this regex, prefixed with their 1-based line number'))),
    'list_jobs': (lambda app, include_finished=True: {'jobs': app.jobs.list(include_finished)},
        'List background jobs known to this server (running and, unless include_finished is '
        'false, finished ones — including orphaned jobs from an earlier server run, which can '
        'be read but not stopped).',
        S(include_finished=P('boolean', 'Include finished jobs (default true)', default=True))),
    'stop_job': (lambda app, job_id: app.jobs.stop(job_id),
        'Kill a background job and its whole process tree (children and grandchildren included). '
        'The job\'s output log remains readable afterwards.',
        S(['job_id'], job_id=P(STR, 'Job id returned by start_job'))),
    'read_file': (t_read_file,
        'Read a file or directory inside the allowed roots (reads outside the roots are blocked '
        'unless the operator enabled --allow-read-anywhere). For files: returns text (BOM and '
        'line endings handled), '
        'optionally a line window via offset/limit, and total_lines. With line_numbers=true each '
        'line is prefixed with its number as six-width spaces + number + tab (for reference only — '
        'never include that prefix in edit_file oldString). For directories: returns a paged '
        'listing like list_directory. Large results are truncated at the server max output size '
        'with truncated=true — read a smaller window instead of re-reading the whole file. '
        'Prefer one larger read over many small slices.',
        S(['path'],
          path=P(STR, 'File or directory to read (relative paths resolve against the working '
                      'directory)'),
          offset=P('integer', 'The line (or directory entry) to start reading from, 1-based '
                   '(default 1)'),
          start_line=P('integer', 'Alias for offset.'),
          limit=P('integer', 'The maximum number of lines (or directory entries) to read '
                    '(default: all remaining, subject to the output cap)'),
          line_numbers=P('boolean', 'Prefix each line with its 1-based line number '
                         '(default false)', default=False))),
    'list_directory': (t_list_directory,
        'List the entries directly inside a directory: name, type (file/dir/link), size in bytes '
        '(files only), and modification time. Entries are sorted directories-first, then by name. '
        'Use offset/limit to page through large directories. (read_file on a directory returns '
        'the same listing.)',
        S(path=P(STR, 'Directory to list (default: the server default cwd)'),
          offset=P('integer', 'Directory entry to start listing from, 1-based (default 1)', minimum=1),
          limit=P('integer', 'Maximum number of entries to return (default: all remaining)'))),
    'write_file': (t_write_file,
        'Write a text file inside the allowed roots, creating missing parent directories '
        'automatically. Overwrites the whole file — for partial changes use edit_file instead. '
        'An existing file keeps its encoding/BOM, line endings and permissions. The write is '
        'atomic (temp file + rename) and locked per file across sessions. Returns created=true '
        'when the file did not exist before.',
        S(['path'],
          path=P(STR, 'Path to the file to write to'),
          content=P(STR, 'Full text content to write'),
          text=P(STR, 'Alias for content.'))),
    'edit_file': (t_edit_file,
        'Edit a file by replacing exact text. Provide either oldString/newString (oldString must '
        'match exactly once unless replaceAll is true — add surrounding context to disambiguate) '
        'or edits=[{oldString,newString,replaceAll?}] applied all-or-nothing. When editing text '
        'from read_file output, preserve the exact indentation (tabs or spaces) and omit any '
        'line-number prefix. If there is no exact match, the edit retries ignoring '
        'look-alike quotes/dashes/spaces, then trailing whitespace (reported as `matched`). '
        'Returns a unified `diff`. Refuses binary files and undecodable encodings, and keeps '
        'mixed LF/CRLF line endings byte-identical outside the edit. Safe to use in parallel '
        'across sessions: per-file locks serialise edits.',
        S(['path'],
          path=P(STR, 'File to edit'),
          oldString=P(STR, 'Exact text to find and replace'),
          newString=P(STR, 'Text to replace oldString with (must differ from oldString)'),
          old=P(STR, 'Alias for oldString.'),
          new=P(STR, 'Alias for newString.'),
          oldText=P(STR, 'Alias for oldString.'),
          newText=P(STR, 'Alias for newString.'),
          replaceAll=P('boolean', 'Whether to replace every occurrence of oldString. When false '
                       '(default), oldString must match exactly once.', default=False),
          replace_all=P('boolean', 'Alias for replaceAll.'),
          edits=P('array', 'All-or-nothing edit list: [{oldString, newString, replaceAll?}]',
                  items={'type': 'object',
                         'properties': {
                             'oldString': {'type': 'string', 'description': 'Exact text to find'},
                             'newString': {'type': 'string', 'description': 'Replacement text'},
                             'oldText': {'type': 'string', 'description': 'Alias for oldString'},
                             'newText': {'type': 'string', 'description': 'Alias for newString'},
                             'old': {'type': 'string', 'description': 'Alias for oldString'},
                             'new': {'type': 'string', 'description': 'Alias for newString'},
                             'replaceAll': {'type': 'boolean',
                                            'description': 'Replace every occurrence (default false)'},
                         },
                         'additionalProperties': False}))),
    'search_files': (t_search_files,
        'Search file contents by regex (uses rg when available — Rust regex, respects .gitignore; '
        'otherwise a pure-Python search) and/or list files by glob. Skips .git, node_modules, '
        'dist, .venv. With pattern: returns matches {path, line, text} (line previews capped). '
        'With glob only: returns matching file paths. truncated=true means more results exist '
        'than the limit — narrow with path/include/pattern instead of raising the limit blindly. '
        'The search root must be inside the allowed roots unless --allow-read-anywhere is set.',
        S(pattern=P(STR, 'Regular expression to search file contents for (or exact text when '
                         'literal is true)'),
          glob=P(STR, 'Glob pattern matched against file paths (e.g. "**/*.ts", "src/**/*.tsx")'),
          include=P(STR, 'Alias for glob: glob pattern to filter files (e.g. "*.js" or "*.{ts,tsx}")'),
          path=P(STR, 'File or directory to search (default: the server default cwd)'),
          ignore_case=P('boolean', 'Case-insensitive matching (default false)'),
          caseSensitive=P('boolean', 'Case-sensitive matching (default true). Takes precedence '
                            'over ignore_case when both are given.'),
          max_results=P('integer', 'Maximum number of matches/files to return (default 200)',
                        default=200, minimum=1),
          limit=P('integer', 'Alias for max_results.'),
          literal=P('boolean', 'Treat pattern as exact text instead of a regular expression '
                    '(default false)', default=False))),
    'apply_patch': (t_apply_patch,
        'Apply an atomic multi-file patch: add, delete, update and move/rename many files in one '
        'call. Every file is locked, all changes are computed in memory first, and nothing is '
        'written unless every hunk applies; if a write fails partway, files already written are '
        'restored. dry_run=true returns the diff without writing. Format:\n' + safety.PATCH_GRAMMAR,
        S(patchText=P(STR, 'The full patch text describing add, update, delete and move operations'),
          patch=P(STR, 'Alias for patchText.'),
          dry_run=P('boolean', 'Return the diff without writing anything (default false)', default=False))),
    'env_info': (t_env_info,
        'Server configuration: version, platform, allowed roots, default cwd, default shell, '
        'available tools (git/node/python/rg/…), running jobs and code-mode sessions. Contains '
        'no secrets (the HTTP token is never included).',
        S()),
    'execute_code': (t_execute_code, EXEC_DESC,
        S(['code'],
          code=P(STR, 'Python source to run in the session worker'),
          session=P(STR, 'Session name; variables persist per session (default "default")',
                    **{'default': 'default'}),
          cwd=P(STR, 'Default working directory for helpers in this call. Must be inside an '
                     'allowed root.'),
          workdir=P(STR, 'Alias for cwd.'),
          timeout_s=P('integer', 'Seconds before the script is killed and the session reset '
                      '(default: server code timeout, 120)', minimum=1),
          timeout_ms=P('integer', 'Alias for timeout_s, in milliseconds.'))),
    'reset_session': (t_reset_session,
        'Kill a code-mode worker (or all workers with all=true) and their process trees. '
        'Session variables are lost; the next execute_code on that session starts fresh with '
        'session_reset=true. Background jobs are not affected.',
        S(session=P(STR, 'Session name to reset (default "default")', **{'default': 'default'}),
          all=P('boolean', 'Reset every session instead of just `session` (default false)', default=False))),
}

CODE_TOOLS = {'execute_code', 'reset_session'}
CODE_ONLY = {'execute_code', 'reset_session', 'env_info'}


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


SHELL_TOOLS = {'run_command', 'start_job', 'job_status', 'wait_job', 'read_job_output',
               'list_jobs', 'stop_job'}


def active_tools(app):
    names = list(TOOLS)
    if getattr(app.args, 'no_shell', False):
        names = [n for n in names if n not in SHELL_TOOLS]
    if app.sessions is None:
        return [n for n in names if n not in CODE_TOOLS]
    if app.args.code_mode_only:
        return [n for n in names if n in CODE_ONLY]
    return names


def tool_definition(name):
    fn, desc, schema = TOOLS[name]
    title, annotations, output_schema = META[name]
    return {'name': name, 'title': title, 'description': desc, 'inputSchema': schema,
            'outputSchema': output_schema, 'annotations': annotations}


_TYPE_CHECKS = {
    'string': lambda v: isinstance(v, str),
    'integer': lambda v: isinstance(v, int) and not isinstance(v, bool),
    'number': lambda v: (isinstance(v, (int, float)) and not isinstance(v, bool)),
    'boolean': lambda v: isinstance(v, bool),
    'array': lambda v: isinstance(v, list),
    'object': lambda v: isinstance(v, dict),
}


def validate_args(name, schema, args):
    '''OpenCode-style argument errors: Field problems first, then what was given.'''
    issues = []
    props = schema.get('properties') or {}
    for req in schema.get('required') or []:
        if req not in args or args[req] is None:
            issues.append(f'- {req}: missing required argument')
    for k, v in (args or {}).items():
        if k not in props:
            issues.append(f'- {k}: unknown argument (allowed: {", ".join(sorted(props)) or "none"})')
            continue
        spec = props.get(k) or {}
        typ = spec.get('type')
        chk = _TYPE_CHECKS.get(typ)
        if chk and v is not None and not chk(v):
            issues.append(f'- {k}: expected {typ}, got {type(v).__name__}')
            continue
        if 'enum' in spec and v is not None and v not in spec['enum']:
            issues.append(f'- {k}: {v!r} is not one of {spec["enum"]}')
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            if 'minimum' in spec and v < spec['minimum']:
                issues.append(f'- {k}: {v} is below the minimum of {spec["minimum"]}')
            if 'maximum' in spec and v > spec['maximum']:
                issues.append(f'- {k}: {v} exceeds the maximum of {spec["maximum"]}')
    if not issues:
        return None
    shown = json.dumps(args or {}, default=str)[:2000]
    more = f'\n- ...and {len(issues) - 5} more issues' if len(issues) > 5 else ''
    return (f'Invalid arguments for tool "{name}":\n' + '\n'.join(issues[:5]) + more +
            f'\n\nArguments provided:\n{shown}\n\nUpdate the arguments and call the tool again.')


def call_tool(app, name, args):
    args = args or {}
    if name not in active_tools(app):
        res, is_err = {'ok': False, 'error': f'unknown tool {name!r}'}, True
    else:
        problem = validate_args(name, TOOLS[name][2], args)
        if problem:
            app.cfg.audit(name, ok=False, error=problem.split('\n')[1][:300] if '\n' in problem else problem[:300])
            res, is_err = {'ok': False, 'error': problem}, True
        else:
            try:
                res = TOOLS[name][0](app, **args)
                is_err = isinstance(res, dict) and res.get('ok') is False
            except Exception as e:  # noqa: BLE001
                app.cfg.audit(name, ok=False, error=str(e)[:500])
                res, is_err = {'ok': False, 'error': f'{type(e).__name__}: {e}'}, True
    out = {'content': [{'type': 'text', 'text': json.dumps(
        res, default=str, ensure_ascii=False, separators=(',', ':'))}], 'isError': is_err}
    # Same object, machine-readable: clients that validate against the declared
    # outputSchema consume structuredContent instead of parsing the text copy.
    out['structuredContent'] = res if isinstance(res, dict) else {'result': res}
    return out
