'''Flying MCP entry point: argument parsing, app wiring, JSON-RPC dispatch.

Layers: safety (policy + file engine) <- procutil (processes) <- jobs and
codemode (execution) <- tools (MCP surface) <- transports (stdio / HTTP).
Run via the `flying-mcp` console script, `python -m flying_mcp`, or as a
plain script (python flying_mcp/server.py).
'''
from __future__ import annotations

import argparse
import atexit
import os
import re
import shutil
import sys
from pathlib import Path

if __package__ in (None, ''):
    _here = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.dirname(_here))
    sys.path.insert(0, _here)

try:
    from . import VERSION, safety
    from .context import App
    from .jobs import cleanup_old_logs
    from .tools import TOOLS, active_tools, call_tool, tool_definition
except ImportError:  # plain-script mode
    from flying_mcp import VERSION, safety
    from flying_mcp.context import App
    from flying_mcp.jobs import cleanup_old_logs
    from flying_mcp.tools import TOOLS, active_tools, call_tool, tool_definition

IS_WIN = os.name == 'nt'
SERVER_NAME = 'flying-mcp'


def _env_first(*names, default=''):
    for n in names:
        v = os.environ.get(n)
        if v:
            return v
    return default


def _env_flag(*names):
    return any(os.environ.get(n, '').strip().lower() in ('1', 'true', 'yes', 'on') for n in names)


def _env_int(names, default):
    v = _env_first(*names)
    return int(v) if v else default


def _venv_python():
    # A dev checkout keeps .venv at the repo root (parent of this package);
    # an installed package just uses the interpreter it was installed into.
    rel = os.path.join('Scripts', 'python.exe') if IS_WIN else os.path.join('bin', 'python')
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.path.dirname(here), here):
        cand = os.path.join(base, '.venv', rel)
        if os.path.exists(cand):
            return cand
    return sys.executable


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog=SERVER_NAME, description=(
        'MCP server for shell commands, background jobs, file reads/edits/'
        'search and Python code mode.'))
    ap.add_argument('--root', action='append', dest='roots',
                    help='Allowed root (repeatable, required). Env FLYING_ROOTS')
    ap.add_argument('--default-cwd', default=_env_first('FLYING_DEFAULT_CWD', 'QSM_DEFAULT_CWD') or None)
    ap.add_argument('--max-timeout', type=int,
                    default=_env_int(('FLYING_MAX_TIMEOUT_S', 'QSM_MAX_TIMEOUT_S'), 600))
    ap.add_argument('--max-output', type=int,
                    default=_env_int(('FLYING_MAX_OUTPUT_CHARS', 'QSM_MAX_OUTPUT_CHARS'), 30000))
    ap.add_argument('--no-code-mode', action='store_true',
                    default=_env_flag('FLYING_NO_CODE_MODE', 'QSM_NO_CODE_MODE'))
    ap.add_argument('--code-mode-only', action='store_true',
                    default=_env_flag('FLYING_CODE_MODE_ONLY', 'QSM_CODE_MODE_ONLY'))
    ap.add_argument('--code-timeout', type=int,
                    default=_env_int(('FLYING_CODE_TIMEOUT_S', 'QSM_CODE_TIMEOUT_S'), 120))
    ap.add_argument('--code-idle-ttl', type=int,
                    default=_env_int(('FLYING_CODE_IDLE_TTL_S', 'QSM_CODE_IDLE_TTL_S'), 900))
    ap.add_argument('--code-python',
                    default=_env_first('FLYING_CODE_PYTHON', 'QSM_CODE_PYTHON') or _venv_python())
    ap.add_argument('--max-sessions', type=int,
                    default=_env_int(('FLYING_MAX_SESSIONS', 'QSM_MAX_SESSIONS'), 4))
    ap.add_argument('--extra-path', default=_env_first('FLYING_EXTRA_PATH', 'QSM_EXTRA_PATH'),
                    help=f'Extra PATH entries ({os.pathsep!r}-separated), prepended for child processes')
    ap.add_argument('--max-jobs', type=int,
                    default=_env_int(('FLYING_MAX_JOBS', 'QSM_MAX_JOBS'), 8))
    ap.add_argument('--structured-content', action='store_true',
                    default=_env_flag('FLYING_STRUCTURED_CONTENT', 'QSM_STRUCTURED_CONTENT'))
    ap.add_argument('--allow-broad-root', action='store_true',
                    default=_env_flag('FLYING_ALLOW_BROAD_ROOT', 'QSM_ALLOW_BROAD_ROOT'))
    ap.add_argument('--allow-read-anywhere', action='store_true',
                    default=_env_flag('FLYING_ALLOW_READ_ANYWHERE', 'QSM_ALLOW_READ_ANYWHERE'),
                    help='Allow file tools and code-mode helpers to read outside the allowed '
                         'roots (default: reads are confined to the roots)')
    ap.add_argument('--no-shell', '--files-only', dest='no_shell', action='store_true',
                    default=_env_flag('FLYING_NO_SHELL', 'FLYING_FILES_ONLY',
                                      'QSM_NO_SHELL', 'QSM_FILES_ONLY'),
                    help='Files-only mode: expose no shell/job tools and disable code mode '
                         '(execute_code is itself shell-equivalent)')
    ap.add_argument('--sandbox-shell', action='store_true',
                    default=_env_flag('FLYING_SANDBOX_SHELL', 'QSM_SANDBOX_SHELL'),
                    help='Linux only: run shell commands (and code-mode sh()) under bubblewrap '
                         'with only the allowed roots writable and the home directory hidden')
    ap.add_argument('--transport', choices=('stdio', 'streamable-http'),
                    default=_env_first('FLYING_TRANSPORT', 'QSM_TRANSPORT', default='stdio'),
                    help='stdio (default, local MCP clients) or streamable-http '
                         '(remote agents, e.g. behind a tunnel)')
    ap.add_argument('--host', default=_env_first('FLYING_HTTP_HOST', 'QSM_HTTP_HOST',
                                                  default='127.0.0.1'),
                    help='HTTP bind host (default 127.0.0.1; a tunnel forwards to it)')
    ap.add_argument('--port', type=int,
                    default=_env_int(('FLYING_HTTP_PORT', 'QSM_HTTP_PORT'), 8765))
    ap.add_argument('--auth-token', default=_env_first('FLYING_AUTH_TOKEN', 'QSM_AUTH_TOKEN'),
                    help='Bearer token required on every HTTP request (env FLYING_AUTH_TOKEN preferred)')
    ap.add_argument('--oauth', action='store_true',
                    default=_env_flag('FLYING_OAUTH_ENABLED', 'QSM_OAUTH_ENABLED'),
                    help='Enable the embedded OAuth 2.1 authorization server (HTTP transport): '
                         'discovery metadata, dynamic client registration, authorization-code + '
                         'PKCE with a consent page, and client-credentials for a static client')
    ap.add_argument('--oauth-client-id', default=_env_first('FLYING_OAUTH_CLIENT_ID', 'QSM_OAUTH_CLIENT_ID',
                                                             default='flying-mcp'),
                    help='Static OAuth client id for the client-credentials flow (default flying-mcp)')
    ap.add_argument('--oauth-client-secret', default=_env_first('FLYING_OAUTH_CLIENT_SECRET',
                                                                 'QSM_OAUTH_CLIENT_SECRET'),
                    help='Static OAuth client secret (env preferred). If unset, one is generated '
                         'and persisted (hashed) in the OAuth store.')
    ap.add_argument('--oauth-scopes', default=_env_first('FLYING_OAUTH_SCOPES', 'QSM_OAUTH_SCOPES',
                                                         default='mcp:tools'),
                    help='Space/comma separated scopes to advertise (default "mcp:tools")')
    ap.add_argument('--oauth-store', default=_env_first('FLYING_OAUTH_STORE', 'QSM_OAUTH_STORE'),
                    help='Path of the OAuth clients store JSON (default ~/.flying-mcp/oauth-clients.json)')
    ap.add_argument('--public-url', default=_env_first('FLYING_PUBLIC_URL', 'QSM_PUBLIC_URL'),
                    help='Public base URL (e.g. https://mcp.example.com) used as the OAuth issuer '
                         'when behind a named tunnel/proxy; default: derived per-request from Host')
    a = ap.parse_args(argv)
    a.oauth_scopes_list = [s for s in re.split(r'[\s,]+', a.oauth_scopes or '') if s] or ['mcp:tools']
    a.extra_path_list = [p.strip() for p in (a.extra_path or '').split(os.pathsep) if p.strip()]
    a.code_timeout = min(a.code_timeout, a.max_timeout)
    if a.no_shell:
        a.no_code_mode = True  # execute_code's sh() helper is shell-equivalent
    return a


def create_app(argv=None):
    args = parse_args(argv)
    if args.sandbox_shell and (IS_WIN or shutil.which('bwrap') is None):
        print(f'{SERVER_NAME}: --sandbox-shell needs Linux with bubblewrap (bwrap) installed',
              file=sys.stderr)
        sys.exit(2)
    try:
        cfg = safety.Config(roots=args.roots, default_cwd=args.default_cwd,
                            max_output=args.max_output, allow_broad_root=args.allow_broad_root,
                            allow_read_anywhere=args.allow_read_anywhere)
    except safety.SafetyError as e:
        print(f'{SERVER_NAME}: {e}', file=sys.stderr)
        sys.stderr.flush()
        sys.exit(2)
    app = App(args, cfg)
    if args.oauth:
        from flying_mcp.oauth import OAuthProvider
        store = Path(args.oauth_store).expanduser() if args.oauth_store else \
            safety._state_home() / 'oauth-clients.json'
        provider = OAuthProvider(store, static_client_id=args.oauth_client_id,
                                 static_secret=args.oauth_client_secret,
                                 scopes=args.oauth_scopes_list,
                                 approval_secret=args.auth_token or args.oauth_client_secret)
        app.oauth = provider
        print(f'{SERVER_NAME}: OAuth enabled (issuer metadata at /.well-known/'
              f'oauth-authorization-server, static client "{args.oauth_client_id}")',
              file=sys.stderr)
        if provider.static_secret_generated:
            print(f'{SERVER_NAME}: generated OAuth client secret for '
                  f'"{args.oauth_client_id}": {provider.static_secret_generated} '
                  f'(stored hashed in {store}; save it now)', file=sys.stderr)
    cleanup_old_logs(cfg)
    app.jobs.load_orphans()
    app.start_code_mode()
    atexit.register(app.shutdown)
    return app


def _instructions(app):
    from flying_mcp.procutil import DEFAULT_SHELL
    roots = '\n'.join(f'  - {r}' for r in app.cfg.roots)
    return (
        'Flying MCP exposes this machine\'s shell, files and Python code mode to you. '
        f'The shell runs on {os.name} using {DEFAULT_SHELL} by default. '
        f'Allowed roots (file writes and working directories must stay inside them):\n{roots}\n'
        'Prefer read_file, edit_file, write_file and search_files over shell commands for file '
        'operations. For multi-step work in one call, use execute_code: its helpers (sh, read, '
        'write, str_replace, patch, glob, grep, ls) share the same safety rules, and variables '
        'persist per session. For anything over ~60 s, start_job and poll with job_status/'
        'wait_job instead of blocking or busy-waiting. Tool output may be truncated with the '
        'full text saved to a file (full_output_path) — read that file in sections if you need '
        'the rest. Dangerous commands (shutdown, sudo, rm -rf /, …) are denied. '
        'Older parameter spellings (start_line, text, old/new, cwd) are accepted as aliases '
        'of offset, content, oldString/newString and workdir.')


def handle_msg(app, msg):
    method, params = msg.get('method'), msg.get('params') or {}
    if method == 'initialize':
        return {'protocolVersion': params.get('protocolVersion', '2025-06-18'),
                'capabilities': {'tools': {'listChanged': False}},
                'serverInfo': {'name': SERVER_NAME, 'version': VERSION},
                'instructions': _instructions(app)}
    if method == 'ping':
        return {}
    if method == 'tools/list':
        return {'tools': [tool_definition(n) for n in active_tools(app)]}
    if method == 'tools/call':
        return call_tool(app, params.get('name'), params.get('arguments'))
    raise LookupError(method)


def main(argv=None):
    app = create_app(argv)
    from flying_mcp.codemode import cancel_request
    if app.args.transport == 'streamable-http':
        from flying_mcp.transports.http import serve_http
        serve_http(app, lambda m: handle_msg(app, m), lambda rid: cancel_request(app, rid))
        return
    from flying_mcp.transports.stdio import serve_stdio
    serve_stdio(app, lambda m: handle_msg(app, m), lambda rid: cancel_request(app, rid))


if __name__ == '__main__':
    main()
