"""Expose Flying MCP to a remote agent: HTTP on loopback + Cloudflare Quick Tunnel.

Starts the streamable-HTTP server on 127.0.0.1, starts ``cloudflared`` (downloading
it into ``~/.flying-mcp/bin`` if needed), prints the public ``/mcp`` URL and the
bearer token to paste into the agent. Ctrl-C stops everything. The URL changes on
every run (Quick Tunnel); pass ``--no-tunnel`` for a localhost-only URL.

Usage:
    flying-mcp-public --root ~/project [--root ~/other] [--port 8765]
    python run_public.py --root D:\\project            (Windows, same thing)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

STATE_DIR = Path.home() / '.flying-mcp'
TOKEN_FILE = STATE_DIR / 'http-token'
URL_RE = re.compile(r'https://[a-z0-9-]+\.trycloudflare\.com')
IS_WIN = os.name == 'nt'


def _token(explicit):
    if explicit:
        return explicit
    if os.environ.get('FLYING_AUTH_TOKEN') or os.environ.get('QSM_AUTH_TOKEN'):
        return os.environ['QSM_AUTH_TOKEN']
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if TOKEN_FILE.exists():
        tok = TOKEN_FILE.read_text(encoding='utf-8').strip()
        if tok:
            return tok
    tok = secrets.token_hex(32)
    fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(tok)
    return tok


OAUTH_SECRET_FILE = STATE_DIR / 'oauth-client-secret'


def _oauth_secret(explicit=''):
    if explicit:
        return explicit
    env = os.environ.get('FLYING_OAUTH_CLIENT_SECRET') or os.environ.get('QSM_OAUTH_CLIENT_SECRET')
    if env:
        return env
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if OAUTH_SECRET_FILE.exists():
        s = OAUTH_SECRET_FILE.read_text(encoding='utf-8').strip()
        if s:
            return s
    s = secrets.token_urlsafe(32)
    fd = os.open(OAUTH_SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(s)
    return s


def _asset():
    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ('x86_64', 'amd64'):
        arch = 'amd64'
    elif machine in ('aarch64', 'arm64'):
        arch = 'arm64'
    else:
        raise RuntimeError(f'unsupported architecture {machine!r}; install cloudflared manually')
    if system == 'windows':
        return f'cloudflared-windows-{arch}.exe'
    if system in ('linux', 'darwin'):
        return f'cloudflared-{system}-{arch}'
    raise RuntimeError(f'unsupported OS {system!r}; install cloudflared manually')


def _find_cloudflared(explicit):
    exe = 'cloudflared.exe' if IS_WIN else 'cloudflared'
    for cand in (explicit, os.environ.get('CLOUDFLARED_BIN'), shutil.which('cloudflared'),
                 str(STATE_DIR / 'bin' / exe)):
        if cand and Path(cand).exists():
            return cand
    dest = STATE_DIR / 'bin' / exe
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = f'https://github.com/cloudflare/cloudflared/releases/latest/download/{_asset()}'
    print(f'[flying-mcp-public] cloudflared not found, downloading {url} ...', file=sys.stderr)
    tmp = dest.with_suffix('.download')
    # curl/wget are far more robust for this 40 MB binary on slow links;
    # urllib is the dependency-free fallback.
    if shutil.which('curl'):
        subprocess.run(['curl', '-fL', '--retry', '3', '-o', str(tmp), url], check=True)
    elif shutil.which('wget'):
        subprocess.run(['wget', '-O', str(tmp), url], check=True)
    else:
        with urllib.request.urlopen(url, timeout=120) as r, open(tmp, 'wb') as f:
            shutil.copyfileobj(r, f, length=1 << 20)
    if not IS_WIN:
        tmp.chmod(0o755)
    os.replace(tmp, dest)
    return str(dest)


def _stop(proc):
    if proc is None or proc.poll() is not None:
        return
    try:
        if IS_WIN:
            subprocess.run(['taskkill', '/T', '/F', '/PID', str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        else:
            os.killpg(proc.pid, 15)
    except (OSError, subprocess.TimeoutExpired):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='flying-mcp-public')
    ap.add_argument('--root', action='append', dest='roots',
                    help='Allowed root (repeatable). Default: --default-cwd or the current directory')
    ap.add_argument('--default-cwd')
    ap.add_argument('--port', type=int, default=int(os.environ.get('FLYING_HTTP_PORT') or os.environ.get('QSM_HTTP_PORT', 8765)))
    ap.add_argument('--token', help='Bearer token (default: FLYING_AUTH_TOKEN or ~/.flying-mcp/http-token)')
    ap.add_argument('--cloudflared', help='Path to cloudflared binary')
    ap.add_argument('--no-tunnel', action='store_true', help='Localhost URL only, no Cloudflare Tunnel')
    ap.add_argument('--no-oauth', action='store_true',
                    help='Disable the embedded OAuth server (default: on for public tunnels)')
    ap.add_argument('--oauth-client-id',
                    default=os.environ.get('FLYING_OAUTH_CLIENT_ID') or 'flying-mcp',
                    help='Static OAuth client id for connectors that ask for a client id/secret')
    ap.add_argument('--files-only', '--no-shell', dest='no_shell', action='store_true',
                    help='Files-only mode: no shell/job tools and no code mode')
    ap.add_argument('--sandbox-shell', action='store_true',
                    help='Linux: run shell commands under bubblewrap (roots writable, home hidden)')
    ap.add_argument('--allow-read-anywhere', action='store_true',
                    help='Allow file tools to read outside the roots (default: confined)')
    a = ap.parse_args(argv)

    roots = a.roots or [p for p in (os.environ.get('FLYING_ROOTS') or os.environ.get('QSM_ROOTS', '')).split(os.pathsep) if p]
    roots = roots or [a.default_cwd or os.getcwd()]
    roots = [str(Path(r).expanduser().resolve()) for r in roots]
    for r in roots:
        if not Path(r).is_dir():
            print(f'[flying-mcp-public] root does not exist or is not a directory: {r}', file=sys.stderr)
            sys.exit(2)
    token = _token(a.token)
    oauth_secret = '' if a.no_oauth else _oauth_secret()

    env = dict(os.environ)
    if oauth_secret:
        env['FLYING_OAUTH_CLIENT_SECRET'] = oauth_secret
    pkg_parent = str(Path(__file__).resolve().parent.parent)
    env['PYTHONPATH'] = pkg_parent + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    server_argv = [sys.executable, '-m', 'flying_mcp', '--transport', 'streamable-http',
                   '--host', '127.0.0.1', '--port', str(a.port), '--auth-token', token]
    if not a.no_oauth:
        server_argv += ['--oauth', '--oauth-client-id', a.oauth_client_id]
    if a.no_shell:
        server_argv.append('--files-only')
    if a.sandbox_shell:
        server_argv.append('--sandbox-shell')
    if a.allow_read_anywhere:
        server_argv.append('--allow-read-anywhere')
    for r in roots:
        server_argv += ['--root', r]
    if a.default_cwd:
        server_argv += ['--default-cwd', a.default_cwd]

    server = subprocess.Popen(server_argv, env=env,
                              **({} if IS_WIN else {'start_new_session': True}))
    tunnel = None
    try:
        url = f'http://127.0.0.1:{a.port}/mcp'
        if not a.no_tunnel:
            cf = _find_cloudflared(a.cloudflared)
            log_path = STATE_DIR / 'logs' / 'cloudflared.log'
            log_path.parent.mkdir(parents=True, exist_ok=True)
            found = None
            # Quick Tunnel provisioning can 429; retry with backoff. Only log
            # bytes written by the current attempt are searched for the URL.
            for attempt in range(1, 6):
                seen = log_path.stat().st_size if log_path.exists() else 0
                with open(log_path, 'ab') as logf:
                    tunnel = subprocess.Popen(
                        [cf, 'tunnel', '--no-autoupdate', '--url', f'http://127.0.0.1:{a.port}'],
                        stdout=logf, stderr=logf, **({} if IS_WIN else {'start_new_session': True}))
                deadline = time.time() + 120
                while time.time() < deadline:
                    if server.poll() is not None:
                        print('[flying-mcp-public] MCP server died; see its stderr above', file=sys.stderr)
                        return 1
                    if tunnel.poll() is not None:
                        break
                    if log_path.exists():
                        fresh = log_path.read_bytes()[seen:].decode('utf-8', 'replace')
                        m = URL_RE.search(fresh)
                        if m:
                            found = m.group(0)
                            break
                    time.sleep(0.5)
                if found:
                    break
                print(f'[flying-mcp-public] cloudflared attempt {attempt} failed (see {log_path}); '
                      f'retrying in {attempt * 15}s ...', file=sys.stderr)
                _stop(tunnel)
                tunnel = None
                if attempt < 5:
                    time.sleep(attempt * 15)
            if not found:
                print(f'[flying-mcp-public] could not obtain a tunnel URL after retries; see {log_path}',
                      file=sys.stderr)
                return 1
            url = found + '/mcp'
            # Registration is fast; trycloudflare DNS publication is not.
            # Wait until the public healthcheck actually answers so the
            # banner below means "usable now", not just "registered".
            print('[flying-mcp-public] tunnel registered; waiting for public DNS/healthz ...',
                  file=sys.stderr)
            deadline = time.time() + 180
            while time.time() < deadline and server.poll() is None and tunnel.poll() is None:
                try:
                    with urllib.request.urlopen(found + '/healthz', timeout=10) as r:
                        if r.status == 200:
                            break
                except Exception:  # noqa: BLE001
                    time.sleep(5)

        snippet = {'mcpServers': {'flying-mcp': {
            'type': 'http', 'url': url, 'headers': {'Authorization': f'Bearer {token}'}}}}
        print('\n================ Flying MCP is public ================')
        print(f'  MCP URL:        {url}')
        print(f'  Authorization:  Bearer {token}')
        if not a.no_oauth:
            base = url[:-4] if url.endswith('/mcp') else url.rstrip('/')
            print(f'  OAuth client:   id={a.oauth_client_id}  secret={oauth_secret}')
            print(f'  OAuth metadata: {base}/.well-known/oauth-protected-resource')
            print('                  (paste URL + client id/secret if the connector asks for OAuth)')
        print(f'  Allowed roots:  {", ".join(roots)}')
        print(f'  Token file:     {TOKEN_FILE}  (delete it and restart to rotate)')
        print('  Agent config (generic MCP JSON):')
        print(json.dumps(snippet, indent=2))
        print('  Keep this terminal open and the PC awake. Ctrl-C stops everything.')
        print('=============================================================\n')
        sys.stdout.flush()
        while server.poll() is None and (tunnel is None or tunnel.poll() is None):
            time.sleep(0.5)
        return 1
    except KeyboardInterrupt:
        print('\n[flying-mcp-public] stopping ...', file=sys.stderr)
        return 0
    finally:
        _stop(tunnel)
        _stop(server)


if __name__ == '__main__':
    sys.exit(main())
