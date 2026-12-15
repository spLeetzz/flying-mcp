'''MCP streamable-HTTP transport (stateless) for remote/online agents.

One POST endpoint (/mcp, / also accepted) answers JSON-RPC with plain
application/json; notifications get 202, GET/DELETE get 405 (stateless
servers have no stream and no session to delete). Every request needs
``Authorization: Bearer <token>`` when a token is configured, and browser
Origins from non-localhost sites are refused — bind loopback and put a
tunnel (see flying_mcp.tunnel) in front for internet agents.

With `--oauth`, an embedded OAuth 2.1 authorization server (flying_mcp.oauth)
serves discovery metadata and issues tokens for hosted connectors that
require OAuth instead of a static header; the static bearer token keeps
working alongside issued access tokens.
Standard library only.
'''
from __future__ import annotations

import json
import secrets
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .. import VERSION
from ..oauth import OAuthError

MAX_BODY = 16 * 1024 * 1024


def dispatch(app, handle_msg, cancel_request, msg):
    '''One JSON-RPC message -> (status, response-dict-or-None, extra headers).'''
    def err(code, message):
        return {'jsonrpc': '2.0', 'id': None, 'error': {'code': code, 'message': message}}

    if not isinstance(msg, dict):
        return 400, err(-32600, 'invalid request'), {}
    method, mid = msg.get('method'), msg.get('id')
    if method == 'notifications/cancelled':
        rid = (msg.get('params') or {}).get('requestId')
        threading.Thread(target=cancel_request, args=(rid,), daemon=True).start()
        return 202, None, {}
    if mid is None:
        return 202, None, {}
    app.current_req.id = mid
    headers = {}
    try:
        res = handle_msg(msg)
    except LookupError as e:
        return 200, {'jsonrpc': '2.0', 'id': mid,
                     'error': {'code': -32601, 'message': f'method not found: {e}'}}, headers
    except Exception as e:  # noqa: BLE001
        return 200, {'jsonrpc': '2.0', 'id': mid,
                     'error': {'code': -32603, 'message': str(e)}}, headers
    if method == 'initialize':
        headers['Mcp-Session-Id'] = uuid.uuid4().hex
    return 200, {'jsonrpc': '2.0', 'id': mid, 'result': res}, headers


def serve_http(app, handle_msg, cancel_request):
    args = app.args
    token = args.auth_token or ''
    oauth = app.oauth
    if not token and args.host not in ('127.0.0.1', '::1', 'localhost'):
        print('flying-mcp: refusing streamable-http on a non-loopback host without '
              '--auth-token (env FLYING_AUTH_TOKEN)', file=sys.stderr)
        sys.exit(2)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, fmt, *a):
            print('[http] ' + fmt % a, file=sys.stderr)

        def _send_json(self, status, obj, headers=None):
            body = b'' if obj is None else json.dumps(
                obj, default=str, ensure_ascii=False).encode('utf-8')
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                if status >= 400:
                    # Never let a keep-alive connection be reused after an
                    # error: an unread request body would corrupt the next
                    # request parsed from this connection (seen in the wild
                    # as a 501 with the previous JSON glued to "GET").
                    self.send_header('Connection', 'close')
                    self.close_connection = True
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != 'HEAD':
                    self.wfile.write(body)
            except OSError:
                pass

        def _send_html(self, status, text, headers=None):
            body = text.encode('utf-8')
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
            except OSError:
                pass

        def _public_base(self):
            configured = (getattr(args, 'public_url', '') or '').rstrip('/')
            if configured:
                return configured
            host = self.headers.get('X-Forwarded-Host') or self.headers.get('Host') or \
                f'{args.host}:{args.port}'
            proto = self.headers.get('X-Forwarded-Proto') or \
                ('https' if host.endswith('.trycloudflare.com') else 'http')
            return f'{proto}://{host}'

        def _challenge(self):
            if oauth is None:
                return 'Bearer'
            return (f'Bearer resource_metadata="{self._public_base()}/.well-known/'
                    f'oauth-protected-resource", scope="{" ".join(oauth.scopes)}"')

        def _bearer(self):
            auth = self.headers.get('Authorization', '')
            return auth[7:].strip() if auth[:7].lower() == 'bearer ' else ''

        def _oauth_error(self, e):
            return self._send_json(e.status, e.body())

        def _form(self, raw):
            parsed = parse_qs(raw.decode('utf-8', 'replace'), keep_blank_values=True)
            return {k: v[0] for k, v in parsed.items()}

        def _discard_body(self):
            '''Consume an unread request body so keep-alive stays framed correctly.'''
            try:
                if self.headers.get('Content-Length') or \
                        'chunked' in (self.headers.get('Transfer-Encoding') or '').lower():
                    self._read_body()
            except (ValueError, OSError):
                self.close_connection = True

        def _guard(self):
            origin = self.headers.get('Origin')
            if origin and urlparse(origin).hostname not in ('127.0.0.1', 'localhost', '::1'):
                self._discard_body()
                self._send_json(403, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32600, 'message': 'forbidden origin'}})
                return False
            presented = self._bearer()
            if token and presented and secrets.compare_digest(presented, token):
                return True
            if oauth is not None:
                rec = oauth.validate_access(presented) if presented else None
                if rec and (not rec.get('scope') or
                            set(rec['scope'].split()) & set(oauth.scopes)):
                    return True
                app.cfg.audit('http_auth', ok=False, path=urlparse(self.path).path)
                self._discard_body()
                self._send_json(401, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32600, 'message': 'unauthorized'}},
                    {'WWW-Authenticate': self._challenge()})
                return False
            if token:
                app.cfg.audit('http_auth', ok=False, path=urlparse(self.path).path)
                self._discard_body()
                self._send_json(401, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32600, 'message': 'unauthorized'}}, {'WWW-Authenticate': 'Bearer'})
                return False
            return True

        def _read_body(self):
            if 'chunked' in (self.headers.get('Transfer-Encoding') or '').lower():
                chunks, total = [], 0
                while True:
                    size = int(self.rfile.readline(65536).split(b';')[0].strip(), 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline(65536)
                            if trailer in (b'\r\n', b'\n', b''):
                                break
                        break
                    total += size
                    if total > MAX_BODY:
                        raise ValueError('body too large')
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline(65536)
                return b''.join(chunks)
            n = int(self.headers.get('Content-Length') or 0)
            if n > MAX_BODY:
                raise ValueError('body too large')
            return self.rfile.read(n) if n else b''

        def do_GET(self):
            path = urlparse(self.path).path
            if path == '/healthz':
                return self._send_json(200, {'ok': True})
            if oauth is not None:
                base = self._public_base()
                if path.rstrip('/') in ('/.well-known/oauth-protected-resource',
                                        '/.well-known/oauth-protected-resource/mcp'):
                    return self._send_json(200, oauth.protected_resource(base))
                if path in ('/.well-known/oauth-authorization-server',
                            '/.well-known/openid-configuration'):
                    return self._send_json(200, oauth.authorization_server(base))
                if path == '/oauth/authorize':
                    q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
                    try:
                        params = oauth.begin_authorize(q)
                    except OAuthError as e:
                        return self._oauth_error(e)
                    return self._send_html(200, oauth.consent_page(params))
            if path == '/':
                info = {'name': 'flying-mcp', 'version': VERSION,
                        'transport': 'streamable-http', 'endpoint': '/mcp',
                        'auth_required': bool(token) or oauth is not None,
                        'oauth': oauth is not None}
                if oauth is not None:
                    info['authorization_servers'] = [self._public_base()]
                return self._send_json(200, info)
            if not self._guard():
                return
            self._discard_body()
            return self._send_json(405, {'jsonrpc': '2.0', 'id': None, 'error': {
                'code': -32600, 'message': 'stateless server: GET stream not supported'}})

        do_HEAD = do_GET

        def do_DELETE(self):
            if self._guard():
                self._discard_body()
                self._send_json(405, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32600, 'message': 'stateless server: no sessions to delete'}})

        def _oauth_post(self, path):
            try:
                raw = self._read_body()
            except (ValueError, OSError) as e:
                return self._send_json(400, {'error': 'invalid_request',
                                             'error_description': f'bad body: {e}'})
            auth = self.headers.get('Authorization', '')
            try:
                if path == '/oauth/register':
                    try:
                        params = json.loads(raw.decode('utf-8')) if raw else {}
                    except (ValueError, UnicodeDecodeError):
                        return self._send_json(400, {'error': 'invalid_client_metadata',
                                                     'error_description': 'body must be JSON'})
                    return self._send_json(201, oauth.register(params))
                form = self._form(raw)
                if path == '/oauth/token':
                    return self._send_json(200, oauth.token_request(form, auth))
                if path == '/oauth/revoke':
                    oauth.revoke(form, auth)
                    return self._send_json(200, {})
                if path == '/oauth/authorize':
                    location = oauth.complete_authorize(form)
                    return self._send_json(302, None, {'Location': location})
            except OAuthError as e:
                return self._oauth_error(e)
            return self._send_json(404, {'error': 'not found'})

        def do_POST(self):
            path = urlparse(self.path).path
            if oauth is not None and path in ('/oauth/register', '/oauth/token',
                                              '/oauth/revoke', '/oauth/authorize'):
                return self._oauth_post(path)
            if path not in ('/mcp', '/'):
                self._discard_body()
                return self._send_json(404, {'error': 'not found; POST MCP messages to /mcp'})
            if not self._guard():
                return
            try:
                raw = self._read_body()
            except (ValueError, OSError) as e:
                return self._send_json(400, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32700, 'message': f'bad body: {e}'}})
            try:
                msg = json.loads(raw.decode('utf-8')) if raw else None
            except (ValueError, UnicodeDecodeError):
                return self._send_json(400, {'jsonrpc': '2.0', 'id': None, 'error': {
                    'code': -32700, 'message': 'parse error'}})
            if isinstance(msg, list):
                outs, headers = [], {}
                for m in msg:
                    _, obj, h = dispatch(app, handle_msg, cancel_request, m)
                    headers.update(h)
                    if obj is not None:
                        outs.append(obj)
                return self._send_json(200 if outs else 202, outs or None, headers)
            status, obj, headers = dispatch(app, handle_msg, cancel_request, msg)
            return self._send_json(status, obj, headers)

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print(f'flying-mcp HTTP (streamable, stateless) on http://{args.host}:{args.port}/mcp '
          f'auth={"bearer" if token else "none (loopback only)"}'
          f'{" oauth=on(client=" + oauth.static_client_id + ")" if oauth is not None else ""}',
          file=sys.stderr)
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.shutdown()
