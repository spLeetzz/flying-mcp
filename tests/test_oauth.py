'''Checks for the embedded OAuth 2.1 server (--oauth): discovery, DCR,
authorization-code + PKCE with consent, refresh rotation, client credentials.

Run: python tests/test_oauth.py
'''
import base64
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(tempfile.mkdtemp(prefix='flying-o-'), 'root')
os.makedirs(ROOT)
STORE = os.path.join(tempfile.mkdtemp(prefix='flying-os-'), 'oauth-clients.json')
STATIC = 'static-token-' + 's' * 24
SECRET = 'client-secret-' + 'c' * 24
CLIENT_ID = 'test-client'

sock = socket.socket(); sock.bind(('127.0.0.1', 0)); PORT = sock.getsockname()[1]; sock.close()
BASE = f'http://127.0.0.1:{PORT}'

env = dict(os.environ)
env['PYTHONPATH'] = REPO + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
for k in list(env):
    if k.startswith(('FLYING_', 'QSM_')):
        env.pop(k, None)
proc = subprocess.Popen([sys.executable, '-m', 'flying_mcp', '--transport', 'streamable-http',
                         '--host', '127.0.0.1', '--port', str(PORT), '--auth-token', STATIC,
                         '--oauth', '--oauth-client-id', CLIENT_ID,
                         '--oauth-client-secret', SECRET, '--oauth-store', STORE,
                         '--root', ROOT],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
err_lines = []
threading.Thread(target=lambda: [err_lines.append(l) for l in proc.stderr], daemon=True).start()

results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:700]}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(NoRedirect)


def req(method, path, body=None, headers=None, form=None, basic=None, bearer=None):
    data = None
    hdrs = dict(headers or {})
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs['Content-Type'] = 'application/x-www-form-urlencoded'
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs['Content-Type'] = 'application/json'
    if basic:
        hdrs['Authorization'] = 'Basic ' + base64.b64encode(basic.encode()).decode()
    if bearer:
        hdrs['Authorization'] = f'Bearer {bearer}'
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=hdrs)
    try:
        with opener.open(r, timeout=30) as resp:
            return resp.status, resp.headers, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode('utf-8', 'replace')


def jbody(text):
    try:
        return json.loads(text)
    except ValueError:
        return {}


def tools_list(token=None):
    return req('POST', '/mcp', bearer=token,
               body={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge


try:
    deadline = time.time() + 30
    up = False
    while time.time() < deadline and proc.poll() is None:
        try:
            s, _, b = req('GET', '/healthz')
            up = s == 200
            break
        except Exception:
            time.sleep(0.3)
    check('server up', up, b''.join(err_lines[-10:]).decode('utf-8', 'replace'))

    s, _, b = req('GET', '/.well-known/oauth-protected-resource')
    prm = jbody(b)
    check('protected resource metadata', s == 200 and prm.get('resource') == BASE + '/mcp'
          and prm.get('authorization_servers') == [BASE]
          and 'mcp:tools' in prm.get('scopes_supported', []), (s, prm))

    s, _, b = req('GET', '/.well-known/oauth-authorization-server')
    asm = jbody(b)
    check('AS metadata', s == 200 and asm.get('issuer') == BASE
          and asm.get('token_endpoint') == BASE + '/oauth/token'
          and asm.get('registration_endpoint') == BASE + '/oauth/register'
          and 'S256' in asm.get('code_challenge_methods_supported', []), (s, asm))

    s, h, _ = tools_list()
    check('no-auth 401 carries resource_metadata', s == 401
          and 'resource_metadata="' in (h.get('WWW-Authenticate') or '')
          and BASE in h.get('WWW-Authenticate', ''), (s, h.get('WWW-Authenticate')))

    s, _, _ = tools_list(STATIC)
    check('static bearer still works', s == 200, s)

    # ---- dynamic client registration ----
    s, _, b = req('POST', '/oauth/register', body={
        'client_name': 'Test Agent', 'redirect_uris': ['https://client.example/callback']})
    dcr = jbody(b)
    check('DCR register', s == 201 and dcr.get('client_id') and dcr.get('client_secret'), (s, dcr))
    cid, csecret = dcr.get('client_id', ''), dcr.get('client_secret', '')

    s, _, b = req('POST', '/oauth/register', body={'client_name': 'no-redirect'})
    check('DCR requires redirect_uris for code clients', s == 400, (s, b))

    REDIR = 'https://client.example/callback'

    def authorize_post(password, action='approve', verifier_challenge=None):
        verifier, challenge = verifier_challenge or pkce()
        form = {'response_type': 'code', 'client_id': cid, 'redirect_uri': REDIR,
                'state': 'xyz', 'code_challenge': challenge, 'code_challenge_method': 'S256',
                'scope': 'mcp:tools', 'action': action, 'approval_password': password}
        if action == 'approve':
            form.pop('action', None)
            form['action'] = 'approve'
        return verifier, req('POST', '/oauth/authorize', form=form)

    verifier, _ = pkce()
    q = urllib.parse.urlencode({'response_type': 'code', 'client_id': cid, 'redirect_uri': REDIR,
                                'state': 'xyz', 'code_challenge': pkce()[1],
                                'code_challenge_method': 'S256', 'scope': 'mcp:tools'})
    s, h, b = req('GET', f'/oauth/authorize?{q}')
    check('consent page', s == 200 and 'approval_password' in b and 'Test Agent' in b, (s, b[:200]))

    s, _, b = req('GET', '/oauth/authorize?' + urllib.parse.urlencode(
        {'response_type': 'code', 'client_id': 'nope', 'redirect_uri': REDIR}))
    check('authorize unknown client rejected', s == 400, (s, b))

    v1, (s, h, b) = authorize_post('wrong-password')
    check('wrong approval password -> 403', s == 403, (s, b[:150]))

    v1, (s, h, b) = authorize_post(STATIC, action='deny')
    loc = h.get('Location') or ''
    check('deny redirects with error', s == 302 and 'error=access_denied' in loc and 'state=xyz' in loc, (s, loc))

    # code 1: exchange with WRONG verifier (consumes the code), then a fresh code succeeds
    verifier, challenge = pkce()
    _, (s, h, _) = authorize_post(STATIC, verifier_challenge=(verifier, challenge))
    code1 = urllib.parse.parse_qs(urllib.parse.urlparse(h.get('Location') or '').query).get('code', [''])[0]
    check('authorize issues code', s == 302 and bool(code1), (s, h.get('Location')))
    s, _, b = req('POST', '/oauth/token', basic=f'{cid}:{csecret}',
                  form={'grant_type': 'authorization_code', 'code': code1, 'redirect_uri': REDIR,
                        'code_verifier': 'wrong-verifier-value-that-is-long-enough-1234567890'})
    check('wrong PKCE verifier rejected', s == 400 and jbody(b).get('error') == 'invalid_grant', (s, b))

    verifier, challenge = pkce()
    _, (s, h, _) = authorize_post(STATIC, verifier_challenge=(verifier, challenge))
    code2 = urllib.parse.parse_qs(urllib.parse.urlparse(h.get('Location') or '').query).get('code', [''])[0]
    s, _, b = req('POST', '/oauth/token', basic=f'{cid}:{csecret}',
                  form={'grant_type': 'authorization_code', 'code': code2, 'redirect_uri': REDIR,
                        'code_verifier': verifier})
    toks = jbody(b)
    check('code exchange issues tokens', s == 200 and toks.get('access_token')
          and toks.get('refresh_token') and toks.get('token_type') == 'Bearer', (s, toks))
    access, refresh = toks.get('access_token', ''), toks.get('refresh_token', '')

    s, _, _ = tools_list(access)
    check('OAuth access token works on /mcp', s == 200, s)

    s, _, b = req('POST', '/oauth/token', basic=f'{cid}:{csecret}',
                  form={'grant_type': 'refresh_token', 'refresh_token': refresh})
    toks2 = jbody(b)
    check('refresh rotates', s == 200 and toks2.get('access_token') and toks2.get('access_token') != access, (s, toks2))
    s, _, b = req('POST', '/oauth/token', basic=f'{cid}:{csecret}',
                  form={'grant_type': 'refresh_token', 'refresh_token': refresh})
    check('old refresh reuse rejected', s == 400, (s, b))
    s, _, _ = tools_list(toks2.get('access_token', ''))
    check('rotated access works', s == 200, s)

    # ---- client credentials (static client from the connector form) ----
    s, _, b = req('POST', '/oauth/token', basic=f'{CLIENT_ID}:{SECRET}',
                  form={'grant_type': 'client_credentials', 'scope': 'mcp:tools'})
    cc = jbody(b)
    check('client_credentials issues token', s == 200 and cc.get('access_token')
          and 'refresh_token' not in cc, (s, cc))
    s, _, _ = tools_list(cc.get('access_token', ''))
    check('client-credentials token works', s == 200, s)
    s, _, b = req('POST', '/oauth/token', basic=f'{CLIENT_ID}:wrong-secret',
                  form={'grant_type': 'client_credentials'})
    check('wrong client secret -> 401 invalid_client', s == 401 and jbody(b).get('error') == 'invalid_client', (s, b))

    # ---- revoke ----
    s, _, _ = req('POST', '/oauth/revoke', basic=f'{CLIENT_ID}:{SECRET}',
                  form={'token': cc.get('access_token', ''), 'token_type_hint': 'access_token'})
    s2, _, _ = tools_list(cc.get('access_token', ''))
    check('revoked token rejected', s == 200 and s2 == 401, (s, s2))

    # ---- issued tokens survive a server restart (persisted store) ----
    s, _, b = req('POST', '/oauth/token', basic=f'{CLIENT_ID}:{SECRET}',
                  form={'grant_type': 'client_credentials', 'scope': 'mcp:tools'})
    persist_token = jbody(b).get('access_token', '')
    check('pre-restart token minted', s == 200 and bool(persist_token), (s, b))
    proc.terminate()
    proc.wait(timeout=10)
    proc = subprocess.Popen([sys.executable, '-m', 'flying_mcp', '--transport', 'streamable-http',
                             '--host', '127.0.0.1', '--port', str(PORT), '--auth-token', STATIC,
                             '--oauth', '--oauth-client-id', CLIENT_ID,
                             '--oauth-client-secret', SECRET, '--oauth-store', STORE,
                             '--root', ROOT],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    threading.Thread(target=lambda: [err_lines.append(l) for l in proc.stderr], daemon=True).start()
    deadline = time.time() + 30
    while time.time() < deadline and proc.poll() is None:
        try:
            s, _, _ = req('GET', '/healthz')
            if s == 200:
                break
        except Exception:
            time.sleep(0.3)
    s, _, _ = tools_list(persist_token)
    check('access token survives restart', s == 200, s)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(os.path.dirname(ROOT), ignore_errors=True)
    shutil.rmtree(os.path.dirname(STORE), ignore_errors=True)

failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
sys.exit(1 if failed else 0)
