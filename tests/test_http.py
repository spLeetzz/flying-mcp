'''Cross-platform checks for the streamable-HTTP transport (auth, tools, code mode).

Run: python tests/test_http.py
'''
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_WIN = os.name == 'nt'
ROOT = os.path.join(tempfile.mkdtemp(prefix='flying-h-'), 'root')
os.makedirs(ROOT)
with open(os.path.join(ROOT, 'hello.txt'), 'w', encoding='utf-8') as f:
    f.write('hello from http\n')

sock = socket.socket()
sock.bind(('127.0.0.1', 0))
PORT = sock.getsockname()[1]
sock.close()

TOKEN = 'test-token-' + 'x' * 32
env = dict(os.environ)
env['PYTHONPATH'] = REPO + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
for k in ('FLYING_ROOTS', 'QSM_ROOTS', 'FLYING_AUTH_TOKEN', 'QSM_AUTH_TOKEN'):
    env.pop(k, None)
proc = subprocess.Popen([sys.executable, '-m', 'flying_mcp', '--transport', 'streamable-http',
                         '--host', '127.0.0.1', '--port', str(PORT), '--auth-token', TOKEN,
                         '--root', ROOT],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
threading_err = []


def drain():
    for line in proc.stderr:
        threading_err.append(line)


import threading
threading.Thread(target=drain, daemon=True).start()

BASE = f'http://127.0.0.1:{PORT}'
results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:700]}")


def post(path, payload, token=None, headers_extra=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else b''
    req = urllib.request.Request(BASE + path, data=data, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Accept', 'application/json, text/event-stream')
    if token:
        req.add_header('Authorization', f'Bearer {token}')
    for k, v in (headers_extra or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode('utf-8', 'replace')


def rpc(method, params=None, token=TOKEN, rid=1):
    status, headers, body = post('/mcp', {'jsonrpc': '2.0', 'id': rid, 'method': method,
                                          'params': params or {}}, token=token)
    return status, headers, (json.loads(body) if body else {})


try:
    deadline = time.time() + 30
    up = False
    while time.time() < deadline and proc.poll() is None:
        try:
            with urllib.request.urlopen(BASE + '/healthz', timeout=3) as r:
                up = r.status == 200 and json.loads(r.read()) == {'ok': True}
                break
        except Exception:
            time.sleep(0.3)
    check('healthz up', up, b''.join(threading_err[-20:]).decode('utf-8', 'replace'))

    status, _, _ = rpc('tools/list', token=None)
    check('no token -> 401', status == 401, status)
    status, _, _ = rpc('tools/list', token='wrong')
    check('wrong token -> 401', status == 401, status)

    status, headers, body = rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                               'clientInfo': {'name': 't', 'version': '0'}})
    check('initialize', status == 200 and body['result']['serverInfo']['name'] == 'flying-mcp'
          and 'Mcp-Session-Id' in headers, (status, headers, body))

    status, _, body = rpc('tools/list', rid=2)
    names = [t['name'] for t in body['result']['tools']]
    defs = {t['name']: t for t in body['result']['tools']}
    check('tools/list', 'read_file' in names and 'execute_code' in names, names)
    check('tools/list rich shape', defs['read_file'].get('title') == 'Read File'
          and defs['read_file']['annotations']['readOnlyHint'] is True
          and defs['read_file'].get('outputSchema', {}).get('type') == 'object', defs['read_file'])

    status, _, body = rpc('tools/call', {'name': 'read_file', 'arguments': {
        'path': os.path.join(ROOT, 'hello.txt')}}, rid=3)
    text = json.loads(body['result']['content'][0]['text'])
    check('read_file over http', status == 200 and text['text'].strip() == 'hello from http', text)
    check('structuredContent over http', body['result'].get('structuredContent') == text, body['result'].get('structuredContent'))

    status, _, body = rpc('tools/call', {'name': 'execute_code', 'arguments': {
        'code': "print(sh('echo hi').stdout)"}}, rid=4)
    cres = json.loads(body['result']['content'][0]['text'])
    check('execute_code over http', cres['ok'] and cres['stdout'].strip() == 'hi', cres)

    # notification -> 202, no id
    status, _, body = post('/mcp', {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, token=TOKEN)
    check('notification 202', status == 202, (status, body))

    # browser Origin from a foreign site -> 403
    status, _, _ = post('/mcp', {'jsonrpc': '2.0', 'id': 9, 'method': 'tools/list', 'params': {}},
                        token=TOKEN, headers_extra={'Origin': 'https://evil.example.com'})
    check('foreign Origin -> 403', status == 403, status)

    # GET on /mcp -> 405 (stateless)
    req = urllib.request.Request(BASE + '/mcp', method='GET')
    req.add_header('Authorization', f'Bearer {TOKEN}')
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            get_status = r.status
    except urllib.error.HTTPError as e:
        get_status = e.code
    check('GET /mcp -> 405', get_status == 405, get_status)

    # Regression: a 401'd POST must not leave its body in the stream to corrupt
    # the next request on a reused keep-alive connection (the authorize-page
    # 501: "Unsupported method ('{...initialize...}GET')").
    import http.client
    conn = http.client.HTTPConnection('127.0.0.1', PORT, timeout=15)
    payload = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                          'params': {'protocolVersion': '2025-11-25', 'capabilities': {},
                                     'clientInfo': {'name': 'mcp', 'version': '0.1.0'}}})
    conn.request('POST', '/mcp', body=payload, headers={'Content-Type': 'application/json'})
    resp = conn.getresponse(); resp.read()
    first = resp.status
    conn.request('GET', '/healthz')
    resp2 = conn.getresponse(); body2 = resp2.read()
    conn.close()
    check('keep-alive survives 401 with body', first == 401 and resp2.status == 200,
          (first, resp2.status, body2[:100]))
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(os.path.dirname(ROOT), ignore_errors=True)

failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
sys.exit(1 if failed else 0)
