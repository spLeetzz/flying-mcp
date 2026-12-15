'''Linux bubblewrap sandbox checks (--sandbox-shell). Skips cleanly elsewhere.

Run: python tests/test_sandbox.py
'''
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

if not sys.platform.startswith('linux') or not shutil.which('bwrap'):
    print('SKIP sandbox tests (need Linux + bubblewrap)')
    sys.exit(0)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.path.join(tempfile.mkdtemp(prefix='flying-sb-'), 'root')
os.makedirs(TMP)
env = dict(os.environ)
env['PYTHONPATH'] = REPO + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
for k in list(env):
    if k.startswith(('FLYING_', 'QSM_')):
        env.pop(k, None)
proc = subprocess.Popen([sys.executable, '-m', 'flying_mcp', '--root', TMP, '--sandbox-shell'],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
threading.Thread(target=lambda: [None for _ in proc.stderr], daemon=True).start()
_id = 0
responses, stray = {}, []
cv = threading.Condition()


def reader():
    for line in proc.stdout:
        try:
            m = json.loads(line)
            ok = isinstance(m, dict) and m.get('jsonrpc') == '2.0'
        except ValueError:
            ok = False
        if not ok:
            stray.append(line)
            continue
        with cv:
            responses[m.get('id')] = m
            cv.notify_all()


threading.Thread(target=reader, daemon=True).start()


def rpc(method, params=None, timeout=90):
    global _id
    _id += 1
    i = _id
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method,
                                  'params': params or {}}) + '\n').encode())
    proc.stdin.flush()
    with cv:
        cv.wait_for(lambda: i in responses, timeout)
    return responses.pop(i)['result']


def tool(name, **args):
    return json.loads(rpc('tools/call', {'name': name, 'arguments': args})['content'][0]['text'])


results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:700]}")


rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                   'clientInfo': {'name': 't', 'version': '0'}})
r = tool('env_info')
check('env_info sandbox flags', r.get('sandbox_shell') is True and r.get('no_shell') is False
      and r.get('allow_read_anywhere') is False, {k: r.get(k) for k in ('sandbox_shell', 'no_shell', 'allow_read_anywhere')})

r = tool('run_command', command='echo sandbox-ok > inroot.txt; cat inroot.txt', cwd=TMP)
check('shell writes inside root', r.get('ok') and r['stdout'].strip() == 'sandbox-ok'
      and open(os.path.join(TMP, 'inroot.txt')).read().startswith('sandbox-ok'), r)

token_path = os.path.join(os.path.expanduser('~'), '.flying-mcp', 'http-token')
real_token = open(token_path).read().strip() if os.path.exists(token_path) else ''
r = tool('run_command', command=f'cat {token_path}', cwd=TMP)
check('shell cannot read home secrets', real_token not in (r.get('stdout') or '') + (r.get('stderr') or ''), r)

escape = os.path.join(os.path.expanduser('~'), 'flying-escape-test.txt')
if os.path.exists(escape):
    os.remove(escape)
r = tool('run_command', command=f'echo escape > {escape}', cwd=TMP)
check('shell cannot write outside roots on host', not os.path.exists(escape), (r, escape))
if os.path.exists(escape):
    os.remove(escape)

r = tool('execute_code', code=f"print(sh('cat {token_path}').stdout)")
check('code-mode sh() sandboxed too', real_token not in (r.get('stdout') or ''), r)

j = tool('start_job', command='echo job-sandbox > job.txt', cwd=TMP)['job_id']
w = tool('wait_job', job_id=j, wait_s=20)
check('background job in sandbox', w['state'] == 'exited'
      and open(os.path.join(TMP, 'job.txt')).read().startswith('job-sandbox'), w)

proc.stdin.close()
proc.wait(15)
shutil.rmtree(os.path.dirname(TMP), ignore_errors=True)
failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
sys.exit(1 if failed else 0)
