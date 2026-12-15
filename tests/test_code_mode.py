'''Acceptance checks 13-23 for code mode. Run: .venv\\Scripts\\python.exe test_code_mode.py'''
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(HERE), 'flying_mcp', 'server.py'), '--root', HERE],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
_id = 0
responses = {}
stray = []
cv = threading.Condition()


def reader():
    for line in proc.stdout:
        try:
            m = json.loads(line)
        except ValueError:
            stray.append(line)
            continue
        if 'id' not in m:
            stray.append(line)
        with cv:
            responses[m.get('id')] = m
            cv.notify_all()


threading.Thread(target=reader, daemon=True).start()


def rpc(method, params=None, timeout=60):
    global _id
    _id += 1
    i = _id
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params or {}}) + '\n').encode())
    proc.stdin.flush()
    with cv:
        cv.wait_for(lambda: i in responses, timeout)
    return responses.pop(i)['result']


def tool(name, **args):
    return json.loads(rpc('tools/call', {'name': name, 'arguments': args}, 90)['content'][0]['text'])


def code(src, **kw):
    return tool('execute_code', code=src, **kw)


results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else info}")


rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '0'}})
names = [t['name'] for t in rpc('tools/list')['tools']]
check('tools', len(names) == 16 and 'apply_patch' in names and 'execute_code' in names, names)

r = code("print(sh('git --version').stdout)")
check(13, 'git version' in r['stdout'], r)

code('x = 41')
r = code('print(x + 1)')
check('14a', r['stdout'].strip() == '42', r)
tool('reset_session')
r = code('print(x)')
check('14b', not r['ok'] and r['error']['type'] == 'NameError', r)

r = code('while True: pass', timeout_s=3)
pid_gone = True
info = tool('env_info')['code_mode']['sessions']
check('15a', r['timed_out'] and not any(s['name'] == 'default' for s in info), (r, info))
r = code('print(1)')
check('15b', r['ok'] and r['session_reset'], r)

r = code('1/0')
check(16, not r['ok'] and 'ZeroDivisionError' in r['error']['traceback'] and tool('env_info'), r)

for label, src in [('17a', r"open(r'C:\Windows\t.txt','w')"),
                   ('17b', "import subprocess; subprocess.run('dir', shell=True)"),
                   ('17c', "import os; os.system('dir')")]:
    r = code(src)
    check(label, not r['ok'] and r['error']['type'] == 'SafetyError', r)

r = code("j = start_job('ping -n 30 127.0.0.1'); result(j); import time\nwhile True: pass", timeout_s=3)
jid = r.get('result')
if not jid:
    r2 = code("result(start_job('ping -n 30 127.0.0.1'))")
    jid = r2['result']
    code('while True: pass', timeout_s=2)
jobs = tool('list_jobs')['jobs']
check(18, any(j['job_id'] == jid and j['running'] for j in jobs), (jid, jobs))
tool('stop_job', job_id=jid)

r = code("sh('shutdown /s')")
check(19, not r['ok'] and 'deny list' in r['error']['message'], r)

r = code("print('x' * 5_000_000)")
check(20, 'truncated' in r['stdout'] and r['full_output_path'] and len(r['stdout']) < 40000, len(r['stdout']))

r = code("result({'errors': 3})")
check(21, r['result'] == {'errors': 3}, r)

p = os.path.join(HERE, 'tmp_edit.txt').replace('\\', '/')
r = code(f"write('{p}', 'hello world\\nfoo bar\\n'); str_replace('{p}', 'hello wrld', 'x')")
os.remove(p)
check(22, not r['ok'] and r['error']['type'] == 'EditError' and 'similarity' in r['error']['message'], r)

r = code("import sys; sys.__stdout__.write('LEAK\\n'); print('LEAK')")
time.sleep(0.5)
check(23, not stray, stray)

tool('reset_session', all=True)
proc.stdin.close()
proc.wait(10)
failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
