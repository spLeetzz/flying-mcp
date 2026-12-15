'''Base-tool checks 1-12 plus v0.3.0 checks a-j. Run: .venv\\Scripts\\python.exe test_base_tools.py'''
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = os.path.join(HERE, '_t_base')
os.makedirs(TMP, exist_ok=True)
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(HERE), 'flying_mcp', 'server.py'), '--root', HERE],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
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
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params or {}}) + '\n').encode())
    proc.stdin.flush()
    with cv:
        cv.wait_for(lambda: i in responses, timeout)
    return responses.pop(i)['result']


RAW = []


def tool(name, **args):
    r = rpc('tools/call', {'name': name, 'arguments': args})
    RAW.append(r)
    return json.loads(r['content'][0]['text'])


results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:600]}")


def p(name):
    return os.path.join(TMP, name)


rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '0'}})

# ---- 1-12 base tools ----
names = [t['name'] for t in rpc('tools/list')['tools']]
check(1, {'run_command', 'start_job', 'job_status', 'wait_job', 'read_job_output', 'list_jobs', 'stop_job',
          'read_file', 'write_file', 'edit_file', 'search_files', 'env_info'} <= set(names), names)
r = tool('run_command', command='Write-Output hello')
check(2, r.get('ok') and r['stdout'].strip() == 'hello' and r['exit_code'] == 0, r)
r = tool('run_command', command='dir', cwd='C:\\Windows')
check(3, r.get('ok') is False and 'blocked' in r['error'], r)
r = tool('run_command', command='shutdown /s /t 0')
check(4, r.get('ok') is False and 'deny list' in r['error'], r)
r = tool('run_command', command='Start-Sleep 5', timeout_s=1)
check(5, r.get('timed_out') is True and r['duration_ms'] < 8000, r)
j = tool('start_job', command='1..3 | % { Write-Output "line$_" }')['job_id']
w = tool('wait_job', job_id=j, wait_s=20)
check(6, w['state'] == 'exited' and w['exit_code'] == 0 and 'line3' in w['tail'], w)
o = tool('read_job_output', job_id=j, grep='line2')
check(7, o['matches'] == 1, o)
j2 = tool('start_job', command='Start-Sleep 60')['job_id']
s = tool('stop_job', job_id=j2)
check(8, s['state'] == 'killed' and not s['running'], s)
check(9, any(x['job_id'] == j for x in tool('list_jobs')['jobs']))
f = p('a.txt')
tool('write_file', path=f, text='one\ntwo\nthree\n')
r = tool('read_file', path=f, start_line=2, limit=1)
check(10, r['text'] == 'two' and tool('read_file', path=f, line_numbers=True)['text'].startswith('     1\tone'), r)
r = tool('edit_file', path=f, old='two', new='TWO')
check(11, r.get('ok') and '-two' in r['diff'] and '+TWO' in r['diff'], r)
r = tool('search_files', pattern='TWO', path=TMP)
check(12, r['count'] == 1 and r['engine'] in ('rg', 'python'), r)

# ---- a. exit codes ----
r1 = tool('run_command', command='cmd /c exit 7')
r2 = tool('run_command', command='exit 7', shell='cmd')
check('a', r1.get('exit_code') == 7 and r2.get('exit_code') == 7, (r1, r2))

# ---- b. quoting ----
r1 = tool('run_command', command='Write-Output \'a "b" c\'')
r2 = tool('run_command', command='git log -1 --format="%h %s"', cwd=HERE)
r3 = tool('run_command', command='echo "a b"', shell='cmd')
git_ok = r2.get('ok') or 'not a git repository' in (r2.get('stderr') or '')
check('b', r1['stdout'].strip() == 'a "b" c' and git_ok and r3['stdout'].strip() == '"a b"', (r1, r2, r3))

# ---- c. env + ANSI ----
r = tool('run_command', command='Write-Output $env:CI; Write-Output "$([char]27)[31mred$([char]27)[0m"')
check('c', r['stdout'].split() == ['1', 'red'] and '\x1b' not in r['stdout'], r)


# ---- d. start /b grandchild killed ----
def pings():
    out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq ping.exe', '/FO', 'CSV', '/NH'],
                         capture_output=True, text=True).stdout
    return out.count('ping.exe')


before = pings()
t0 = time.time()
r = tool('run_command', command='cmd /c "start /b ping -n 100 127.0.0.1"', timeout_s=3)
el = time.time() - t0
time.sleep(1)
check('d', el < 8 and pings() <= before, (el, pings(), before, r))

# ---- e. binary / cp1252 / mixed endings ----
open(p('bin.dat'), 'wb').write(b'abc\0def old')
r = tool('edit_file', path=p('bin.dat'), old='old', new='new')
e1 = r.get('ok') is False and 'binary' in r['error']
open(p('cp.txt'), 'wb').write(b'caf\xe9 one\r\nline two\r\n')
tool('edit_file', path=p('cp.txt'), old='one', new='ONE')
e2 = open(p('cp.txt'), 'rb').read() == b'caf\xe9 ONE\r\nline two\r\n'
open(p('mix.txt'), 'wb').write(b'a\nb\r\nc\nd\r\ne\n')
r = tool('edit_file', path=p('mix.txt'), old='c', new='C')
changed = [ln for ln in r.get('diff', '').splitlines() if ln[:1] in '+-' and not ln.startswith(('+++', '---'))]
e3 = open(p('mix.txt'), 'rb').read() == b'a\nb\r\nC\nd\r\ne\n' and len(changed) == 2
check('e', e1 and e2 and e3, (e1, e2, e3, r))

# ---- f. edit while file is held open ----
fh = p('held.txt')
open(fh, 'w').write('x = 1\n')


def hold():
    with open(fh, 'rb'):
        time.sleep(0.2)


th = threading.Thread(target=hold)
th.start()
time.sleep(0.02)
r = tool('edit_file', path=fh, old='x = 1', new='x = 2')
th.join()
check('f', r.get('ok') and open(fh).read() == 'x = 2\n', r)

# ---- g. no root -> exit 2 ----
env = {k: v for k, v in os.environ.items() if k != 'QSM_ROOTS'}
g = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), 'flying_mcp', 'server.py')], input=b'', capture_output=True, env=env,
                   timeout=30)
check('g', g.returncode == 2 and b'no allowed roots' in g.stderr and g.stdout == b'', g)

# ---- h. byte paging over multi-byte output ----
script = p('mb.py')
open(script, 'w').write('import sys\nsys.stdout.write("\\u00e9\\u20ac\\U0001F600x" * 700)\n')
j = tool('start_job', command=f"& '{sys.executable}' '{script}'")['job_id']
tool('wait_job', job_id=j, wait_s=30)
full = open(tool('job_status', job_id=j)['log_path'], 'rb').read().decode('utf-8')
parts, off = [], 0
for _ in range(5000):
    o = tool('read_job_output', job_id=j, offset=off, max_bytes=7)
    parts.append(o['text'])
    if o['eof'] or o['next_offset'] == off:
        break
    off = o['next_offset']
check('h', ''.join(parts) == full and len(full) > 1000, (len(''.join(parts)), len(full)))

# ---- i. structuredContent mirrors the JSON text (v0.6.0 shape) ----
check('i', RAW and all(x.get('structuredContent') == json.loads(x['content'][0]['text']) for x in RAW))

# ---- j. stdout clean ----
time.sleep(0.5)
check('j', not stray, stray[:5])

proc.stdin.close()
proc.wait(15)
for n in os.listdir(TMP):
    try:
        os.remove(os.path.join(TMP, n))
    except OSError:
        pass
failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
