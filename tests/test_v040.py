'''v0.4.0 checks: patch, locks, fuzzy edit, did-you-mean, literal grep, truncated, background_on_timeout.
Run: .venv\\Scripts\\python.exe test_v040.py'''
import json
import os
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'flying_mcp'))
import safety  # noqa: E402
from safety import EditError  # noqa: E402

TMP = os.path.join(HERE, '_t_v040')
shutil.rmtree(TMP, ignore_errors=True)
os.makedirs(TMP)
results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:600]}")


def p(*a):
    return os.path.join(TMP, *a)


def wr(name, text, nl='\n'):
    with open(p(name), 'wb') as f:
        f.write(text.replace('\n', nl).encode())


def rd(name):
    with open(p(name), 'rb') as f:
        return f.read().decode()


res = lambda x: x if os.path.isabs(x) else p(x)  # noqa: E731
chk = lambda x: x  # noqa: E731

# ---- patch ----
wr('a.py', 'def greet():\n    print("Hi")\n\nx = 1\n')
wr('b.txt', 'one\ntwo\nthree\n', '\r\n')
wr('old.txt', 'bye\n')
r = safety.apply_patch('''*** Begin Patch
*** Add File: new/hello.txt
+Hello world
*** Update File: a.py
@@ def greet():
-    print("Hi")
+    print("Hello")
*** Update File: b.txt
 one
-two
+TWO
*** Delete File: old.txt
*** End Patch''', res, chk)
check('p1 multi-file', rd('new/hello.txt') == 'Hello world\n' and 'print("Hello")' in rd('a.py')
      and not os.path.exists(p('old.txt')), r)
check('p2 crlf kept', rd('b.txt') == 'one\r\nTWO\r\nthree\r\n', repr(rd('b.txt')))
before = (rd('a.py'), rd('b.txt'))
try:
    safety.apply_patch('''*** Begin Patch
*** Update File: a.py
-x = 1
+x = 2
*** Update File: b.txt
-nope
+zzz
*** End Patch''', res, chk)
    check('p3 all-or-nothing', False, 'no error')
except EditError as e:
    check('p3 all-or-nothing', (rd('a.py'), rd('b.txt')) == before and 'hunk 1 did not match' in str(e), e)
r = safety.apply_patch('''*** Begin Patch
*** Update File: a.py
*** Move to: src/main.py
-x = 1
+x = 3
*** End Patch''', res, chk)
check('p4 move', not os.path.exists(p('a.py')) and 'x = 3' in rd('src/main.py'), r)
wr('foo.ts', 'let a = 1\n')
r = safety.apply_patch('*** Begin Patch\n*** Update File: foo.ts\n*** Move to: Foo.ts\n*** End Patch', res, chk)
check('p5 case-only rename', 'Foo.ts' in os.listdir(TMP) and 'foo.ts' not in os.listdir(TMP)
      and rd('Foo.ts') == 'let a = 1\n', os.listdir(TMP))
r = safety.apply_patch('*** Begin Patch\n*** Update File: Foo.ts\n-let a = 1\n+let a = 9\n*** End Patch', res, chk,
                       dry_run=True)
check('p6 dry run', rd('Foo.ts') == 'let a = 1\n' and '+let a = 9' in r['diff'], r)
# rollback on a write failure
real = safety._atomic_write_bytes
calls = {'n': 0}


def flaky(path, data):
    calls['n'] += 1
    if calls['n'] == 2:
        raise OSError('disk full (simulated)')
    real(path, data)


wr('r1.txt', 'r1\n')
wr('r2.txt', 'r2\n')
safety._atomic_write_bytes = flaky
try:
    safety.apply_patch('*** Begin Patch\n*** Update File: r1.txt\n-r1\n+R1\n*** Update File: r2.txt\n-r2\n+R2\n'
                       '*** End Patch', res, chk)
    check('p7 rollback', False, 'no error')
except EditError as e:
    safety._atomic_write_bytes = real
    check('p7 rollback', rd('r1.txt') == 'r1\n' and rd('r2.txt') == 'r2\n' and 'rolled back 1' in str(e), e)
finally:
    safety._atomic_write_bytes = real

# ---- locks: 8 threads append to one file through edits; none may be lost ----
wr('cnt.txt', 'n=0\n')


def bump():
    for _ in range(10):
        while True:
            t = rd('cnt.txt')
            n = int(t.strip().split('=')[1])
            with safety.file_locks([p('cnt.txt')]):
                if rd('cnt.txt') != t:
                    continue
                safety.write_text(p('cnt.txt'), f'n={n + 1}\n')  # re-entrant lock
                break


ts = [threading.Thread(target=bump) for _ in range(8)]
[t.start() for t in ts]
[t.join() for t in ts]
check('l1 lock no lost updates', rd('cnt.txt') == 'n=80\n', rd('cnt.txt'))

# ---- fuzzy edit ----
wr('q.py', 'msg = \u201chello\u201d   \nnext()\n')
r = safety.str_replace(p('q.py'), 'msg = "hello"\nnext()', 'msg = "bye"\nnext()')
check('f1 lookalike+trailing ws', rd('q.py') == 'msg = "bye"\nnext()\n' and r.get('matched'), (r, rd('q.py')))
try:
    safety.str_replace(p('q.py'), 'msg = "hello"', 'msg = "bye"')
    check('f2 already applied', False, 'no error')
except EditError as e:
    check('f2 already applied', 'already there' in str(e), e)
r = safety.str_replace(p('q.py'), 'next()', 'go()')
check('f3 exact no matched key', 'matched' not in r, r)

# ---- did you mean ----
wr('config.json', '{}')
for bad, want in (('Config.json', 'config.json'), ('config.yaml', 'config.json'), ('confg.json', 'config.json')):
    try:
        safety.read_text(p(bad))
        check(f'd {bad}', os.path.exists(p(bad)) and bad.lower() == want, 'read ok')  # case-insens FS
    except FileNotFoundError as e:
        check(f'd {bad}', want in str(e), e)
try:
    safety.read_text(p('nodir', 'x.txt'))
    check('d missing folder', False, 'no error')
except FileNotFoundError as e:
    check('d missing folder', 'does not exist' in str(e) and TMP in str(e), e)

# ---- literal grep ----
wr('g.txt', 'a.b(c)\naxb(c)\n')
hits = safety.grep('a.b(c)', p('g.txt'), literal=True)
check('g1 literal', len(hits) == 1 and hits[0][1] == 1, hits)

# ---- server: truncated, apply_patch tool, background_on_timeout ----
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(HERE), 'flying_mcp', 'server.py'), '--root', HERE],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
_id = [0]


def rpc(method, params=None):
    _id[0] += 1
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': _id[0], 'method': method, 'params': params or {}})
                      + '\n').encode())
    proc.stdin.flush()
    while True:
        m = json.loads(proc.stdout.readline())
        if m.get('id') == _id[0]:
            return m['result']


def tool(name, **a):
    return json.loads(rpc('tools/call', {'name': name, 'arguments': a})['content'][0]['text'])


rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '0'}})
names = [t['name'] for t in rpc('tools/list')['tools']]
check('s1 apply_patch listed', 'apply_patch' in names, names)
for i in range(5):
    wr(f't{i}.txt', 'needle\n')
r = tool('search_files', pattern='needle', path=TMP, max_results=3)
check('s2 truncated', r.get('truncated') is True and r['count'] == 3, r)
r = tool('apply_patch', patch=f'*** Begin Patch\n*** Add File: {p("viatool.txt")}\n+ok\n*** End Patch')
check('s3 apply_patch tool', r.get('ok') and rd('viatool.txt') == 'ok\n', r)
r = tool('run_command', command='Start-Sleep -Seconds 4; Write-Output done', timeout_s=1, background_on_timeout=True)
check('s4 backgrounded', r.get('backgrounded') and r.get('job_id'), r)
if r.get('job_id'):
    w = tool('wait_job', job_id=r['job_id'], wait_s=20)
    check('s5 job finished', w.get('exit_code') == 0 and 'done' in w.get('tail', ''), w)
r = tool('run_command', command='Write-Output quick', timeout_s=10, background_on_timeout=True)
check('s6 fast stays foreground', r.get('ok') and 'quick' in r.get('stdout', '') and not r.get('backgrounded'), r)
r = tool('execute_code', code=f'''
import threading
path = r"{p('par.txt')}"
write(path, "".join(f"line{{i}}\\n" for i in range(20)))
def w(i):
    str_replace(path, f"line{{i}}\\n", f"LINE{{i}}\\n")
ts=[threading.Thread(target=w,args=(i,)) for i in range(20)]
[t.start() for t in ts]; [t.join() for t in ts]
print(read(path).count("LINE"))
r = patch("*** Begin Patch\\n*** Update File: " + path + "\\n-LINE0\\n+zero\\n*** End Patch")
print(len(r["files"]))
print(len(grep("a.b(c)", r"{p('g.txt')}", literal=True)))
''')
out = r.get('stdout', '').split()
check('s7 code-mode parallel edits+patch+literal', out == ['20', '1', '1'], r)
proc.stdin.close()
proc.wait(timeout=20)

shutil.rmtree(TMP, ignore_errors=True)
bad = [n for n, ok in results if not ok]
print('ALL PASS' if not bad else f'FAILED: {bad}')
sys.exit(1 if bad else 0)
