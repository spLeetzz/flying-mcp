'''Cross-platform checks for flying-mcp (stdio transport, code mode).

Run: python tests/test_generic.py    (from the repo root, or anywhere)
Works on Windows, Linux and macOS: shell commands are picked by platform.
'''
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IS_WIN = os.name == 'nt'
TMP = os.path.join(tempfile.mkdtemp(prefix='flying-t-'), 'root')
os.makedirs(TMP)
env = dict(os.environ)
env['PYTHONPATH'] = REPO + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
for k in ('FLYING_ROOTS', 'QSM_ROOTS'):
    env.pop(k, None)
proc = subprocess.Popen([sys.executable, '-m', 'flying_mcp', '--root', TMP],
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
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params or {}}) + '\n').encode())
    proc.stdin.flush()
    with cv:
        cv.wait_for(lambda: i in responses, timeout)
    return responses.pop(i)['result']


def tool(name, **args):
    return json.loads(rpc('tools/call', {'name': name, 'arguments': args})['content'][0]['text'])


def code(src, **kw):
    return tool('execute_code', code=src, **kw)


results = []


def check(n, cond, info=''):
    results.append((n, bool(cond)))
    print(f"{'PASS' if cond else 'FAIL'} {n} {'' if cond else str(info)[:700]}")


# platform command snippets
HELLO = 'Write-Output hello' if IS_WIN else 'echo hello'
SLEEP5 = 'Start-Sleep 5' if IS_WIN else 'sleep 5'
JOBLINES = '1..3 | % { Write-Output "line$_" }' if IS_WIN else 'for i in 1 2 3; do echo "line$i"; done'
OUTSIDE_CWD = 'C:\\Windows' if IS_WIN else '/etc'
DENY_CMD = 'shutdown /s /t 0' if IS_WIN else 'sudo true'
EXIT7 = 'exit 7'
CI_CMD = 'Write-Output $env:CI' if IS_WIN else 'echo $CI'

info = rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                          'clientInfo': {'name': 't', 'version': '0'}})
check('init', info['serverInfo']['name'] == 'flying-mcp', info)
check('init instructions', 'Allowed roots' in info.get('instructions', '') and TMP in info['instructions'], info.get('instructions'))
names = [t['name'] for t in rpc('tools/list')['tools']]
check('tools', {'run_command', 'start_job', 'job_status', 'wait_job', 'read_job_output', 'list_jobs',
                'stop_job', 'read_file', 'list_directory', 'write_file', 'edit_file', 'search_files',
                'apply_patch', 'env_info', 'execute_code', 'reset_session'} <= set(names), names)
defs = {t['name']: t for t in rpc('tools/list')['tools']}
check('tool titles', defs['edit_file'].get('title') == 'Edit File' and defs['read_file'].get('title') == 'Read File', defs.get('edit_file'))
check('tool annotations', defs['read_file']['annotations'] == {'readOnlyHint': True, 'idempotentHint': True, 'destructiveHint': False, 'openWorldHint': False}
      and defs['edit_file']['annotations']['destructiveHint'] is True
      and defs['execute_code']['annotations']['openWorldHint'] is True, {k: defs[k].get('annotations') for k in ('read_file', 'edit_file', 'execute_code')})
check('tool outputSchema', defs['read_file'].get('outputSchema', {}).get('type') == 'object'
      and 'text' in defs['read_file']['outputSchema']['properties'], defs['read_file'].get('outputSchema'))
check('param descriptions', all('description' in v for v in defs['edit_file']['inputSchema']['properties'].values())
      and defs['edit_file']['inputSchema']['required'] == ['path']
      and defs['edit_file']['inputSchema']['additionalProperties'] is False, defs['edit_file']['inputSchema'])

r = tool('run_command', command=HELLO)
check('run hello', r.get('ok') and r['stdout'].strip() == 'hello' and r['exit_code'] == 0, r)
r = tool('run_command', command=HELLO, cwd=OUTSIDE_CWD)
check('cwd outside root blocked', r.get('ok') is False and 'blocked' in r['error'], r)
r = tool('run_command', command=DENY_CMD)
check('dangerous command denied', r.get('ok') is False and 'deny list' in r['error'], r)
t0 = time.time()
r = tool('run_command', command=SLEEP5, timeout_s=1)
check('timeout kills', r.get('timed_out') is True and time.time() - t0 < 8, (r, time.time() - t0))
r = tool('run_command', command=EXIT7)
check('exit code 7', r.get('exit_code') == 7 and r.get('ok') is False, r)
r = tool('run_command', command=CI_CMD)
check('child env CI=1', r['stdout'].strip() == '1', r)
r = tool('run_command', command=HELLO, shell=('powershell' if IS_WIN else 'sh'))
check('explicit shell', r.get('ok') and r['stdout'].strip() == 'hello', r)

j = tool('start_job', command=JOBLINES)['job_id']
w = tool('wait_job', job_id=j, wait_s=20)
check('job runs', w['state'] == 'exited' and w['exit_code'] == 0 and 'line3' in w['tail'], w)
o = tool('read_job_output', job_id=j, grep='line2')
check('job grep', o['matches'] == 1, o)
LONGJOB = 'Start-Sleep 60' if IS_WIN else 'sleep 60; echo done'
j2 = tool('start_job', command=LONGJOB)['job_id']
s = tool('stop_job', job_id=j2)
check('job stop', s['state'] == 'killed' and not s['running'], s)
check('job listed', any(x['job_id'] == j for x in tool('list_jobs')['jobs']))

f = os.path.join(TMP, 'a.txt')
tool('write_file', path=f, content='one\ntwo\nthree\n')
r = tool('read_file', path=f, offset=2, limit=1)
check('read window (offset)', r['text'] == 'two' and r['offset'] == 2, r)
r2 = tool('read_file', path=f, start_line=2, limit=1)
check('read window (start_line alias)', r2['text'] == 'two', r2)
check('read line numbers', tool('read_file', path=f, line_numbers=True)['text'].startswith('     1\tone'))
r = tool('edit_file', path=f, oldString='two', newString='TWO')
check('edit + diff', r.get('ok') and '-two' in r['diff'] and '+TWO' in r['diff'], r)
r = tool('search_files', pattern='TWO', path=TMP)
check('search content', r['count'] == 1, r)
r = tool('apply_patch', patch=f'*** Begin Patch\n*** Add File: {os.path.join(TMP, "patched.txt")}\n+patched\n*** End Patch')
check('apply_patch tool', r.get('ok') and open(os.path.join(TMP, 'patched.txt')).read() == 'patched\n', r)
r = tool('run_command', command=HELLO, workdir=TMP)
check('run_command workdir alias', r.get('ok') and r['cwd'] == TMP, r)
r = tool('list_directory', path=TMP)
check('list_directory tool', r['type'] == 'directory' and any(e['name'] == 'a.txt' for e in r['entries']), r)
r = tool('read_file', path=TMP)
check('read_file on directory', r.get('type') == 'directory' and r['total_entries'] >= 1, r)
r = tool('read_file')
check('invalid args format', 'Invalid arguments for tool "read_file"' in r['error'] and 'missing required argument' in r['error'], r)
r = tool('read_file', path=f, bogus_arg=1)
check('unknown arg rejected', 'unknown argument' in r['error'], r)
r = tool('edit_file', path=f, old='TWO', new='two')
check('edit old/new aliases', r.get('ok'), r)
r = tool('write_file', path=os.path.join(OUTSIDE_CWD, 'flying-should-not-write.txt'), text='x')
check('write outside root blocked', r.get('ok') is False, r)

outside_file = os.path.join(os.path.dirname(TMP), 'outside-secret.txt')
with open(outside_file, 'w') as fh:
    fh.write('secret\n')
r = tool('read_file', path=outside_file)
check('read outside root blocked', r.get('ok') is False and 'read blocked' in r['error'], r)
r = tool('list_directory', path=OUTSIDE_CWD)
check('list outside root blocked', r.get('ok') is False and 'read blocked' in r['error'], r)
r = tool('search_files', pattern='secret', path=os.path.dirname(TMP))
check('search outside root blocked', r.get('ok') is False and 'read blocked' in r['error'], r)
os.remove(outside_file)

r = tool('env_info')
check('env_info generic', r['default_shell'] == ('powershell' if IS_WIN else 'bash')
      and r['transport'] == 'stdio' and not r.get('http_auth_required')
      and r.get('allow_read_anywhere') is False and r.get('no_shell') is False
      and r.get('sandbox_shell') is False, r)

raw = rpc('tools/call', {'name': 'read_file', 'arguments': {'path': f}})
check('structuredContent mirrors text', 'structuredContent' in raw and raw['structuredContent'] == json.loads(raw['content'][0]['text']), raw.get('structuredContent'))

# ---- code mode ----
r = code("print(sh('echo hi').stdout)")
check('code sh', r['ok'] and r['stdout'].strip() == 'hi', r)
code('x = 41')
check('code session persists', code('print(x + 1)')['stdout'].strip() == '42')
tool('reset_session')
r = code('print(x)')
check('code reset', not r['ok'] and r['error']['type'] == 'NameError', r)
r = code('while True: pass', timeout_s=3)
check('code timeout resets', r['timed_out'] and code('print(1)')['session_reset'], r)
r = code("import subprocess; subprocess.run('echo hi', shell=True)")
check('code blocks subprocess', not r['ok'] and r['error']['type'] == 'SafetyError', r)
outside_code = '/etc/hostname' if not IS_WIN else 'C:\\Windows\\win.ini'
r = code(f"read('{outside_code}')")
check('code read outside root blocked', not r['ok'] and r['error']['type'] == 'SafetyError'
      and 'read blocked' in r['error']['message'], r)
r = code("import ctypes; ctypes.CDLL('libc.so.6')")
check('code ctypes dlopen blocked', not r['ok'] and r['error']['type'] == 'SafetyError', r)
target = os.path.join(TMP, 'code.txt').replace('\\', '/')
r = code(f"write('{target}', 'hello\\n'); str_replace('{target}', 'hello', 'bye'); print(read('{target}').strip())")
check('code file helpers', r['ok'] and r['stdout'].strip() == 'bye', r)
r = code("result({'errors': 3})")
check('code result()', r['result'] == {'errors': 3}, r)

# ---- no root -> exit 2, clean stdout ----
g_env = {k: v for k, v in env.items() if k not in ('FLYING_ROOTS', 'QSM_ROOTS')}
g = subprocess.run([sys.executable, '-m', 'flying_mcp'], input=b'', capture_output=True, env=g_env, timeout=30)
check('no root exits 2', g.returncode == 2 and b'no allowed roots' in g.stderr and g.stdout == b'', g)

time.sleep(0.5)
check('stdout clean', not stray, stray[:5])
proc.stdin.close()
proc.wait(15)
shutil.rmtree(os.path.dirname(TMP), ignore_errors=True)
failed = [n for n, ok in results if not ok]
print('ALL PASS' if not failed else f'FAILED: {failed}')
sys.exit(1 if failed else 0)
