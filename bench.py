'''Latency benchmark: MCP tools vs. a direct PowerShell baseline.'''
import json, os, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
proc = subprocess.Popen([sys.executable, os.path.join(HERE, 'flying_mcp', 'server.py'), '--root', HERE],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
_id, resp, cv = 0, {}, threading.Condition()
def reader():
    for line in proc.stdout:
        m = json.loads(line)
        with cv:
            resp[m.get('id')] = m
            cv.notify_all()


threading.Thread(target=reader, daemon=True).start()


def rpc(method, params=None, timeout=120):
    global _id
    _id += 1
    i = _id
    proc.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params or {}}) + '\n').encode())
    proc.stdin.flush()
    with cv:
        cv.wait_for(lambda: i in resp, timeout)
    return resp.pop(i)['result']


def tool(name, **a):
    return json.loads(rpc('tools/call', {'name': name, 'arguments': a})['content'][0]['text'])


def bench(label, fn, n=5):
    fn()
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t) * 1000)
    ts.sort()
    print(f'{label:<42} median {ts[len(ts)//2]:7.0f} ms   min {ts[0]:6.0f}   max {ts[-1]:6.0f}')
    return ts[len(ts)//2]


rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'b', 'version': '0'}})
ps = r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

print('\n--- baselines (outside the server) ---')
bench('powershell -Command "echo hi"', lambda: subprocess.run(
    [ps, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', 'echo hi'], capture_output=True), 5)
bench('powershell -EncodedCommand (what qsm uses)', lambda: subprocess.run(
    [ps, '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand',
     'ZQBjAGgAbwAgAGgAaQA='], capture_output=True), 5)
bench('cmd /c echo hi', lambda: subprocess.run('cmd.exe /d /s /c "echo hi"', capture_output=True), 5)

print('\n--- MCP tools ---')
bench('run_command  echo hi', lambda: tool('run_command', command='echo hi'))
bench('run_command  git --version', lambda: tool('run_command', command='git --version'))
bench('start_job + wait (echo hi)', lambda: tool('wait_job', job_id=tool('start_job', command='echo hi')['job_id'], wait_s=20))
bench('env_info', lambda: tool('env_info'), 3)

print('\n--- code mode ---')
bench('execute_code  (warm session)', lambda: tool('execute_code', code='pass'))
bench('execute_code  sh("echo hi")', lambda: tool('execute_code', code='print(sh("echo hi").stdout)'))
t = time.perf_counter()
tool('reset_session', all=True)
tool('execute_code', code='print(1)')
print(f'{"execute_code  (cold start)":<42} {((time.perf_counter()-t)*1000):7.0f} ms')
bench('execute_code  read+write a file', lambda: tool('execute_code', code=(
    "write('_bench.txt','x'*1000); print(len(read('_bench.txt')))")), 3)
os.remove(os.path.join(HERE, '_bench.txt'))

proc.stdin.close()
proc.wait(15)
