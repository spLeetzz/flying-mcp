'''MCP stdio transport: newline-delimited JSON-RPC on stdin/stdout.

Nothing except protocol messages may touch the real stdout, so fd 1 is
dup'd for the protocol and the original fd 1 is pointed at stderr.
tools/call runs on its own thread so notifications/cancelled can arrive
(and kill the running command) while a call is in flight.
'''
from __future__ import annotations

import json
import os
import sys
import threading

_OUT = None
_OUT_LOCK = threading.Lock()


def _protect_stdout():
    global _OUT
    proto = os.fdopen(os.dup(1), 'wb')
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    _OUT = proto
    return proto


def send(obj):
    data = json.dumps(obj, default=str, ensure_ascii=False).encode('utf-8') + b'\n'
    with _OUT_LOCK:
        _OUT.write(data)
        _OUT.flush()


def serve_stdio(app, handle_msg, cancel_request):
    _protect_stdout()

    def serve_one(msg):
        mid = msg.get('id')
        app.current_req.id = mid
        try:
            res = handle_msg(msg)
            if mid is not None:
                send({'jsonrpc': '2.0', 'id': mid, 'result': res})
        except LookupError as e:
            if mid is not None:
                send({'jsonrpc': '2.0', 'id': mid,
                      'error': {'code': -32601, 'message': f'method not found: {e}'}})
        except Exception as e:  # noqa: BLE001
            if mid is not None:
                send({'jsonrpc': '2.0', 'id': mid,
                      'error': {'code': -32603, 'message': str(e)}})

    try:
        for raw in sys.stdin.buffer:
            if not raw.strip():
                continue
            try:
                msg = json.loads(raw)
            except ValueError:
                send({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': 'parse error'}})
                continue
            if isinstance(msg, dict) and msg.get('method') == 'notifications/cancelled':
                rid = (msg.get('params') or {}).get('requestId')
                if rid is not None:
                    threading.Thread(target=cancel_request, args=(rid,), daemon=True).start()
                continue
            if isinstance(msg, dict) and msg.get('method') == 'tools/call':
                threading.Thread(target=serve_one, args=(msg,), daemon=True).start()
            elif isinstance(msg, dict):
                serve_one(msg)
    finally:
        app.shutdown()
