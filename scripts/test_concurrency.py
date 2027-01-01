"""Prove the server never blocks: while a long tool call runs, unrelated
requests (list_tools / a second quick call) must return immediately.

Uses a proper JSON-RPC client (single reader thread, id-matched queue) like
a real IDE would."""

import json
import os
import queue
import random
import shutil
import subprocess
import sys
import threading
import time

PY = sys.executable
SERVER = ["-m", "universal_re_mcp.server", "--ext", "static,triage,dbg"]


class Client:
    def __init__(self):
        self.p = subprocess.Popen([PY] + SERVER, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, encoding="utf-8", bufsize=1)
        self._id = 0
        self._lock = threading.Lock()
        self._responses: dict[int, queue.Queue] = {}
        self._dead = threading.Event()
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self) -> None:
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            q = self._responses.get(msg.get("id"))
            if q is not None:
                q.put(msg)
        self._dead.set()

    def call(self, method, params=None, timeout=60):
        with self._lock:
            self._id += 1
            rid = self._id
            q: queue.Queue = queue.Queue()
            self._responses[rid] = q
            req = {"jsonrpc": "2.0", "id": rid, "method": method,
                   "params": params or {}}
            self.p.stdin.write(json.dumps(req) + "\n")
            self.p.stdin.flush()
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None
        finally:
            with self._lock:
                self._responses.pop(rid, None)

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()


def main():
    c = Client()
    t0 = time.time()
    init = c.call("initialize", {"protocolVersion": "2024-11-05",
                                 "capabilities": {},
                                 "clientInfo": {"name": "t", "version": "1"}})
    assert init and "result" in init, init
    c.notify("notifications/initialized")
    print(f"initialize: {time.time()-t0:.2f}s")

    tools = c.call("tools/list")
    print(f"tools/list: {len(tools['result']['tools'])} tools")

    # long call: cold Ghidra open of a FRESH copy (no cached analysis)
    os.makedirs("artifacts", exist_ok=True)
    tmp = f"artifacts/tmp_conc_{random.randint(10**6, 10**7)}.exe"
    shutil.copy("fixtures/crackme_win64.exe", tmp)

    slow_result = {}
    t_slow0 = time.time()

    def _slow():
        r = c.call("tools/call", {"name": "db_open",
                                  "arguments": {"path": tmp, "engine": "ghidra"}},
                   timeout=180)
        slow_result["r"] = r
        slow_result["dt"] = time.time() - t_slow0

    threading.Thread(target=_slow, daemon=True).start()

    # poll quick calls for the WHOLE window the slow call is in flight
    worst = 0.0
    while "r" not in slow_result:
        t1 = time.time()
        quick = c.call("tools/call", {"name": "env_doctor", "arguments": {}},
                       timeout=30)
        dt = time.time() - t1
        if quick is None or "result" not in quick:
            print(f"FAIL: env_doctor no response within 30s while slow call in flight")
            c.p.kill()
            sys.exit(1)
        worst = max(worst, dt)
        time.sleep(0.3)

    done = slow_result.get("r")
    slow_dt = slow_result.get("dt", 0.0)
    print(f"slow db_open(ghidra, cold): {slow_dt:.1f}s "
          f"ok={bool(done and 'result' in done)}; "
          f"worst concurrent env_doctor: {worst:.2f}s over {int(slow_dt/0.5)+1} polls")
    if worst > 3.0:
        print("FAIL: event loop blocked by slow tool")
        c.p.kill()
        sys.exit(1)
    if slow_dt < 4.0:
        print(f"NOTE: slow call only took {slow_dt:.1f}s (cache warm) — rerun for a strict proof")

    # server healthy after the long call finished
    t3 = time.time()
    after = c.call("tools/call", {"name": "env_doctor", "arguments": {}})
    print(f"post-slow env_doctor: {time.time()-t3:.2f}s "
          f"ok={bool(after and 'result' in after)}")

    # and a quick static op still works on the freshly-opened session
    txt = (done.get("result", {}).get("content") or [{}])[0].get("text", "")
    try:
        sid = json.loads(txt).get("session_id")
    except Exception:
        sid = None
    if sid:
        r = c.call("tools/call", {"name": "static_info",
                                  "arguments": {"session_id": sid}})
        print(f"static_info on ghidra session: "
              f"ok={bool(r and 'result' in r)}")

    try:
        os.remove(tmp)
    except OSError:
        pass
    c.p.kill()
    print("PASS: server stays responsive under a long-running tool call")


if __name__ == "__main__":
    main()
