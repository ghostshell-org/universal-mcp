"""End-to-end test of the ctxdebug-parity features:
crash dumps (dbg_open_dump/crash_analyze/crash_to_source) and session
recording (recorder wired into the tool wrapper)."""

import json
import subprocess
import sys
import threading
import time

PY = sys.executable


class Client:
    def __init__(self, exts="static,triage,dbg"):
        self.p = subprocess.Popen(
            [PY, "-m", "universal_re_mcp.server", "--ext", exts],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", bufsize=1)
        self._id = 0
        self._lock = threading.Lock()
        self._q: dict[int, list] = {}
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                m = json.loads(line)
            except json.JSONDecodeError:
                continue
            if m.get("id") in self._q:
                self._q[m["id"]].append(m)

    def call(self, method, params=None, timeout=300):
        with self._lock:
            self._id += 1
            rid = self._id
            self._q[rid] = []
            req = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
            self.p.stdin.write(json.dumps(req) + "\n")
            self.p.stdin.flush()
        box = self._q[rid]
        deadline = time.time() + timeout
        while not box and time.time() < deadline:
            time.sleep(0.05)
        with self._lock:
            self._q.pop(rid, None)
        return box[0] if box else None

    def tool(self, name, **args):
        r = self.call("tools/call", {"name": name, "arguments": args})
        if r is None:
            return {"_timeout": True}
        txt = (r.get("result", {}).get("content") or [{}])[0].get("text", "")
        try:
            return json.loads(txt)
        except Exception:
            return {"_raw": txt[:300]}


def main():
    c = Client()
    r = c.call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                              "clientInfo": {"name": "t", "version": "1"}})
    assert r and "result" in r, r
    c.p.stdin.write(json.dumps({"jsonrpc": "2.0",
                                "method": "notifications/initialized"}) + "\n")
    c.p.stdin.flush()
    tools = c.call("tools/list")["result"]["tools"]
    names = {t["name"] for t in tools}
    print(f"tools: {len(names)}")
    need = {"dbg_open_dump", "crash_analyze", "crash_to_source", "pivot_to_static",
            "recording_search", "recording_timeline", "recording_export", "recording_stats"}
    missing = need - names
    assert not missing, f"missing tools: {missing}"

    # --- session recording: do a few calls, then search/timeline/stats ----
    c.tool("env_doctor")
    c.tool("engine_list")
    time.sleep(0.3)
    st = c.tool("recording_stats")
    assert st.get("calls", 0) >= 2, f"recorder not capturing: {st}"
    print(f"recording_stats: calls={st['calls']} fts={st['fts']} top={st['top_tools'][:3]}")
    hit = c.tool("recording_search", query="env_doctor")
    assert hit.get("returned", 0) >= 1, f"search found nothing: {hit}"
    print(f"recording_search('env_doctor'): mode={hit['mode']} hits={hit['returned']}")
    tl = c.tool("recording_timeline", limit=5)
    assert tl.get("events"), "timeline empty"
    exp = c.tool("recording_export")
    assert exp.get("exported"), exp
    print(f"recording_export -> {exp['path']} ({exp['calls']} calls)")

    # --- crash pipeline on the generated dump ----------------------------
    import shutil
    shutil.copy("fixtures/crasher.exe", "artifacts/crasher.exe")  # binary next to dump
    dump = str(__import__("pathlib").Path("artifacts/crasher.dmp").resolve())
    t0 = time.time()
    ca = c.tool("crash_analyze", path=dump)
    dt = time.time() - t0
    assert ca.get("ok"), f"crash_analyze failed: {str(ca)[:400]}"
    crash = ca.get("crash", ca)
    print(f"crash_analyze: {dt:.1f}s exc={ca.get('exception_code')} "
          f"mod={ca.get('faulting_module')} ip={ca.get('faulting_ip')} "
          f"bucket={ca.get('failure_bucket')} stack={len(ca.get('stack') or [])}")
    sid = ca.get("session_id")
    assert sid, "no dump session id"

    t0 = time.time()
    cs = c.tool("crash_to_source", session_id=sid)
    dt = time.time() - t0
    assert cs.get("ok"), f"crash_to_source failed: {str(cs)[:400]}"
    dec = cs.get("decompilation") or {}
    print(f"crash_to_source: {dt:.1f}s engine={cs.get('engine')} "
          f"rva={cs.get('faulting', {}).get('rva')} func={dec.get('name')} "
          f"pseudocode_lines={dec.get('lines')} callers={len(cs.get('callers') or [])}")
    assert dec.get("pseudocode"), "no pseudocode from crash_to_source"

    # search the recording for the crash work just done
    time.sleep(0.3)
    hit = c.tool("recording_search", query="crash_to_source")
    assert hit.get("returned", 0) >= 1, "crash work not recorded"
    print("recording_search('crash_to_source'): recorded OK")

    c.tool("dbg_close", session_id=sid)
    c.p.kill()
    print("\nPASS: crash pipeline + session recording end-to-end")


if __name__ == "__main__":
    main()
