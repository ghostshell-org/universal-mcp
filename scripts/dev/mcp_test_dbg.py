# portable paths (repo-relative; were hardcoded local D:\ paths)
from pathlib import Path as _Path
import shutil as _shutil
REPO_ROOT = _Path(__file__).resolve().parents[2]
REPO_SRC = REPO_ROOT / "src"
VENV_PY = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
FIXTURES = REPO_ROOT / "fixtures"
ARTIFACTS = REPO_ROOT / "artifacts"
TOOLS_ROOT = REPO_ROOT.parent / "tools"
GDB = _shutil.which("gdb") or str(TOOLS_ROOT / "_gdb" / "gdb.exe")

import asyncio, json, os
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PY = str(VENV_PY)
FIX = str(FIXTURES / "crackme_auto.exe")

def J(res):
    try: return json.loads(res.content[0].text)
    except Exception: return {"raw": str(res)[:500]}

async def main():
    params = StdioServerParameters(command=PY,
        args=["-m","universal_re_mcp.server","--ext","static,triage,dbg,proxy"],
        env={**os.environ, "PYTHONPATH": str(REPO_SRC)})
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as s:
            await s.initialize()
            tools = await s.list_tools()
            names=[t.name for t in tools.tools]
            print("TOOLS", len(names))
            print("DBG", sorted([n for n in names if n.startswith(("dbg_","bp_","reg_","mem_","thread_","stack_","evt_","frida_","trace_"))]))
            # ---- GDB flow
            res = J(await s.call_tool("dbg_start", {"path": FIX, "backend": "gdb"})); print("START", res.get("session_state"), res.get("backend"), res.get("session_id"))
            sid = res.get("session_id")
            res = J(await s.call_tool("bp_add", {"session_id": sid, "addresses": ["check_pw"]})); print("BP", res.get("count"), res.get("session_state"))
            res = J(await s.call_tool("dbg_continue", {"session_id": sid, "wait_s": 8})); print("CONT", res.get("session_state"), res.get("event",{}).get("kind"), res.get("event",{}).get("symbol"))
            res = J(await s.call_tool("reg_read", {"session_id": sid, "names": ["rip","rcx","rsp"]})); print("REGS", res.get("registers"))
            rcx = res.get("registers",{}).get("rcx")
            if rcx:
                res = J(await s.call_tool("mem_read", {"session_id": sid, "address": rcx, "size": 24})); print("MEM", res.get("ascii"), res.get("hex"))
            res = J(await s.call_tool("stack_locals", {"session_id": sid})); print("LOCALS", json.dumps(res.get("args"))[:220])
            res = J(await s.call_tool("reg_context_diff", {"session_id": sid})); print("DIFF", res.get("changed_count"))
            res = J(await s.call_tool("evt_history", {"session_id": sid, "limit": 5})); print("EVT", [e["kind"] for e in res.get("events",[])])
            res = J(await s.call_tool("dbg_exit", {"session_id": sid, "mode": "detach"})); print("EXIT", res.get("ok"), res.get("session_state"))
            # ---- Frida flow
            res = J(await s.call_tool("frida_spawn", {"path": FIX})); print("FSPAWN", res.get("ok"), res.get("session_id"), res.get("error"))
            fsid = res.get("session_id")
            if fsid:
                res = J(await s.call_tool("frida_hook", {"session_id": fsid, "module": "crackme_auto.exe", "target": "0x1490", "nargs": 1})); print("FHOOK", res.get("ok"), res.get("hook"), res.get("error"))
                res = J(await s.call_tool("dbg_continue", {"session_id": fsid})); print("FRESUME", res.get("session_state"))
                got=[]
                for _ in range(6):
                    res = J(await s.call_tool("dbg_wait_event", {"session_id": fsid, "timeout_s": 3}))
                    ev = res.get("event")
                    if ev: got.append((ev.get("kind"), str(ev.get("data"))[:120]))
                    if ev and ev.get("kind")=="hook" and ev.get("data",{}).get("phase")=="leave": break
                print("FEVENTS", got)
                res = J(await s.call_tool("dbg_exit", {"session_id": fsid, "mode": "detach"})); print("FEXIT", res.get("ok"), res.get("error"))
            # ---- proxy flow
            res = J(await s.call_tool("proxy_spawn", {"name":"urm2","command":PY,"args":["-m","universal_re_mcp.server","--ext","static"]}))
            print("PROXY", res.get("ok"), res.get("count"), (res.get("error") or {}).get("message","")[:200])
            res = J(await s.call_tool("proxy_call", {"name":"urm2","tool":"engine_list","arguments":{}})); print("PCALL", res.get("ok"), str(res.get("result"))[:200])
            res = J(await s.call_tool("proxy_stop", {"name":"urm2"})); print("PSTOP", res.get("ok"))
asyncio.run(main())
