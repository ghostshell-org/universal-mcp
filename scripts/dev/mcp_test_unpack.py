import asyncio, json, os
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
PY = r"D:\Hacking\Reverse Engeneering\universal-re-mcp\.venv\Scripts\python.exe"
UPX = r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\crackme_upx.exe"
def J(r):
    try: return json.loads(r.content[0].text)
    except Exception: return {"raw": str(r)[:400]}
async def main():
    params = StdioServerParameters(command=PY, args=["-m","universal_re_mcp.server","--ext","static,triage,dbg"],
        env={**os.environ, "PYTHONPATH": r"D:\Hacking\Reverse Engeneering\universal-re-mcp\src"})
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as s:
            await s.initialize()
            names=[t.name for t in (await s.list_tools()).tools]
            print("TOOLS", len(names), [n for n in names if n.startswith(("unpack","anti","dump","scylla"))])
            r1=J(await s.call_tool("unpack_scan", {"path": UPX})); print("SCAN", r1.get("protector"), r1.get("confidence"), r1.get("ep_section"), "entropy", r1.get("max_section_entropy"), "imports", r1.get("import_count"))
            r2=J(await s.call_tool("anti_scan_static", {"path": UPX})); print("ANTIS", r2.get("verdict"), r2.get("total"))
            r3=J(await s.call_tool("unpack_run", {"path": UPX, "backend": "auto", "max_steps": 6000})); print("RUN", r3.get("ok"), r3.get("oep"), r3.get("oep_rva"), r3.get("note","")[:60], (r3.get("error") or {}).get("message","")[:120])
            sid=r3.get("session_id")
            if sid and r3.get("ok"):
                r4=J(await s.call_tool("unpack_dump", {"session_id": sid})); print("DUMP", json.dumps({k: r4.get(k) for k in ("ok","main_dump","pid","rc")})[:600])
                r5=J(await s.call_tool("dbg_exit", {"session_id": sid, "mode": "detach"})); print("EXIT", r5.get("ok"), r5.get("error"))
asyncio.run(main())
