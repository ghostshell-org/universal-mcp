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

import asyncio, json, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PY = str(VENV_PY)
FIX = str(FIXTURES / "crackme_win64.exe")

def show(label, res):
    txt = ""
    try:
        txt = res.content[0].text if res.content else ""
    except Exception:
        txt = str(res)
    print(label, txt[:600].replace("\n"," "))

async def main():
    params = StdioServerParameters(command=PY, args=["-m","universal_re_mcp.server","--ext","static,triage"],
                                   env={**os.environ, "PYTHONPATH": str(REPO_SRC)})
    async with stdio_client(params) as (r,w):
        async with ClientSession(r,w) as s:
            await s.initialize()
            tools = await s.list_tools()
            names = [t.name for t in tools.tools]
            print("TOOLS", len(names), sorted(names))
            res = await s.call_tool("engine_pick", {"path": FIX}); show("PICK", res)
            res = await s.call_tool("triage_file", {"path": FIX, "run_die": True}); show("TRIAGE", res)
            res = await s.call_tool("db_open", {"path": FIX, "engine": "ida"}); show("OPEN", res)
            txt = res.content[0].text
            sid = json.loads(txt)["session_id"]; print("SID", sid)
            res = await s.call_tool("static_functions", {"session_id": sid, "filter": "check"}); show("FNS", res)
            res = await s.call_tool("static_decompile", {"session_id": sid, "address": "check_pw"}); show("DEC", res)
            res = await s.call_tool("static_strings", {"session_id": sid, "filter": "flag"}); show("STR", res)
            res = await s.call_tool("static_xrefs", {"session_id": sid, "address": "check_pw"}); show("XREF", res)
            res = await s.call_tool("sym_rename", {"session_id": sid, "address": "check_pw", "new_name": "check_password"}); show("RENAME", res)
            res = await s.call_tool("db_save", {"session_id": sid}); show("SAVE", res)
            res = await s.call_tool("db_close", {"session_id": sid}); show("CLOSE", res)
asyncio.run(main())
