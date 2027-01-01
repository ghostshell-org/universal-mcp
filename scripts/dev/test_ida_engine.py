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

import sys, time, json
sys.path.insert(0, str(REPO_SRC))
from universal_re_mcp.eal.ida_engine import IdaEngine
t0=time.time()
e = IdaEngine(str(FIXTURES / "crackme_win64.exe"), artifacts_dir=str(ARTIFACTS))
print("INFO", json.dumps(e.info().to_dict())[:400])
print("FNS", json.dumps(e.functions(limit=3))[:400])
print("DEC", e.decompile("check_pw")["pseudocode"][:200])
print("DIS", json.dumps(e.disasm("check_pw", 3))[:300])
print("IMPORTS", json.dumps(e.imports(limit=3))[:300])
print("EXPORTS", json.dumps(e.exports(limit=3))[:300])
print("STRINGS", json.dumps(e.strings(limit=5, filter="flag"))[:300])
print("XREFS", json.dumps(e.xrefs("check_pw", limit=3))[:300])
print("SEARCH", json.dumps(e.search_bytes("66 6c 61 67", limit=3))[:300])
print("TYPES", json.dumps(e.types(limit=3))[:300])
print("STRUCTS", json.dumps(e.structs(limit=3))[:300])
print("SEGS", json.dumps(e.segments())[:300])
print("RENAME", e.rename("check_pw", "check_password"))
print("COMMENT", e.comment(0x140001490, "agent was here"))
print("GETBYTES", json.dumps(e.get_bytes(0x140001490, 8))[:200])
print("total secs", round(time.time()-t0,1))
e.close(save=False)
print("CLOSED")
