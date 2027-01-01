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

import sys, json, time
sys.path.insert(0, str(REPO_SRC))
from universal_re_mcp.eal.ghidra_engine import GhidraEngine
t0=time.time()
e = GhidraEngine(str(FIXTURES / "crackme_win64.exe"),
    artifacts_dir=str(ARTIFACTS),
    ghidra_dir=str(TOOLS_ROOT / "disassemblers/ghidra"),
    java_home=str(TOOLS_ROOT / "runtimes/jdk21"))
print("INFO", json.dumps(e.info().to_dict())[:400])
print("FNS", json.dumps(e.functions(limit=3))[:300])
d = e.decompile("check_pw")
print("DEC", d["pseudocode"][:300])
print("DIS", json.dumps(e.disasm("check_pw", 3))[:250])
print("IMP", json.dumps(e.imports(limit=3))[:250])
print("EXP", json.dumps(e.exports(limit=3))[:250])
print("STR", json.dumps(e.strings(limit=3, filter="flag"))[:250])
print("XREF", json.dumps(e.xrefs("check_pw", limit=3))[:300])
print("SEARCH", json.dumps(e.search_bytes("66 6c 61 67", 3))[:250])
print("RENAME", e.rename("check_pw", "check_password_g"))
print("COMMENT", e.comment("check_password_g", "ghidra agent was here"))
print("total", round(time.time()-t0,1))
e.close()
print("CLOSED")
