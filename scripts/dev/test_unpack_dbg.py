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

import sys, time, traceback
sys.path.insert(0, str(REPO_SRC))
from universal_re_mcp.dal.gdb_mi import GdbMiBackend
b = GdbMiBackend(str(ARTIFACTS), str(GDB), timeout=60)
r=b.start(str(FIXTURES / "crackme_upx.exe"))
print("START", r["state"]["session_state"], r["state"]["target_state"], "pid", b.pid)
for i in range(5):
    try:
        b.step("into")
        ev=b.wait_event(3)
        print(i, "step ok, ev:", ev.kind if ev else None, "state", b.target_state.value)
    except Exception as e:
        print(i, "STEP ERR", type(e).__name__, str(e)[:150]); break
try:
    print("REGS", b.reg_read(names=["rip"]).get("registers"))
except Exception as e: print("REG ERR", e)
try:
    print("MAP", str(b.mem_map())[:220])
except Exception as e: print("MAP ERR", e)
b.kill(); b.close(); print("DONE")
