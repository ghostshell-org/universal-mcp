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
from universal_re_mcp.dal.gdb_mi import GdbMiBackend
b = GdbMiBackend(str(ARTIFACTS), str(GDB))
print("START", b.start(str(FIXTURES / "crackme_auto.exe"))["state"]["session_state"])
print("BP", b.bp_add("check_pw"))
print("CONT", b.continue_()["state"]["session_state"])
ev = None
for _ in range(10):
    e = b.wait_event(5, kinds=None)
    if e is None: break
    print("  evt", e.kind, e.symbol)
    if e.kind in ("breakpoint-hit","exit","signal","paused"):
        ev = e
        if e.symbol == "check_pw" or e.kind in ("exit","signal"): break
print("EVENT", json.dumps(ev.to_dict())[:400] if ev else None)
print("REGS", json.dumps(b.reg_read(["rip","rsp","rcx"]))[:300])
print("BT", json.dumps(b.backtrace(5))[:400])
print("BPLIST", json.dumps(b.bp_list())[:300])
print("REGWRITE", b.reg_write("rcx", "0x41"))
print("STEP", b.step("over")["state"]["session_state"]); ev=b.wait_event(10); print("STEP EV", ev.kind if ev else None, ev.symbol if ev else None)
print("MEM", json.dumps(b.mem_read("0x140004000", 24))[:300])
print("MODULES", json.dumps(b.mem_modules())[:300])
print("THREADS", json.dumps(b.thread_list())[:300])
print("LOCALS", json.dumps(b.locals_())[:300])
print("EVAL", json.dumps(b.evaluate("(char*)0x140004000"))[:200])
print("KILL", b.kill()["state"]["target_state"])
b.close()
print("DONE")
