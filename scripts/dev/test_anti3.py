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

import sys, time
sys.path.insert(0, str(REPO_SRC))
from universal_re_mcp.config import load_config
from universal_re_mcp.dal.manager import DebuggerManager
from universal_re_mcp.tools.anti_tools import FRIDA_BYPASS_JS
cfg = load_config()
dm = DebuggerManager(cfg, {"debuggers": {"frida": {"available": True}}})
sess = dm.start(str(FIXTURES / "loop_target.exe"),
                backend="frida", backend_options={"resume": False})
be = sess.backend
be.load_script("anti", FRIDA_BYPASS_JS)
be.continue_(); time.sleep(1.0)
print("PEB patch:", be.eval_js("globalThis.__pebPatch()"), flush=True)
print("BeingDebugged:", be.eval_js("globalThis.__peb ? globalThis.__peb.add(2).readU8() : -1"), flush=True)
for _ in range(3):
    ev = be.wait_event(2)
    if ev: print("EV:", ev.kind, str(ev.data)[:160], flush=True)
try: be.kill()
except Exception: pass
dm.close(sess.id); print("DONE", flush=True)
