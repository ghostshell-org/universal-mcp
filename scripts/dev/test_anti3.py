import sys, time
sys.path.insert(0, r"D:\Hacking\Reverse Engeneering\universal-re-mcp\src")
from universal_re_mcp.config import load_config
from universal_re_mcp.dal.manager import DebuggerManager
from universal_re_mcp.tools.anti_tools import FRIDA_BYPASS_JS
cfg = load_config()
dm = DebuggerManager(cfg, {"debuggers": {"frida": {"available": True}}})
sess = dm.start(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\loop_target.exe",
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
