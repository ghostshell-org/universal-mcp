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
name = "anti_test"
be.load_script(name, FRIDA_BYPASS_JS)
be.continue_(); time.sleep(0.8)
for i in range(4):
    try:
        r = be.call_script(name, "pebpatch")
        print("pebpatch:", r, flush=True)
        if isinstance(r, str) and r.startswith("ok"): break
    except Exception as e:
        print("patch exc:", str(e)[:120], flush=True)
    time.sleep(0.5)
ev = be.wait_event(2)
while ev:
    print("EV:", ev.kind, str(ev.data)[:140], flush=True)
    if ev.kind in ("message","output"): break
    ev = be.wait_event(1)
try: be.kill()
except Exception: pass
dm.close(sess.id); print("DONE", flush=True)
