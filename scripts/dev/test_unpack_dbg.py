import sys, time, traceback
sys.path.insert(0, r"D:\Hacking\Reverse Engeneering\universal-re-mcp\src")
from universal_re_mcp.dal.gdb_mi import GdbMiBackend
b = GdbMiBackend(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\artifacts", r"D:\Tools\mingw64\bin\gdb.exe", timeout=60)
r=b.start(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\crackme_upx.exe")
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
