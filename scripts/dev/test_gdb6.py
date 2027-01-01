import sys, time, json
sys.path.insert(0, r"D:\Hacking\Reverse Engeneering\universal-re-mcp\src")
from universal_re_mcp.dal.gdb_mi import GdbMiBackend
b = GdbMiBackend(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\artifacts", r"D:\Tools\mingw64\bin\gdb.exe", timeout=20)
b.start(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\crackme_auto.exe")
mods = b.mem_modules()
print("MODS", json.dumps([m for m in mods["modules"] if m["name"] and "crackme" in m["name"].lower()])[:400])
base = next((m["addr_int"] for m in mods["modules"] if m["name"] and "crackme" in m["name"].lower()), None)
print("BASE", hex(base) if base else None)
b.bp_add("check_pw")
b.continue_()
for _ in range(12):
    e = b.wait_event(3)
    if e and (e.symbol == "check_pw" or e.kind in ("exit","signal")):
        print("HIT", e.kind, e.symbol, hex(e.addr or 0)); break
print("REGS", json.dumps(b.reg_read(["rip","rcx","rsp"])))
print("BT", json.dumps(b.backtrace(4)))
print("FRAME", json.dumps(b.frame_info())[:200])
print("LOCALS", json.dumps(b._command("-stack-list-arguments 1"))[:300])
print("INFOFILES", b._console("info files")[:300])
if base:
    print("MEM", json.dumps(b.mem_read(hex(base+0x4000), 24)))
    print("MEMSEARCH", json.dumps(b.mem_search("flag{", kind="text", address=hex(base+0x4000), size=0x1000))[:300])
print("THREADS", json.dumps(b.thread_list())[:300])
b.kill(); b.close()
print("OK")
