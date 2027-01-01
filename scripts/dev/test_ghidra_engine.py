import sys, json, time
sys.path.insert(0, r"D:\Hacking\Reverse Engeneering\universal-re-mcp\src")
from universal_re_mcp.eal.ghidra_engine import GhidraEngine
t0=time.time()
e = GhidraEngine(r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\crackme_win64.exe",
    artifacts_dir=r"D:\Hacking\Reverse Engeneering\universal-re-mcp\artifacts",
    ghidra_dir=r"D:\Hacking\Reverse Engeneering\tools\disassemblers\ghidra",
    java_home=r"D:\Hacking\Reverse Engeneering\tools\runtimes\jdk21")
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
