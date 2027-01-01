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

import subprocess, time, os
os.environ["TERM"]="dumb"
R2=str(TOOLS_ROOT / "disassemblers\radare2\bin\radare2.exe")
exe=str(FIXTURES / "crackme_win64.exe")
r2 = subprocess.Popen([R2,"-2","-q0",exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
first = r2.stdout.read(1); print("initial:", first)
def cmd(c, timeout=120):
    r2.stdin.write((c+"\n").encode()); r2.stdin.flush()
    buf=b""; t0=time.time()
    while True:
        ch=r2.stdout.read(1)
        if not ch: return "EOF"
        if ch==b"\x00": break
        buf+=ch
        if time.time()-t0>timeout: return "TIMEOUT:"+buf.decode(errors="replace")[:200]
    return buf.decode(errors="replace")
print("?V:", cmd("?V").strip()[:60])
t0=time.time(); cmd("aaa"); print("aaa", round(time.time()-t0,1),"s")
print("aflc:", cmd("aflc").strip())
print(cmd("pd 4 @ sym.check_pw")[:400])
cmd("q!"); r2.wait(timeout=5); print("raw3 OK")
