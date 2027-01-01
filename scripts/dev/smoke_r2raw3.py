import subprocess, time, os
os.environ["TERM"]="dumb"
R2=r"D:\Hacking\Reverse Engeneering\tools\disassemblers\radare2\bin\radare2.exe"
exe=r"D:\Hacking\Reverse Engeneering\universal-re-mcp\fixtures\crackme_win64.exe"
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
