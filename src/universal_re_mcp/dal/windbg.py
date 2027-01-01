"""WinDbg/CDB backend (R13): subprocess cdb, prompt-synchronized commands.

Uses the classic cdb console protocol: write a command, read output until the
next `N:MMM>` prompt. Events (breakpoint hits, ModLoad, exits, exceptions) are
parsed from the stream into the normalized DAL event schema.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebuggerBackend, SessionState, TargetState

PROMPT_RE = re.compile(r"^(\d+):(\d{3})>")
MODLOAD_RE = re.compile(r"ModLoad:\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+(\S+)")
BP_HIT_RE = re.compile(r"Breakpoint\s+(\d+)\s+hit")
EXIT_RE = re.compile(r"exited with code|Quit:")
EXC_RE = re.compile(r"(\S+):\s+(Access violation|.*exception)", re.I)


def _find_cdb(cfg_path: str | None) -> str:
    import glob
    import shutil
    if cfg_path and Path(cfg_path).exists():
        return cfg_path
    p = shutil.which("cdb")
    if p:
        return p
    for pat in (os.path.join(os.environ.get("LOCALAPPDATA", ""),
                             "Microsoft", "WindowsApps",
                             "Microsoft.WinDbg_*", "cdbX64.exe"),):
        hits = glob.glob(pat)
        if hits:
            return hits[0]
    raise UrmError("BACKEND_MISSING", "cdb not found",
                   "winget install Microsoft.WinDbg, or set URM_CDB")


class WindbgBackend(DebuggerBackend):
    name = "windbg"
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=True, snapshots=True, tracing=False, remote=True, kernel=True,
        attach=True, spawn=True,
    )

    def __init__(self, artifacts_dir: str | Path, cdb_path: str | None = None,
                 timeout: float = 30):
        super().__init__(artifacts_dir)
        self._cdb = cdb_path or os.environ.get("URM_CDB") or _find_cdb(cdb_path)
        self.timeout = timeout
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._buf: list[str] = []
        self._prompt_seen = False
        self._out_log = Path(artifacts_dir) / f"cdb_{int(time.time())}.log"
        Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
        self._log_fh = self._out_log.open("ab")
        self._reader: threading.Thread | None = None

    # ------------------------------------------------------------------
    def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        for raw in self._proc.stdout:
            line = raw.rstrip("\r\n")
            with self._cond:
                self._buf.append(line)
                self._log_fh.write((line + "\n").encode("utf-8", "replace"))
                if PROMPT_RE.match(line):
                    self._prompt_seen = True
                    self._cond.notify_all()
        with self._cond:
            self._prompt_seen = True
            self._cond.notify_all()

    def _start_process(self, argv: list[str]) -> None:
        env = os.environ.copy()
        env.setdefault("_NT_SYMBOL_PATH", "srv**https://msdl.symbol.microsoft.com/download/symbols")
        self._proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", bufsize=1, env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self._reader = threading.Thread(target=self._read_loop, name="cdb-reader", daemon=True)
        self._reader.start()

    def _command(self, cmd: str, timeout: float | None = None) -> str:
        """Run one cdb command and return its output (up to the next prompt)."""
        if not self._proc or self._proc.poll() is not None:
            raise UrmError("ENGINE_CRASHED", "cdb is not running", "restart the session")
        timeout = timeout or self.timeout
        with self._cond:
            self._buf.clear()
            self._prompt_seen = False
            try:
                self._proc.stdin.write(cmd + "\n")
                self._proc.stdin.flush()
            except Exception as exc:
                raise UrmError("ENGINE_CRASHED", f"cdb write failed: {exc}")
            deadline = time.time() + timeout
            while not self._prompt_seen:
                remain = deadline - time.time()
                if remain <= 0 or self._proc.poll() is not None:
                    break
                self._cond.wait(min(remain, 1.0))
            out = "\n".join(self._buf)
        self._parse_events(out)
        return out

    def _parse_events(self, out: str) -> None:
        for line in out.splitlines():
            m = BP_HIT_RE.search(line)
            if m:
                self.target_state = TargetState.PAUSED
                self.session_state = SessionState.PAUSED
                self.emit("breakpoint-hit", reason="breakpoint", data={"number": int(m.group(1))})
                continue
            m = MODLOAD_RE.search(line)
            if m:
                self.emit("module-load", data={"name": m.group(3),
                                               "base": hex(int(m.group(1), 16))})
                continue
            if EXIT_RE.search(line):
                self.target_state = TargetState.EXITED
                self.session_state = SessionState.TERMINATED
                self.emit("exit", data={"line": line.strip()[:200]})
                continue
            if EXC_RE.search(line) and "exception" in line.lower():
                self.target_state = TargetState.PAUSED
                self.session_state = SessionState.PAUSED
                self.emit("exception", data={"line": line.strip()[:200]})
                continue
            if line.strip().startswith("CreateProcess"):
                self.emit("started", data={"line": line.strip()[:200]})

    # ------------------------------------------------------------------
    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        if not Path(program).exists():
            raise UrmError("NOT_FOUND", f"program not found: {program}")
        self.program = str(Path(program).resolve())
        argv = [self._cdb, "-G", "-lines", "-o",
                "-y", str(Path(self.program).parent), "-c", ".sympath+ .;srv*https://msdl.symbol.microsoft.com/download/symbols",
                self.program] + list(args or [])
        self._start_process(argv)
        # cdb stops at the initial breakpoint: consume startup up to the prompt
        self._await_prompt(60)
        out = "\n".join(self._buf)
        self._parse_events(out)
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        m = re.search(r"(\d+)\s+" + re.escape(self.program), out)
        self.pid = int(m.group(1)) if m else None
        self.emit("started", data={"pid": self.pid})
        return {"program": self.program, "pid": self.pid, "backend": self.name,
                "state": self.status()}

    def _await_prompt(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        with self._cond:
            while not self._prompt_seen and time.time() < deadline:
                self._cond.wait(1.0)
            return self._prompt_seen

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        if pid is None:
            raise UrmError("BAD_ARGS", "cdb attach requires a pid")
        argv = [self._cdb, "-G", "-p", str(int(pid))]
        self._start_process(argv)
        self._await_prompt(60)
        self.pid = int(pid)
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        self.emit("attached", data={"pid": pid})
        return {"pid": pid, "backend": self.name, "state": self.status()}

    def detach(self) -> dict:
        try:
            self._command("qd", timeout=15)
        except Exception:
            pass
        self.session_state = SessionState.TERMINATED
        self.emit("detached")
        return {"detached": True, "state": self.status()}

    def kill(self) -> dict:
        try:
            self._command("q", timeout=15)
        except Exception:
            pass
        try:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()
        except Exception:
            pass
        self.session_state = SessionState.TERMINATED
        self.target_state = TargetState.EXITED
        self.emit("killed")
        return {"killed": True, "state": self.status()}

    def continue_(self) -> dict:
        self._command("g")
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"continued": True, "state": self.status()}

    def pause(self) -> dict:
        try:
            self._proc.stdin.write("\x03")  # CTRL+C breaks into cdb
            self._proc.stdin.flush()
        except Exception as exc:
            raise UrmError("INTERNAL", f"pause failed: {exc}")
        return {"paused": True, "state": self.status()}

    def step(self, mode: str = "into") -> dict:
        cmd = {"into": "t", "over": "p", "out": "gu"}.get(mode)
        if not cmd:
            raise UrmError("BAD_ARGS", f"unknown step mode {mode!r}")
        out = self._command(cmd, timeout=self.timeout)
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        return {"stepped": mode, "state": self.status(), "output": out[-500:]}

    def run_to(self, address: str | int) -> dict:
        expr = address if isinstance(address, str) else hex(address)
        self._command(f"bp /1 {expr}")
        self._command("g")
        return {"run_to": expr, "state": self.status()}

    # -- breakpoints ----------------------------------------------------
    def bp_add(self, address: str | int, kind: str = "sw", condition: str | None = None,
               hit_count: int | None = None, name: str | None = None) -> dict:
        expr = address if isinstance(address, str) else hex(address)
        out = self._command(f"bp {expr}")
        return {"address": str(address), "kind": kind, "output": out[-400:]}

    def bp_delete(self, bp_id: Any) -> dict:
        return {"output": self._command(f"bc {int(bp_id)}")[-300:]}

    def bp_toggle(self, bp_id: Any, enabled: bool | None = None) -> dict:
        if enabled is True:
            cmd = f"be {int(bp_id)}"
        elif enabled is False:
            cmd = f"bd {int(bp_id)}"
        else:
            cmd = f"bd {int(bp_id)}"
        return {"output": self._command(cmd)[-300:]}

    def bp_list(self) -> dict:
        out = self._command("bl")
        bps = []
        for line in out.splitlines():
            m = re.search(r"^(\d+)\s+(e|x)\s+([0-9a-f`]+)", line.strip())
            if m:
                bps.append({"id": int(m.group(1)), "enabled": m.group(2) == "e",
                            "addr": m.group(3).replace("`", ""), "raw": line.strip()[:150]})
        return {"breakpoints": bps, "total": len(bps)}

    # -- registers / memory ---------------------------------------------
    def reg_read(self, names: list[str] | None = None, which: str = "gp") -> dict:
        out = self._command("r")
        regs: dict[str, str] = {}
        for m in re.finditer(r"(\w+)=([0-9a-f`]+)", out):
            key, val = m.group(1), m.group(2).replace("`", "")
            if names:
                if key.lower() in [n.lower() for n in names]:
                    regs[key] = "0x" + val.lstrip("0") or "0x0"
            elif which == "gp":
                gp = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                      "rip", "eflags"}
                if key.lower() in gp:
                    regs[key] = "0x" + val.lstrip("0") or "0x0"
        return {"registers": regs, "count": len(regs), "format": "hex"}

    def reg_write(self, name: str, value: str | int) -> dict:
        val = value if isinstance(value, str) else hex(int(value))
        out = self._command(f"r {name}={val}")
        return {"name": name, "value": val, "output": out[-200:]}

    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        addr = address if isinstance(address, str) else hex(address)
        out = self._command(f"db {addr} L{int(size)}")
        hexs = ""
        for line in out.splitlines():
            tokens = line.replace("`", " ").split()
            got = []
            for tok in tokens:
                t = tok.rstrip("-")
                if len(t) == 2 and all(c in "0123456789abcdefABCDEF" for c in t):
                    got.append(t)
                elif got:
                    break
            if len(got) >= 4:
                hexs += "".join(got)
        data = bytes.fromhex(hexs) if hexs else b""
        ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        out_d = {"address": addr, "size": len(data), "hex": data.hex()}
        if fmt in ("ascii", "both"):
            out_d["ascii"] = ascii_s
        if fmt == "raw":
            out_d["bytes"] = list(data)
        return out_d

    def mem_write(self, address: str | int, hex_bytes: str) -> dict:
        addr = address if isinstance(address, str) else hex(address)
        clean = hex_bytes.replace(" ", "")
        bts = " ".join(clean[i:i + 2] for i in range(0, len(clean), 2))
        out = self._command(f"eb {addr} {bts}")
        return {"address": addr, "written": True, "output": out[-200:]}

    def mem_modules(self) -> dict:
        out = self._command("lm")
        mods = []
        for line in out.splitlines():
            m = re.match(r"\s*([0-9a-f`]+)\s+([0-9a-f`]+)\s+(\S+)\s+(\S+)", line)
            if m:
                mods.append({"name": m.group(4), "addr": hex(int(m.group(1).replace("`", ""), 16)),
                             "addr_int": int(m.group(1).replace("`", ""), 16),
                             "end": m.group(2).replace("`", "")})
        return {"modules": mods, "total": len(mods)}

    def mem_map(self) -> dict:
        return {"raw": self._command("!address")[:6000]}

    def mem_watch(self, address: str | int, size: int = 1, on: str = "wr") -> dict:
        addr = address if isinstance(address, str) else hex(address)
        cmd = {"rd": "r", "wr": "w", "rw": "w"}.get(on, "w")
        out = self._command(f"ba {cmd}1 {addr}")
        return {"output": out[-300:]}

    # -- threads / stack ------------------------------------------------
    def thread_list(self) -> dict:
        out = self._command("~")
        threads = []
        for line in out.splitlines():
            m = re.match(r"\.\s*(\d+)\s+(\d+)\s+([0-9a-f`]+)\s+(\S+)", line)
            if m:
                threads.append({"id": int(m.group(1)), "state": m.group(4)})
        return {"threads": threads, "total": len(threads)}

    def thread_switch(self, thread_id: int) -> dict:
        return {"output": self._command(f"~{int(thread_id)}s")[-200:]}

    def backtrace(self, depth: int = 20) -> dict:
        out = self._command(f"k{int(depth)}")
        frames = []
        for line in out.splitlines():
            m = re.match(r"\s*(\w+)\s*:\s*([0-9a-f`]+)\s*([0-9a-f`]+)\s+(\S+)", line)
            if m:
                frames.append({"frame": m.group(1), "ret_addr": m.group(3).replace("`", ""),
                               "symbol": m.group(4)})
        return {"frames": frames, "total": len(frames)}

    def locals_(self) -> dict:
        return {"raw": self._command("dv")[:4000]}

    def args_(self) -> dict:
        return {"raw": self._command("dv /t /v")[:4000]}

    def evaluate(self, expression: str) -> dict:
        out = self._command(f"?? {expression}")
        return {"expression": expression, "output": out[-500:]}

    def status(self) -> dict[str, Any]:
        st = super().status()
        st["alive"] = bool(self._proc and self._proc.poll() is None)
        return st

    def close(self) -> None:
        try:
            if self._proc and self._proc.poll() is None:
                try:
                    self._command("qd", timeout=5)
                except Exception:
                    pass
                try:
                    self._proc.terminate()
                except Exception:
                    pass
        finally:
            try:
                self._log_fh.close()
            except Exception:
                pass
