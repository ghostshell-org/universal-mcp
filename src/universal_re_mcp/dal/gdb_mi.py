"""GDB/MI backend: structured, parseable GDB control (R13).

Covers local gdb, gdbserver remote, breakpoints, registers, memory, threads,
frames, and event-driven stops. Based on the GDB/MI machine interface.
"""

from __future__ import annotations

import os
import queue
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebugEvent, DebuggerBackend, SessionState, TargetState

# ---------------------------------------------------------------------------
# MI result parser
# ---------------------------------------------------------------------------
_ESC = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}


def _read_string(s: str, i: int) -> tuple[str, int]:
    assert s[i] == '"'
    i += 1
    out = []
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            out.append(_ESC.get(s[i + 1], s[i + 1]))
            i += 2
            continue
        if c == '"':
            return "".join(out), i + 1
        out.append(c)
        i += 1
    return "".join(out), i


def _parse_value(s: str, i: int) -> tuple[Any, int]:
    while i < len(s) and s[i] in " \t":
        i += 1
    if i >= len(s):
        return "", i
    c = s[i]
    if c == '"':
        return _read_string(s, i)
    if c == "{":
        obj: dict[str, Any] = {}
        i += 1
        while i < len(s) and s[i] != "}":
            while i < len(s) and s[i] in " ,\t":
                i += 1
            if i >= len(s) or s[i] == "}":
                break
            start = i
            while i < len(s) and s[i] not in "=,}":
                i += 1
            key = s[start:i].strip()
            if i < len(s) and s[i] == "=":
                val, i = _parse_value(s, i + 1)
                obj[key] = val
            else:
                if i == start:
                    i += 1
                break
            while i < len(s) and s[i] in " ,\t":
                i += 1
        if i < len(s) and s[i] == "}":
            i += 1
        return obj, i
    if c == "[":
        arr: list[Any] = []
        i += 1
        while i < len(s) and s[i] != "]":
            while i < len(s) and s[i] in " ,\t":
                i += 1
            if i >= len(s) or s[i] == "]":
                break
            start = i
            if s[i] in '{["':
                # composite value (tuple/list/string), not a name=value result
                val, i = _parse_value(s, i)
                arr.append(val)
                if i == start:
                    i += 1
                continue
            # a list element may be a result (name=value) or a bare value
            k = i
            while k < len(s) and s[k] not in "=,]}":
                k += 1
            if k < len(s) and s[k] == "=":
                key = s[i:k].strip()
                val, i = _parse_value(s, k + 1)
                arr.append({key: val})
            else:
                val, i = _parse_value(s, i)
                arr.append(val)
            if i == start:  # never stall
                i += 1
        if i < len(s) and s[i] == "]":
            i += 1
        return arr, i
    start = i
    while i < len(s) and s[i] not in ",}]":
        i += 1
    return s[start:i].strip(), i


def parse_mi_line(line: str) -> dict[str, Any] | None:
    """Parse one MI record line into {token, kind, cls, payload}."""
    m = re.match(r"^(\d*)([\^=*+~&@])(.*)$", line, re.S)
    if not m:
        return None
    token, kind, rest = m.group(1), m.group(2), m.group(3)
    if kind in ("~", "&", "@"):
        return {"token": token, "kind": kind, "cls": rest, "payload": {}, "raw": rest}
    sep = rest.find(",")
    cls = rest if sep < 0 else rest[:sep]
    payload: dict[str, Any] = {}
    if sep >= 0:
        body = rest[sep + 1:]
        i = 0
        while i < len(body):
            while i < len(body) and body[i] in " ,\t":
                i += 1
            if i >= len(body):
                break
            j = i
            while j < len(body) and body[j] not in "=,":
                j += 1
            key = body[i:j]
            if j < len(body) and body[j] == "=":
                val, i = _parse_value(body, j + 1)
                payload[key] = val
            else:
                i = j
            while i < len(body) and body[i] in " ,\t":
                i += 1
    return {"token": token, "kind": kind, "cls": cls.strip(), "payload": payload, "raw": rest}


def _to_int(v: Any) -> int | None:
    try:
        if isinstance(v, str) and v.startswith("0x"):
            return int(v, 16)
        return int(v)
    except Exception:
        return None


def _mi_quote(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


# ---------------------------------------------------------------------------
class GdbMiBackend(DebuggerBackend):
    name = "gdb"
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=False, snapshots=False, tracing=False, remote=True, kernel=False,
        attach=True, spawn=True,
    )

    def __init__(self, artifacts_dir: str | Path, gdb_path: str, timeout: float = 30):
        super().__init__(artifacts_dir)
        self.gdb_path = gdb_path
        self.timeout = timeout
        self._proc: subprocess.Popen | None = None
        self._log = Path(artifacts_dir) / f"gdb_{int(time.time())}.log"
        self._log.parent.mkdir(parents=True, exist_ok=True)
        self._log_fh = self._log.open("ab")
        self._token = 0
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[threading.Event, dict]] = {}
        self._reader: threading.Thread | None = None
        self._running = False
        self._breakpoints: dict[int, dict] = {}
        self._gdb_path = gdb_path
        self._console_buf = ""
        self._symbols_ok = True

    # ------------------------------------------------------------------
    def _spawn(self) -> None:
        env = os.environ.copy()
        env.setdefault("TERM", "dumb")
        self._proc = subprocess.Popen(
            [self._gdb_path, "--interpreter=mi", "-q", "-nx"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._log_fh,
            text=True, encoding="utf-8", errors="replace", bufsize=1, env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self._running = True
        self._reader = threading.Thread(target=self._read_loop, name="gdb-mi-reader", daemon=True)
        self._reader.start()
        self.trace = ""
        self._console_buf = ""
        for cmd in ("-gdb-set mi-async on", "-gdb-set confirm off",
                    "-gdb-set pagination off", "-gdb-set print pretty off",
                    "-gdb-set width 0", "-gdb-set auto-solib-add off",
                    "-gdb-set symbol-loading off"):
            try:
                self._command(cmd, timeout=10)
            except Exception:
                pass

    def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        self._raw_tail: list[str] = []
        for line in self._proc.stdout:
            line = line.rstrip("\r\n")
            if not line:
                continue
            self._raw_tail.append(line)
            if len(self._raw_tail) > 200:
                self._raw_tail = self._raw_tail[-150:]
            try:
                rec = parse_mi_line(line)
            except Exception:
                rec = None
            if not rec:
                continue
            try:
                token = rec["token"]
                if rec["kind"] == "^" and token and token in self._pending:
                    ev, holder = self._pending[token]
                    holder["record"] = rec
                    ev.set()
                    continue
                if rec["kind"] in ("~", "&", "@"):
                    raw = rec.get("raw") or ""
                    try:
                        if raw.startswith('"'):
                            text, _ = _read_string(raw, 0)
                            self._console_buf += text
                    except Exception:
                        pass
                    continue
                self._handle_async(rec)
            except Exception as exc:
                self.events.put(DebugEvent(kind="error",
                                           data={"line": line[:300], "error": str(exc)}))
        self._running = False
        self.events.put(DebugEvent(kind="output", data={"line": "gdb exited"}))

    def _handle_async(self, rec: dict[str, Any]) -> None:
        cls = rec["cls"]
        p = rec["payload"]
        if rec["kind"] == "*" and cls == "stopped":
            reason = str(p.get("reason", ""))
            frame = p.get("frame") if isinstance(p.get("frame"), dict) else {}
            addr = _to_int(frame.get("addr"))
            func = frame.get("func")
            thread_id = _to_int(p.get("thread-id"))
            kind = "paused"
            bpid = None
            if reason.startswith("breakpoint-hit"):
                kind = "breakpoint-hit"
                bpid = _to_int(p.get("bkptno"))
            elif reason in ("exited-normally", "exited", "exited-signalled"):
                kind = "exit"
                self.target_state = TargetState.EXITED
                self.session_state = SessionState.TERMINATED
            elif reason in ("signal-received",):
                kind = "signal"
            elif reason.startswith("watchpoint"):
                kind = "breakpoint-hit"
                bpid = _to_int(p.get("bkptno"))
            if kind != "exit":
                self.target_state = TargetState.PAUSED
                self.session_state = SessionState.PAUSED
            self.emit(kind, thread_id=thread_id, addr=addr, symbol=func, reason=reason,
                      data={k: v for k, v in p.items() if k not in ("frame",)})
        elif rec["kind"] == "*" and cls == "running":
            self.target_state = TargetState.RUNNING
            self.session_state = SessionState.RUNNING
            self.emit("running", thread_id=_to_int(p.get("thread-id")))
        elif rec["kind"] == "=" and cls == "thread-group-started":
            pid = _to_int(p.get("pid"))
            if pid:
                self.pid = pid
        elif rec["kind"] == "=" and cls == "thread-created":
            self.emit("thread-create", thread_id=_to_int(p.get("id")))
        elif rec["kind"] == "=" and cls in ("library-loaded", "library-unloaded"):
            self.emit("module-load" if cls == "library-loaded" else "module-unload",
                      data={"name": p.get("host-name") or p.get("target-name"),
                            "addr": p.get("target-name")})
        elif rec["kind"] == "=" and cls == "breakpoint-created":
            bp = p.get("bkpt") or {}
            if isinstance(bp, dict):
                n = _to_int(bp.get("number"))
                if n is not None:
                    self._breakpoints[n] = bp
                    self.emit("breakpoint-created", addr=_to_int(bp.get("addr")),
                              symbol=bp.get("func"), data={"number": n})
        elif rec["kind"] == "=" and cls in ("breakpoint-modified", "breakpoint-deleted"):
            bp = p.get("bkpt") or {}
            if isinstance(bp, dict):
                n = _to_int(bp.get("number"))
                if n is not None:
                    self._breakpoints[n] = bp
        elif rec["kind"] == "~" or rec["kind"] == "&":
            pass  # console output; keep quiet for token discipline

    # ------------------------------------------------------------------
    def _command(self, cmd: str, timeout: float | None = None) -> dict[str, Any]:
        if not self._proc or self._proc.poll() is not None:
            raise UrmError("ENGINE_CRASHED", "gdb is not running", "restart the debug session")
        timeout = timeout or self.timeout
        with self._lock:
            self._token += 1
            token = str(self._token)
        ev = threading.Event()
        holder: dict[str, Any] = {}
        self._pending[token] = (ev, holder)
        try:
            assert self._proc.stdin
            self._proc.stdin.write(f"{token}{cmd}\n")
            self._proc.stdin.flush()
        except Exception as exc:
            self._pending.pop(token, None)
            raise UrmError("ENGINE_CRASHED", f"gdb write failed: {exc}")
        if not ev.wait(timeout):
            self._pending.pop(token, None)
            raise UrmError("TIMEOUT", f"gdb command timed out: {cmd[:80]}", retryable=True)
        self._pending.pop(token, None)
        rec = holder.get("record") or {}
        if rec.get("kind") == "^" and rec.get("cls") == "error":
            msg = rec["payload"].get("msg", "gdb error")
            raise UrmError("INTERNAL", f"gdb: {msg}", retryable=True)
        return rec.get("payload") or {}

    def _console(self, cmd: str, timeout: float | None = None) -> str:
        self._console_buf = ""
        self._command(f'-interpreter-exec console {_mi_quote(cmd)}', timeout=timeout)
        return self._console_buf

    # ------------------------------------------------------------------
    def _load_target(self, program: str, timeout: float = 60) -> None:
        """Load the target. Packed binaries can hang GDB's symbol reader, so the
        exec file is loaded first and symbols are attempted with a short timeout;
        on a stall we restart gdb clean without symbols."""
        self._command(f"-file-exec-file {_mi_quote(program)}", timeout=timeout)
        self._symbols_ok = False
        try:
            self._command(f"-file-symbol-file {_mi_quote(program)}", timeout=8)
            self._symbols_ok = True
        except UrmError:
            try:
                self._proc.terminate()  # type: ignore[union-attr]
                self._proc.wait(timeout=5)  # type: ignore[union-attr]
            except Exception:
                try:
                    self._proc.kill()  # type: ignore[union-attr]
                except Exception:
                    pass
            self._proc = None
            self._spawn()
            self._command(f"-file-exec-file {_mi_quote(program)}", timeout=timeout)
            self._symbols_ok = False

    def _rebase(self, addr: int) -> int:
        """Map a preferred (static) image address onto the ASLR-loaded module."""
        try:
            import pefile
            pe = pefile.PE(self.program, fast_load=True)
            pref = int(pe.OPTIONAL_HEADER.ImageBase)
            size = int(pe.OPTIONAL_HEADER.SizeOfImage)
            pe.close()
            base = self.image_base()
            if base and pref <= addr < pref + size:
                return base + (addr - pref)
        except Exception:
            pass
        return addr

    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        if not Path(program).exists():
            raise UrmError("NOT_FOUND", f"program not found: {program}")
        if not self._proc:
            self._spawn()
        self.program = str(Path(program).resolve())
        self.session_state = SessionState.LOADED
        if cwd:
            self._command(f"-environment-cd {_mi_quote(str(cwd))}")
        self._load_target(self.program)
        if args:
            self._command("-exec-arguments " + " ".join(args))
        # stop at main (symbol-rich binaries) or at the very first instruction
        # (packed/stripped binaries: 'starti' lands in the loader stub)
        stopped_ok = False
        if self._symbols_ok:
            try:
                self._command("-break-insert -t main", timeout=20)
                stopped_ok = True
            except Exception:
                pass
        if stopped_ok:
            self._command("-exec-run", timeout=60)
        else:
            self._command(f'-interpreter-exec console {_mi_quote("starti")}', timeout=60)
        self.target_state = TargetState.RUNNING
        self.session_state = SessionState.RUNNING
        # gdb stops at the entry point shortly after -exec-run; wait for it so
        # the next command is not rejected with "thread is running".
        self._await_stop(5.0)
        self.emit("started", data={"program": self.program})
        return {"program": self.program, "backend": self.name, "state": self.status()}

    def _await_stop(self, timeout: float = 5.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.target_state in (TargetState.PAUSED, TargetState.EXITED):
                return True
            time.sleep(0.05)
        return False

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        if not self._proc:
            self._spawn()
        if pid is not None:
            self._command(f"-target-attach {int(pid)}", timeout=60)
            self.pid = int(pid)
        elif name:
            self._console(f"attach {name}", timeout=60)
        else:
            raise UrmError("BAD_ARGS", "attach needs pid or process name")
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        self.emit("attached", data={"pid": pid, "name": name})
        return {"pid": pid, "name": name, "backend": self.name, "state": self.status()}

    def connect_remote(self, host: str = "127.0.0.1", port: int = 1234,
                       program: str | None = None) -> dict:
        if not self._proc:
            self._spawn()
        if program:
            program_p = str(Path(program).resolve())
            self._load_target(program_p)
            self.program = program_p
        self._command(f"-target-select remote {host}:{int(port)}", timeout=60)
        self.session_state = SessionState.LOADED
        self.target_state = TargetState.LOADED
        self.emit("connected", data={"host": host, "port": port})
        return {"host": host, "port": int(port), "backend": self.name, "state": self.status()}

    def detach(self) -> dict:
        try:
            self._command("-target-detach", timeout=30)
        finally:
            self.session_state = SessionState.TERMINATED
            self.target_state = TargetState.NONE
        self.emit("detached")
        return {"detached": True, "state": self.status()}

    def kill(self) -> dict:
        try:
            self._command("-gdb-exit", timeout=10)
        except Exception:
            pass
        try:
            if self._proc:
                self._proc.terminate()
                self._proc.wait(timeout=5)
        except Exception:
            try:
                self._proc.kill()  # type: ignore[union-attr]
            except Exception:
                pass
        self.session_state = SessionState.TERMINATED
        self.target_state = TargetState.EXITED
        self.emit("killed")
        return {"killed": True, "state": self.status()}

    def continue_(self) -> dict:
        self._command("-exec-continue", timeout=30)
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"continued": True, "state": self.status()}

    def pause(self) -> dict:
        try:
            self._command("-exec-interrupt", timeout=30)
        except UrmError:
            try:
                self._proc.send_signal(2)  # type: ignore[union-attr]
            except Exception:
                pass
        return {"paused": True, "state": self.status()}

    def step(self, mode: str = "into") -> dict:
        cmd = {"into": "-exec-step", "over": "-exec-next", "out": "-exec-finish"}.get(mode)
        insn = {"into": "-exec-step-instruction", "over": "-exec-next-instruction",
                "out": "-exec-finish"}.get(mode)
        if not cmd:
            raise UrmError("BAD_ARGS", f"unknown step mode {mode!r}", "use into|over|out")
        try:
            self._command(cmd, timeout=30)
        except UrmError:
            # "Cannot find bounds of current function" (loader stubs, packed code):
            # fall back to instruction-level stepping.
            if insn and insn != cmd:
                self._command(insn, timeout=30)
            else:
                raise
        return {"stepped": mode, "state": self.status()}

    def run_to(self, address: str | int) -> dict:
        expr = address if isinstance(address, str) else hex(address)
        res = self._command(f"-break-insert -t {expr}", timeout=30)
        bp = res.get("bkpt") or {}
        self._command("-exec-continue", timeout=30)
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"run_to": expr, "temp_bp": bp.get("number"), "state": self.status()}

    # -- breakpoints ----------------------------------------------------
    def bp_add(self, address: str | int, kind: str = "sw", condition: str | None = None,
               hit_count: int | None = None, name: str | None = None) -> dict:
        expr = address if isinstance(address, str) else hex(address)
        parts = ["-break-insert"]
        if kind == "hw":
            parts.append("-h")
        if condition:
            parts.append(f"-c {_mi_quote(condition)}")
        if hit_count:
            parts.append(f"-i {int(hit_count)}")
        parts.append(str(expr))
        try:
            res = self._command(" ".join(parts), timeout=30)
        except UrmError:
            # symbol resolution failed (packed/stripped binary): try a rebased
            # static address (ASLR-safe, R19)
            try:
                addr = int(str(address), 0)
            except ValueError:
                raise
            rebased = self._rebase(addr)
            if rebased == addr:
                raise
            parts = ["-break-insert"] + (["-h"] if kind == "hw" else [])
            if condition:
                parts.append(f"-c {_mi_quote(condition)}")
            if hit_count:
                parts.append(f"-i {int(hit_count)}")
            parts.append(f"*{hex(rebased)}")
            res = self._command(" ".join(parts), timeout=30)
        bp = res.get("bkpt") or {}
        n = _to_int(bp.get("number"))
        if n is not None:
            self._breakpoints[n] = bp
        return {"breakpoint": bp, "id": n, "address": bp.get("addr"), "kind": kind}

    def bp_delete(self, bp_id: Any) -> dict:
        self._command(f"-break-delete {int(bp_id)}", timeout=20)
        self._breakpoints.pop(int(bp_id), None)
        return {"deleted": int(bp_id)}

    def bp_toggle(self, bp_id: Any, enabled: bool | None = None) -> dict:
        if enabled is True:
            self._command(f"-break-enable {int(bp_id)}")
        elif enabled is False:
            self._command(f"-break-disable {int(bp_id)}")
        else:
            cur = self._breakpoints.get(int(bp_id), {})
            enabled = not bool(cur.get("enabled") == "y")
            self._command(f"-break-{'enable' if enabled else 'disable'} {int(bp_id)}")
        return {"id": int(bp_id), "enabled": enabled}

    def bp_list(self) -> dict:
        res = self._command("-break-list")
        table = res.get("BreakpointTable") or {}
        body = table.get("body") if isinstance(table, dict) else []
        bps = []
        if isinstance(body, list):
            for item in body:
                bp = item.get("bkpt") if isinstance(item, dict) else None
                if isinstance(bp, dict):
                    n = _to_int(bp.get("number"))
                    if n is not None:
                        self._breakpoints[n] = bp
                    bps.append({"id": n, "type": bp.get("type"), "enabled": bp.get("enabled"),
                                "addr": bp.get("addr"), "func": bp.get("func"),
                                "file": bp.get("file"), "line": bp.get("line"),
                                "hits": bp.get("times"), "cond": bp.get("cond"),
                                "addr_int": _to_int(bp.get("addr"))})
        return {"breakpoints": bps, "total": len(bps)}

    # -- registers ------------------------------------------------------
    def reg_read(self, names: list[str] | None = None, which: str = "gp") -> dict:
        names_res = self._command("-data-list-register-names")
        reg_names = names_res.get("register-names") or []
        vals_res = self._command("-data-list-register-values x")
        regs = vals_res.get("register-values") or []
        gp64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
                "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eflags", "rflags"}
        gp32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"}
        out: dict[str, str] = {}
        for item in regs:
            if not isinstance(item, dict):
                continue
            num = _to_int(item.get("number"))
            if num is None or num >= len(reg_names):
                continue
            name = reg_names[num]
            if not name:
                continue
            if names:
                if name not in names:
                    continue
            elif which == "gp":
                if name not in gp64 and name not in gp32:
                    continue
            val = item.get("value")
            out[name] = val if isinstance(val, str) else str(val)
        return {"registers": out, "count": len(out), "format": "hex"}

    def reg_write(self, name: str, value: str | int) -> dict:
        val = value if isinstance(value, str) else hex(int(value))
        self._console(f"set ${name} = {val}")
        return {"name": name, "value": val, "written": True}

    # -- memory ---------------------------------------------------------
    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        addr = address if isinstance(address, str) else hex(address)
        res = self._command(f"-data-read-memory-bytes {addr} {int(size)}", timeout=30)
        mem = res.get("memory") or []
        hexs = ""
        for m in mem:
            if isinstance(m, dict):
                hexs += str(m.get("contents") or "")
        data = bytes.fromhex(hexs)
        ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        out: dict[str, Any] = {"address": addr, "size": len(data), "hex": data.hex()}
        if fmt in ("ascii", "both"):
            out["ascii"] = ascii_s
        if fmt == "raw":
            out["bytes"] = list(data)
        return out

    def mem_write(self, address: str | int, hex_bytes: str) -> dict:
        addr = address if isinstance(address, str) else hex(address)
        clean = hex_bytes.replace(" ", "")
        self._command(f"-data-write-memory-bytes {addr} {clean}", timeout=30)
        return {"address": addr, "bytes": clean, "written": True}

    def mem_search(self, pattern: str, kind: str = "bytes", limit: int = 20,
                   address: str | int | None = None, size: int | None = None) -> dict:
        regions = []
        if address is not None and size:
            regions = [(address if isinstance(address, str) else hex(address), int(size))]
        else:
            info = self._info_files()
            for sec in info.get("sections", []):
                st, en = sec.get("start_int"), sec.get("end_int")
                if st is not None and en is not None and en > st:
                    regions.append((hex(st), en - st))
        if not regions:
            raise UrmError("BAD_ARGS", "mem_search needs address+size when no sections are available",
                           "pass address and size from mem_modules/mem_map")
        matches = []
        for i in range(0, len(regions), 1):
            start, sz = regions[i]
            if not sz:
                continue
            try:
                data = self.mem_read(start, min(int(sz), 1 << 22))
            except Exception:
                continue
            raw = bytes.fromhex(data.get("hex", ""))
            needle = bytes.fromhex(pattern.replace(" ", "")) if kind == "bytes" else pattern.encode()
            off = raw.find(needle)
            while off >= 0 and len(matches) < limit:
                matches.append({"address": hex(int(start, 16) + off) if isinstance(start, str) else start + off,
                                "offset": off})
                off = raw.find(needle, off + 1)
            if len(matches) >= limit:
                break
        return {"pattern": pattern, "kind": kind, "matches": matches, "returned": len(matches)}

    def _info_files(self) -> dict[str, Any]:
        txt = self._console("info files")
        sections = []
        entry = None
        for m in re.finditer(r"(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+is\s+(\S+)", txt):
            sections.append({"start": m.group(1), "end": m.group(2), "name": m.group(3),
                             "start_int": _to_int(m.group(1)), "end_int": _to_int(m.group(2))})
        m = re.search(r"Entry point:\s*(0x[0-9a-fA-F]+)", txt)
        if m:
            entry = m.group(1)
        base = None
        if sections:
            starts = [s["start_int"] for s in sections if s["start_int"] is not None]
            if starts:
                # PE/ELF main image: lowest mapped section minus its usual 0x1000 RVA
                base = min(starts) - 0x1000
        return {"sections": sections, "entry": entry, "image_base_guess": base, "raw": txt}

    def image_base(self) -> int | None:
        return self._info_files().get("image_base_guess")

    def mem_modules(self) -> dict:
        res = self._command("-file-list-shared-libraries", timeout=30)
        libs = res.get("shared-libraries") or []
        mods = []
        for lib in libs:
            if isinstance(lib, dict):
                ranges = lib.get("ranges") or []
                base = None
                if isinstance(ranges, list) and ranges and isinstance(ranges[0], dict):
                    base = ranges[0].get("from")
                mods.append({
                    "name": lib.get("target-name") or lib.get("host-name") or lib.get("id"),
                    "addr": base,
                    "id": lib.get("id"),
                    "addr_int": _to_int(base),
                })
        if self.program:
            info = self._info_files()
            if info.get("image_base_guess") is not None:
                mods.insert(0, {"name": Path(self.program).name,
                                "addr": hex(info["image_base_guess"]),
                                "id": self.program,
                                "addr_int": info["image_base_guess"],
                                "main": True})
        return {"modules": mods, "total": len(mods)}

    def mem_map(self) -> dict:
        info = self._info_files()
        if info["sections"]:
            return {"sections": info["sections"], "total": len(info["sections"]),
                    "image_base": hex(info["image_base_guess"]) if info.get("image_base_guess") is not None else None,
                    "entry": info.get("entry")}
        return {"raw": info.get("raw", ""), "note": "no section table available"}

    def mem_watch(self, address: str | int, size: int = 1, on: str = "wr") -> dict:
        expr = address if isinstance(address, str) else hex(address)
        mode = {"rd": "rwatch", "wr": "watch", "rw": "awatch"}.get(on, "watch")
        res = self._command(f"-break-watch {expr}", timeout=30)
        return {"watchpoint": res.get("wpt") or res, "on": on}

    # -- threads / stack ------------------------------------------------
    def thread_list(self) -> dict:
        res = self._command("-thread-info", timeout=30)
        threads = []
        for t in (res.get("threads") or []):
            if isinstance(t, dict):
                threads.append({"id": _to_int(t.get("id")), "name": t.get("name"),
                                "state": t.get("state"), "frame": (t.get("frame") or {}).get("func")})
        return {"threads": threads, "current_thread_id": _to_int(res.get("current-thread-id")),
                "total": len(threads)}

    def thread_switch(self, thread_id: int) -> dict:
        self._command(f"-thread-select {int(thread_id)}", timeout=30)
        return {"current_thread_id": int(thread_id)}

    def backtrace(self, depth: int = 20) -> dict:
        res = self._command(f"-stack-list-frames 0 {int(depth)}", timeout=30)
        frames = []
        for item in (res.get("stack") or []):
            f = item.get("frame") if isinstance(item, dict) else None
            if isinstance(f, dict):
                frames.append({"level": _to_int(f.get("level")), "addr": f.get("addr"),
                               "addr_int": _to_int(f.get("addr")), "func": f.get("func"),
                               "file": f.get("file"), "line": f.get("line")})
        return {"frames": frames, "total": len(frames)}

    def locals_(self) -> dict:
        res = self._command("-stack-list-locals 1", timeout=30)
        return {"locals": res.get("locals") or []}

    def args_(self) -> dict:
        res = self._command("-stack-list-arguments 1", timeout=30)
        return {"args": res.get("stack-args") or []}

    def frame_info(self, frame: int = 0) -> dict:
        res = self._command("-stack-info-frame", timeout=30)
        return {"frame": res.get("frame") or {}}

    def evaluate(self, expression: str) -> dict:
        res = self._command(f"-data-evaluate-expression {_mi_quote(expression)}", timeout=30)
        return {"expression": expression, "value": res.get("value")}

    def status(self) -> dict[str, Any]:
        st = super().status()
        st["alive"] = bool(self._proc and self._proc.poll() is None)
        st["breakpoints"] = len(self._breakpoints)
        return st

    def close(self) -> None:
        try:
            if self._proc and self._proc.poll() is None:
                try:
                    self._command("-gdb-exit", timeout=5)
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


class GdbserverBackend(GdbMiBackend):
    """gdbserver remote debugging (R13). Spawns gdbserver or connects to one."""

    name = "gdbserver"
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=False, snapshots=False, tracing=False, remote=True, kernel=False,
        attach=True, spawn=True,
    )

    def __init__(self, artifacts_dir: str | Path, gdb_path: str,
                 gdbserver_path: str | None = None, timeout: float = 30):
        super().__init__(artifacts_dir, gdb_path, timeout)
        self.gdbserver_path = gdbserver_path

    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None,
              host: str = "127.0.0.1", port: int = 1234) -> dict:
        if not self.gdbserver_path:
            raise UrmError("BACKEND_MISSING", "gdbserver not found",
                           "install gdbserver or set paths.gdbserver")
        if not Path(program).exists():
            raise UrmError("NOT_FOUND", f"program not found: {program}")
        cmd = [self.gdbserver_path, f"{host}:{int(port)}", str(Path(program).resolve())]
        if args:
            cmd += args
        self._gdbserver = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=self._log_fh, stderr=self._log_fh,
            cwd=cwd, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        time.sleep(0.5)
        res = self.connect_remote(host, port, program=program)
        self._command("-exec-continue", timeout=30)
        return {"program": program, "host": host, "port": port, **res,
                "gdbserver_pid": self._gdbserver.pid}
