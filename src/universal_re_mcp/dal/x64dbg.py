"""x64dbg backend via the x64dbg-automate ZMQ plugin (R13).

Primary channel: dariushoule/x64dbg-automate pyclient (ZMQ/MessagePack).
The plugin DLL must be in x64dbg/release/x64/plugins.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebuggerBackend, SessionState, TargetState


class X64dbgBackend(DebuggerBackend):
    name = "x64dbg"
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=False, registers_read=True,
        registers_write=True, threads=True, backtrace=False, locals=False,
        appcall=True, snapshots=True, tracing=False, remote=False, kernel=False,
        attach=True, spawn=True,
    )

    def __init__(self, artifacts_dir: str | Path, x64dbg_dir: str | None = None,
                 x64dbg_exe: str | None = None, timeout: float = 30):
        super().__init__(artifacts_dir)
        self.x64dbg_exe = x64dbg_exe or self._find_exe(x64dbg_dir)
        self.timeout = timeout
        self._client = None
        self._poll = False
        self._poller: threading.Thread | None = None

    @staticmethod
    def _find_exe(x64dbg_dir: str | None) -> str:
        if x64dbg_dir:
            p = Path(x64dbg_dir) / "release" / "x64" / "x64dbg.exe"
            if p.exists():
                return str(p)
        raise UrmError("BACKEND_MISSING", "x64dbg.exe not found",
                       "set X64DBG_DIR or paths.x64dbg_dir")

    # ------------------------------------------------------------------
    def _get_client(self):
        if self._client is None:
            try:
                from x64dbg_automate import X64DbgClient
            except Exception as exc:
                raise UrmError("BACKEND_MISSING", f"x64dbg-automate pyclient missing: {exc}",
                               "pip install x64dbg-automate pyzmq msgpack")
            self._client = X64DbgClient(x64dbg_path=self.x64dbg_exe)
        return self._client

    def _start_poller(self) -> None:
        if self._poller and self._poller.is_alive():
            return
        self._poll = True

        def loop():
            last = None
            while self._poll:
                try:
                    ev = self._client.get_latest_debug_event()
                except Exception:
                    ev = None
                if ev is None:
                    time.sleep(0.05)
                    continue
                key = repr(ev)
                if key == last:
                    continue
                last = key
                self._normalize(ev)
            return

        self._poller = threading.Thread(target=loop, name="x64dbg-events", daemon=True)
        self._poller.start()

    def _normalize(self, ev) -> None:
        et = str(getattr(ev, "event_type", "")).upper()
        data = getattr(ev, "event_data", None)
        d: dict[str, Any] = {}
        try:
            if hasattr(data, "model_dump"):
                d = data.model_dump()
            elif isinstance(data, dict):
                d = data
            elif isinstance(data, (list, tuple)):
                d = {"raw": list(data)}
            else:
                d = {"raw": str(data)}
        except Exception:
            d = {"raw": str(data)}
        addr = None
        for k in ("addr", "address", "breakpoint_address"):
            v = d.get(k)
            if isinstance(v, int):
                addr = v
                break
        if "SYSTEM_BREAKPOINT" in et or "INIT_DEBUG" in et or "CREATE_PROCESS" in et:
            self.emit("paused", reason=et, data=d)
            self.target_state = TargetState.PAUSED
            self.session_state = SessionState.PAUSED
        elif "BREAKPOINT" in et:
            self.emit("breakpoint-hit", addr=addr, reason=et, data=d)
            self.target_state = TargetState.PAUSED
            self.session_state = SessionState.PAUSED
        elif "CREATE_THREAD" in et or "THREAD_CREATE" in et:
            self.emit("thread-create", thread_id=d.get("thread_id") or d.get("id"), data=d)
        elif "LOAD_DLL" in et or "LOADDLL" in et:
            self.emit("module-load", data=d)
        elif "EXIT_PROCESS" in et:
            self.emit("exit", data=d)
            self.target_state = TargetState.EXITED
            self.session_state = SessionState.TERMINATED
        elif "EXCEPTION" in et:
            self.emit("exception", addr=addr, data=d)
            self.target_state = TargetState.PAUSED
            self.session_state = SessionState.PAUSED
        elif "DETACH" in et:
            self.emit("detached", data=d)

    # ------------------------------------------------------------------
    def _pref_image_base(self) -> int | None:
        try:
            import pefile
            pe = pefile.PE(self.program, fast_load=True)
            base = int(pe.OPTIONAL_HEADER.ImageBase)
            pe.close()
            return base
        except Exception:
            return None

    def _main_module_base(self) -> int | None:
        try:
            name = Path(self.program).name.lower() if self.program else None
            for p in self._client.memmap():
                info = str(getattr(p, "info", "") or "").lower()
                if name and name in info:
                    return int(p.base_address)
        except Exception:
            return None
        return None

    def main_module_base(self) -> int | None:
        """Public runtime image base (used by pivot_to_static)."""
        return self._main_module_base()

    def _rebase(self, addr: int) -> int:
        """Map a preferred (static) image address onto the ASLR-loaded module."""
        pref = self._pref_image_base()
        base = self._main_module_base()
        if pref and base and pref <= addr < pref + 0x40000000:
            return base + (addr - pref)
        return addr

    def _addr_int(self, address: str | int) -> int:
        if isinstance(address, int):
            return self._rebase(address)
        try:
            return self._rebase(int(address, 0))
        except ValueError:
            return 0

    # ------------------------------------------------------------------
    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        c = self._get_client()
        self.program = str(Path(program).resolve())
        try:
            pid = c.start_session(target_exe=self.program,
                                  cmdline=" ".join(args or []), current_dir=cwd or "")
        except Exception as exc:
            raise UrmError("INTERNAL", f"x64dbg start_session failed: {exc}",
                           "check that the x64dbg-automate plugin is installed and x64dbg launches")
        self.pid = c.debugee_pid()
        self._start_poller()
        # stop at the target's entry, not at every ntddl/TLS callback
        try:
            c.set_setting_int("Events", "TlsCallbacks", 0)
            c.set_setting_int("Events", "SystemBreakpoint", 1)
            c.set_setting_int("Events", "EntryBreakpoint", 1)
        except Exception:
            pass
        # x64dbg starts at the system breakpoint inside ntdll; move to the entry
        # breakpoint so the agent sees the target's own code (and symbols load).
        try:
            c.go()
            self._await_stop(8.0)
        except Exception:
            pass
        self.session_state = SessionState.PAUSED if self.target_state != TargetState.RUNNING else SessionState.RUNNING
        if self.target_state == TargetState.NONE:
            self.target_state = TargetState.PAUSED
        self.emit("started", data={"pid": self.pid})
        return {"program": self.program, "pid": self.pid, "backend": self.name,
                "image_base": self._main_module_base(),
                "state": self.status()}

    def _await_stop(self, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.target_state in (TargetState.PAUSED, TargetState.EXITED):
                return True
            time.sleep(0.05)
        return False

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        if pid is None:
            raise UrmError("BAD_ARGS", "x64dbg attach requires a pid", "pass pid=")
        c = self._get_client()
        c.start_session_attach(int(pid))
        self.pid = int(pid)
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        self._start_poller()
        self.emit("attached", data={"pid": pid})
        return {"pid": pid, "backend": self.name, "state": self.status()}

    def detach(self) -> dict:
        self._poll = False
        try:
            self._client.detach()
        except Exception:
            pass
        self.session_state = SessionState.TERMINATED
        self.emit("detached")
        return {"detached": True, "state": self.status()}

    def kill(self) -> dict:
        self._poll = False
        try:
            self._client.terminate_session()
        except Exception:
            pass
        self.session_state = SessionState.TERMINATED
        self.target_state = TargetState.EXITED
        self.emit("killed")
        return {"killed": True, "state": self.status()}

    def continue_(self) -> dict:
        self._client.go()
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"continued": True, "state": self.status()}

    def pause(self) -> dict:
        self._client.pause()
        return {"paused": True, "state": self.status()}

    def step(self, mode: str = "into") -> dict:
        if mode == "into":
            self._client.stepi()
        elif mode == "over":
            self._client.stepo()
        elif mode == "out":
            self._client.ret()
        else:
            raise UrmError("BAD_ARGS", f"unknown step mode {mode!r}")
        return {"stepped": mode, "state": self.status()}

    def run_to(self, address: str | int) -> dict:
        expr = address if isinstance(address, str) else address
        self._client.set_breakpoint(expr, singleshoot=True)
        self._client.go()
        return {"run_to": str(address), "state": self.status()}

    # -- breakpoints ----------------------------------------------------
    def bp_add(self, address: str | int, kind: str = "sw", condition: str | None = None,
               hit_count: int | None = None, name: str | None = None) -> dict:
        c = self._client
        expr: Any = address
        if isinstance(address, int):
            expr = self._rebase(address)
        elif isinstance(address, str) and address.lower().startswith("0x"):
            expr = self._addr_int(address)
        elif isinstance(address, str):
            try:
                val, ok = c.eval_sync(address)
            except Exception:
                val, ok = 0, False
            if ok and val:
                expr = val
            elif "+" in address:
                mod, off = address.split("+", 1)
                try:
                    expr = self._main_module_base() + int(off, 0)
                except Exception:
                    expr = address
        if kind == "hw":
            ok = c.set_hardware_breakpoint(expr)
        else:
            ok = c.set_breakpoint(expr, name=name)
        if condition and ok:
            try:
                c.cmd_sync(f'SetBreakpointCondition {hex(int(expr))}, "{condition}"')
            except Exception:
                pass
        return {"address": str(address), "resolved": expr, "kind": kind, "ok": bool(ok),
                "condition": condition, "image_base": self._main_module_base()}

    def bp_delete(self, bp_id: Any) -> dict:
        # bp_id here is the breakpoint address/name for x64dbg
        target = bp_id
        c = self._client
        try:
            if isinstance(bp_id, str) and bp_id.lower().startswith("0x"):
                target = int(bp_id, 16)
        except Exception:
            pass
        try:
            c.clear_breakpoint(target)
        except Exception:
            c.clear_hardware_breakpoint(target)
        return {"deleted": bp_id}

    def bp_toggle(self, bp_id: Any, enabled: bool | None = None) -> dict:
        c = self._client
        err = None
        for fn in (c.toggle_breakpoint, c.toggle_hardware_breakpoint):
            try:
                fn(bp_id)
                err = None
                break
            except Exception as exc:
                err = exc
        if err:
            raise UrmError("INTERNAL", f"toggle failed: {err}")
        return {"id": bp_id, "toggled": True}

    def bp_list(self) -> dict:
        from x64dbg_automate.models import StandardBreakpointType, HardwareBreakpointType
        out = []
        for enum in (StandardBreakpointType, HardwareBreakpointType):
            try:
                for bp in self._client.get_breakpoints(enum):
                    out.append({"id": bp.addr, "addr": hex(bp.addr) if isinstance(bp.addr, int) else bp.addr,
                                "enabled": bp.enabled, "type": str(getattr(bp, "type", "")),
                                "name": bp.name, "hits": bp.hitCount,
                                "cond": bp.breakCondition, "mod": bp.mod})
            except Exception:
                continue
        return {"breakpoints": out, "total": len(out)}

    # -- registers ------------------------------------------------------
    def reg_read(self, names: list[str] | None = None, which: str = "gp") -> dict:
        dumps = self._client.get_regs()
        regs: dict[str, Any] = {}
        first = dumps[0] if isinstance(dumps, (list, tuple)) and dumps else dumps
        if first is not None:
            ctx = getattr(first, "context", None)
            if ctx is not None:
                try:
                    regs = ctx.model_dump()
                except Exception:
                    regs = {k: getattr(ctx, k, None) for k in dir(ctx) if not k.startswith("_")}
        if names:
            regs = {k: v for k, v in regs.items() if k in names}
        elif which == "gp":
            gp = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
                  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "eflags"}
            regs = {k: v for k, v in regs.items() if k in gp}
        return {"registers": {k: (hex(v) if isinstance(v, int) else v) for k, v in regs.items()},
                "count": len(regs), "format": "hex"}

    def reg_write(self, name: str, value: str | int) -> dict:
        val = int(value, 0) if isinstance(value, str) else int(value)
        ok = self._client.set_reg(name, val)
        return {"name": name, "value": hex(val), "written": bool(ok)}

    # -- memory ---------------------------------------------------------
    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        addr = self._addr_int(address)
        data = self._client.read_memory(addr, int(size))
        ascii_s = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        out = {"address": hex(addr), "size": len(data), "hex": data.hex()}
        if fmt in ("ascii", "both"):
            out["ascii"] = ascii_s
        if fmt == "raw":
            out["bytes"] = list(data)
        return out

    def mem_search(self, pattern: str, kind: str = "bytes", limit: int = 20,
                   address: str | int | None = None, size: int | None = None) -> dict:
        needle = bytes.fromhex(pattern.replace(" ", "")) if kind == "bytes" else pattern.encode()
        pages = []
        if address is not None and size:
            pages = [(int(address, 0), int(size))]
        else:
            for p in self._client.memmap():
                try:
                    if getattr(p, "state", "") in ("MEM_COMMIT", 0x1000) and p.region_size:
                        pages.append((p.base_address, min(p.region_size, 1 << 22)))
                except Exception:
                    continue
        matches = []
        for base, sz in pages:
            try:
                raw = self._client.read_memory(base, sz)
            except Exception:
                continue
            off = raw.find(needle)
            while off >= 0 and len(matches) < limit:
                matches.append({"address": hex(base + off), "offset": off})
                off = raw.find(needle, off + 1)
            if len(matches) >= limit:
                break
        return {"pattern": pattern, "kind": kind, "matches": matches,
                "returned": len(matches)}

    def mem_modules(self) -> dict:
        mods = []
        seen = set()
        for p in self._client.memmap():
            info = getattr(p, "info", "") or ""
            if info and info not in seen and not str(info).startswith("["):
                seen.add(str(info))
                mods.append({"name": str(info), "addr": hex(p.base_address),
                             "addr_int": p.base_address,
                             "size": p.region_size})
        return {"modules": mods, "total": len(mods)}

    def mem_map(self) -> dict:
        pages = []
        for p in self._client.memmap():
            pages.append({"start": hex(p.base_address),
                          "end": hex(p.base_address + p.region_size),
                          "size": p.region_size, "state": str(p.state),
                          "protect": str(p.protect), "type": str(p.type),
                          "info": str(p.info)})
        return {"pages": pages, "total": len(pages)}

    # -- threads --------------------------------------------------------
    def thread_list(self) -> dict:
        threads = []
        try:
            for t in self._client.list_threads():
                threads.append({"id": getattr(t, "thread_id", t),
                                "state": str(getattr(t, "state", ""))})
        except Exception:
            pass
        return {"threads": threads, "total": len(threads)}

    def thread_switch(self, thread_id: int) -> dict:
        self._client.switch_thread(int(thread_id))
        return {"current_thread_id": int(thread_id)}

    def status(self) -> dict[str, Any]:
        st = super().status()
        try:
            st["alive"] = bool(self._client and self._client.is_debugging())
            st["debugee_pid"] = self._client.debugee_pid() if self._client else None
        except Exception:
            st["alive"] = False
        return st

    def close(self) -> None:
        self._poll = False
        try:
            if self._client and self._client.is_debugging():
                self._client.terminate_session()
        except Exception:
            pass
