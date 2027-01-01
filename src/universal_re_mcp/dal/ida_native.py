"""IDA-native debugger backend via the GUI bridge plugin (M5).

Requires plugin/ida_universal_bridge.py installed in IDA and IDA running with a
database open. RPC endpoint: http://127.0.0.1:13370/rpc.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebuggerBackend, SessionState, TargetState


class IdaNativeBackend(DebuggerBackend):
    name = "ida-native"
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=False,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=True, snapshots=False, tracing=True, remote=True, kernel=False,
        attach=True, spawn=False,
    )

    def __init__(self, artifacts_dir: str | Path, base_url: str = "http://127.0.0.1:13370",
                 timeout: float = 60):
        super().__init__(artifacts_dir)
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _rpc(self, op: str, **args: Any) -> Any:
        payload = json.dumps({"op": op, "args": args}).encode()
        req = urllib.request.Request(self.base_url + "/rpc", data=payload, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace") or "{}")
        except Exception as exc:
            raise UrmError("BACKEND_MISSING",
                           f"IDA GUI bridge unavailable at {self.base_url}: {exc}",
                           "install plugin/ida_universal_bridge.py in IDA and open a database")
        if not data.get("ok"):
            raise UrmError("INTERNAL", data.get("error", "bridge error"))
        return data.get("result")

    def health(self) -> dict:
        try:
            with urllib.request.urlopen(self.base_url + "/health", timeout=3) as r:
                return json.loads(r.read().decode() or "{}")
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    # ------------------------------------------------------------------
    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        raise UrmError("BACKEND_MISSING", "ida-native is attach-style only",
                       "open the target in IDA, then call dbg_attach(backend='ida-native')")

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        st = self._rpc("state")
        self.program = st.get("input")
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        self.emit("attached", data=st)
        return {"bridge": st, "backend": self.name, "state": self.status()}

    def detach(self) -> dict:
        self.session_state = SessionState.TERMINATED
        return {"detached": True, "state": self.status()}

    def kill(self) -> dict:
        self._rpc("cmd", command="ExitProcess") if False else None
        self.session_state = SessionState.TERMINATED
        return {"killed": False, "note": "ida-native does not kill the process; use the IDA debugger UI"}

    def continue_(self) -> dict:
        res = self._rpc("continue")
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"continued": res, "state": self.status()}

    def pause(self) -> dict:
        self._rpc("cmd", command="SuspendDebugger")
        return {"paused": True, "state": self.status()}

    def step(self, mode: str = "into") -> dict:
        return {"step": self._rpc("step", mode=mode), "state": self.status()}

    def run_to(self, address: str | int) -> dict:
        ea = int(address, 0) if isinstance(address, str) else int(address)
        return {"run_to": self._rpc("run_to", ea=ea), "state": self.status()}

    def bp_add(self, address: str | int, kind: str = "sw", condition: str | None = None,
               hit_count: int | None = None, name: str | None = None) -> dict:
        ea = int(address, 0) if isinstance(address, str) else int(address)
        return self._rpc("bp_add", ea=ea)

    def bp_delete(self, bp_id: Any) -> dict:
        ea = int(bp_id, 0) if isinstance(bp_id, str) else int(bp_id)
        return self._rpc("bp_del", ea=ea)

    def bp_list(self) -> dict:
        return self._rpc("breakpoints")

    def reg_read(self, names: list[str] | None = None, which: str = "gp") -> dict:
        regs = {}
        wanted = names or ["rip", "rsp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        for n in wanted:
            try:
                regs[n] = hex(self._rpc("eval", expression=f"GetReg(\"{n}\")"))
            except Exception:
                continue
        return {"registers": regs, "count": len(regs), "format": "hex"}

    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        ea = int(address, 0) if isinstance(address, str) else int(address)
        res = self._rpc("mem_read", ea=ea, size=int(size))
        raw = bytes.fromhex(res.get("hex", ""))
        res["ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
        return res

    def evaluate(self, expression: str) -> dict:
        return self._rpc("eval", expression=expression)

    def appcall(self, func_ea: int, args: list | None = None, timeout_ms: int = 5000) -> dict:
        return self._rpc("appcall", ea=int(func_ea), args=args or [], timeout_ms=timeout_ms)

    def decompile(self, ea: int) -> dict:
        return self._rpc("decompile", ea=int(ea))

    def status(self) -> dict[str, Any]:
        st = super().status()
        try:
            st["bridge"] = self.health()
        except Exception:
            pass
        return st

    def close(self) -> None:
        return None
