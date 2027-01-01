"""Debugger Abstraction Layer protocol (R13-R19).

All backends normalize to one event schema, one session state machine, and one
capability matrix. Tools never talk to a debugger process directly.
"""

from __future__ import annotations

import abc
import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..errors import UrmError


class SessionState(str, Enum):
    NEW = "NEW"
    LOADED = "LOADED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    TERMINATED = "TERMINATED"


class TargetState(str, Enum):
    NONE = "none"
    LOADED = "loaded"
    RUNNING = "running"
    PAUSED = "paused"
    EXITED = "exited"


@dataclass
class DebugEvent:
    kind: str  # breakpoint-hit | thread-create | module-load | exit | signal | exception | paused | output
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    thread_id: int | None = None
    addr: int | None = None
    symbol: str | None = None
    reason: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"event_id": self.id, "ts": self.ts, "kind": self.kind,
                "thread_id": self.thread_id, "addr": self.addr, "symbol": self.symbol,
                "reason": self.reason, **({"data": self.data} if self.data else {})}


@dataclass
class BackendCapability:
    step: bool = True
    step_out: bool = True
    hw_breakpoints: bool = False
    conditional_bp: bool = True
    watchpoints: bool = True
    mem_read: bool = True
    mem_write: bool = False
    registers_read: bool = True
    registers_write: bool = False
    threads: bool = True
    backtrace: bool = True
    locals: bool = False
    appcall: bool = False
    snapshots: bool = False
    tracing: bool = False
    remote: bool = False
    kernel: bool = False
    attach: bool = True
    spawn: bool = True

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


class DebuggerBackend(abc.ABC):
    name = "abstract"
    capabilities = BackendCapability()

    def __init__(self, artifacts_dir: str | Any):
        self.artifacts_dir = artifacts_dir
        self.events: "queue.Queue[DebugEvent]" = queue.Queue()
        self.history: list[DebugEvent] = []
        self._hist_lock = threading.Lock()
        self.session_state = SessionState.NEW
        self.target_state = TargetState.NONE
        self.program: str | None = None
        self.pid: int | None = None
        self.session_id: str | None = None

    # -- events ---------------------------------------------------------
    def emit(self, kind: str, **kw: Any) -> DebugEvent:
        ev = DebugEvent(kind=kind, **kw)
        self.events.put(ev)
        with self._hist_lock:
            self.history.append(ev)
            if len(self.history) > 5000:
                self.history = self.history[-4000:]
        return ev

    def wait_event(self, timeout_s: float = 10, kinds: list[str] | None = None) -> DebugEvent | None:
        deadline = time.time() + max(0.0, timeout_s)
        deferred: list[DebugEvent] = []
        try:
            while time.time() < deadline:
                remain = max(0.01, deadline - time.time())
                try:
                    ev = self.events.get(timeout=min(remain, 1.0))
                except queue.Empty:
                    continue
                if kinds and ev.kind not in kinds:
                    deferred.append(ev)
                    continue
                return ev
            return None
        finally:
            for ev in deferred:
                self.events.put(ev)

    # -- lifecycle ------------------------------------------------------
    @abc.abstractmethod
    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict: ...

    @abc.abstractmethod
    def attach(self, pid: int | None = None, name: str | None = None) -> dict: ...

    @abc.abstractmethod
    def detach(self) -> dict: ...

    @abc.abstractmethod
    def kill(self) -> dict: ...

    @abc.abstractmethod
    def continue_(self) -> dict: ...

    @abc.abstractmethod
    def pause(self) -> dict: ...

    def step(self, mode: str = "into") -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot step")

    def run_to(self, address: str | int) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot run_to")

    # -- breakpoints ----------------------------------------------------
    def bp_add(self, address: str | int, kind: str = "sw", condition: str | None = None,
               hit_count: int | None = None, name: str | None = None) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot set breakpoints")

    def bp_delete(self, bp_id: Any) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot delete breakpoints")

    def bp_toggle(self, bp_id: Any, enabled: bool | None = None) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot toggle breakpoints")

    def bp_list(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot list breakpoints")

    # -- registers / memory ---------------------------------------------
    def reg_read(self, names: list[str] | None = None, which: str = "gp") -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot read registers")

    def reg_write(self, name: str, value: str | int) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot write registers")

    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot read memory")

    def mem_write(self, address: str | int, hex_bytes: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot write memory")

    def mem_search(self, pattern: str, kind: str = "bytes", limit: int = 20) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot search memory")

    def mem_modules(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot list modules")

    def mem_map(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot list memory map")

    def mem_watch(self, address: str | int, size: int = 1, on: str = "wr") -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot set watchpoints")

    # -- threads / stack ------------------------------------------------
    def thread_list(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot list threads")

    def thread_switch(self, thread_id: int) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot switch threads")

    def thread_freeze(self, thread_id: int, freeze: bool = True) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot freeze threads")

    def backtrace(self, depth: int = 20) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot backtrace")

    def locals_(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot read locals")

    def args_(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot read arguments")

    def frame_info(self, frame: int = 0) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot inspect frames")

    def evaluate(self, expression: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot evaluate expressions")

    # -- state ----------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "session_state": self.session_state.value,
            "target_state": self.target_state.value,
            "program": self.program,
            "pid": self.pid,
            "capabilities": self.capabilities.to_dict(),
            "events_buffered": self.events.qsize(),
        }

    @abc.abstractmethod
    def close(self) -> None: ...
