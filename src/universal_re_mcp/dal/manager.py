"""Debugger session manager and backend selection (R13/R15/R17)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..artifacts import SessionArtifacts, new_session_id
from ..config import Config
from ..errors import UrmError
from .protocol import DebugEvent, DebuggerBackend, SessionState, TargetState


BACKEND_RANK = {"gdb": 1, "gdbserver": 2, "x64dbg": 3, "windbg": 4, "frida": 5, "ida-native": 6}


@dataclass
class DebugSession:
    id: str
    backend_name: str
    backend: DebuggerBackend
    artifacts: SessionArtifacts
    created: float = field(default_factory=time.time)
    reg_snapshots: dict[str, dict[str, str]] = field(default_factory=dict)
    lock: threading.RLock = field(default_factory=threading.RLock)

    def summary(self) -> dict[str, Any]:
        st = self.backend.status()
        return {"session_id": self.id, "backend": self.backend_name,
                "session_state": st["session_state"], "target_state": st["target_state"],
                "program": st.get("program"), "pid": st.get("pid"),
                "breakpoints": st.get("breakpoints")}


class DebuggerManager:
    def __init__(self, cfg: Config, doctor: dict[str, Any] | None = None):
        self.cfg = cfg
        self.doctor = doctor or {}
        self.sessions: dict[str, DebugSession] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def availability(self) -> dict[str, dict[str, Any]]:
        d = dict(self.doctor.get("debuggers") or {})
        if not d:  # doctor still scanning: fall back to path presence
            p = self.cfg.paths
            frida_ok = False
            try:
                from .instr import load_instrumentation
                load_instrumentation()  # noqa: F401 — kestrel preferred, frida fallback
                frida_ok = True
            except Exception:
                pass
            d = {
                "gdb": {"available": bool(p.gdb), "notes": "gdb path detected (doctor pending)"},
                "gdbserver": {"available": bool(p.gdbserver), "notes": "gdbserver path"},
                "x64dbg": {"available": bool(p.x64dbg_exe), "notes": "x64dbg path (plugin check pending)"},
                "windbg": {"available": bool(p.cdb), "notes": "cdb path detected (doctor pending)"},
                "frida": {"available": frida_ok, "notes": "frida import (doctor pending)"},
                "ida-native": {"available": False, "notes": "bridge :13370 (checked by doctor)"},
            }
        for k, hint in {
            "gdb": "install gdb (mingw-w64-gdb / apt install gdb)",
            "gdbserver": "install gdbserver",
            "x64dbg": "install the x64dbg-automate plugin into x64dbg/release/x64/plugins",
            "windbg": "winget install Microsoft.WinDbg (or Windows SDK Debugging Tools)",
            "frida": "pip install frida frida-tools",
            "ida-native": "run IDA Pro with plugin/ida_universal_bridge.py installed",
        }.items():
            d.setdefault(k, {"available": False, "notes": hint})
        return d

    def choose_backend(self, path: str | None, requested: str = "auto",
                       attach_name: str | None = None) -> tuple[str, str]:
        avail = self.availability()
        if requested and requested != "auto":
            if requested not in avail:
                raise UrmError("BACKEND_MISSING", f"unknown backend {requested!r}",
                               "use auto|gdb|gdbserver|x64dbg|windbg|frida|ida-native")
            if not avail[requested].get("available"):
                raise UrmError("BACKEND_MISSING", f"backend {requested!r} is not available",
                               avail[requested].get("notes", "run env_doctor"))
            return requested, "explicitly requested"
        usable = sorted((k for k, v in avail.items() if v.get("available")),
                        key=lambda k: BACKEND_RANK.get(k, 99))
        if not usable:
            raise UrmError("BACKEND_MISSING", "no debugger backend is available",
                           "run env_doctor to see install hints")
        if attach_name and "frida" in usable and "gdb" not in usable:
            return "frida", "attach by process name requires Frida"
        # On Windows prefer native debuggers, then gdb; on POSIX gdb wins.
        suffix = Path(path or "").suffix.lower()
        if suffix in (".dll", ".sys") and "windbg" in usable:
            return "windbg", "DLL/kernel target: CDB handles module-load rebasing"
        chosen = usable[0]
        reasons = {
            "x64dbg": "native Windows debugger with hardware breakpoints and ZMQ automation",
            "windbg": "CDB/kd supports kernel and crash-dump workflows",
            "gdb": "GDB/MI: reliable scriptable control on this host",
            "gdbserver": "remote gdb stub",
            "frida": "dynamic instrumentation (hooks/stalker), no classic stepping",
            "ida-native": "IDA appcall/hardware breakpoints via the GUI bridge",
        }
        return chosen, reasons.get(chosen, "")

    # ------------------------------------------------------------------
    def _make_backend(self, backend: str, artifacts_dir: Path) -> DebuggerBackend:
        p = self.cfg.paths
        if backend in ("gdb", "gdbserver"):
            from .gdb_mi import GdbMiBackend, GdbserverBackend
            if not p.gdb:
                raise UrmError("BACKEND_MISSING", "gdb executable not found",
                               "install gdb or set paths.gdb")
            if backend == "gdbserver":
                return GdbserverBackend(artifacts_dir, p.gdb, p.gdbserver)
            return GdbMiBackend(artifacts_dir, p.gdb)
        if backend == "frida":
            from .frida_backend import FridaBackend
            return FridaBackend(artifacts_dir)
        if backend == "x64dbg":
            from .x64dbg import X64dbgBackend
            return X64dbgBackend(artifacts_dir, self.cfg.paths.x64dbg_dir,
                                 x64dbg_exe=self.cfg.paths.x64dbg_exe)
        if backend == "windbg":
            from .windbg import WindbgBackend
            return WindbgBackend(artifacts_dir, p.cdb)
        if backend == "ida-native":
            from .ida_native import IdaNativeBackend
            return IdaNativeBackend(artifacts_dir)
        raise UrmError("BACKEND_MISSING", f"backend {backend!r} not implemented")

    def start(self, path: str, backend: str = "auto", args: list[str] | None = None,
              cwd: str | None = None, backend_options: dict[str, Any] | None = None) -> DebugSession:
        if not Path(path).exists():
            raise UrmError("NOT_FOUND", f"target not found: {path}", "pass an absolute path")
        chosen, why = self.choose_backend(path, backend)
        sid = new_session_id("dbg")
        art = SessionArtifacts(self.cfg.artifacts_path, sid,
                               {"kind": "debug", "path": path, "backend": chosen})
        be = self._make_backend(chosen, art.dir)
        be.session_id = sid
        sess = DebugSession(id=sid, backend_name=chosen, backend=be, artifacts=art)
        with self._lock:
            self.sessions[sid] = sess
        art.event("dbg_start", summary=f"{chosen} starting {Path(path).name}", why=why)
        try:
            info = be.start(path, args=args, cwd=cwd, **(backend_options or {}))
        except Exception:
            with self._lock:
                self.sessions.pop(sid, None)
            try:
                be.close()
            except Exception:
                pass
            raise
        art.set_meta(session_id=sid, backend=chosen, path=path, start_info=info)
        return sess

    def attach(self, pid: int | None = None, name: str | None = None,
               backend: str = "auto") -> DebugSession:
        chosen, why = self.choose_backend(None, backend, attach_name=name)
        sid = new_session_id("dbg")
        art = SessionArtifacts(self.cfg.artifacts_path, sid,
                               {"kind": "debug", "attach": name or pid, "backend": chosen})
        be = self._make_backend(chosen, art.dir)
        be.session_id = sid
        sess = DebugSession(id=sid, backend_name=chosen, backend=be, artifacts=art)
        with self._lock:
            self.sessions[sid] = sess
        try:
            be.attach(pid=pid, name=name)
        except Exception:
            with self._lock:
                self.sessions.pop(sid, None)
            try:
                be.close()
            except Exception:
                pass
            raise
        art.event("dbg_attach", summary=f"{chosen} attached to {name or pid}", why=why)
        return sess

    def open_dump(self, path: str, backend: str = "windbg",
                  symbols: bool = False) -> DebugSession:
        """Open a crash dump (.dmp/.mdmp) in a debugger session."""
        if not Path(path).exists():
            raise UrmError("NOT_FOUND", f"dump not found: {path}", "pass an absolute path")
        if backend != "windbg":
            raise UrmError("CAPABILITY_UNSUPPORTED",
                           f"crash dumps are handled by the windbg backend (got {backend!r})",
                           "use backend=windbg or auto")
        sid = new_session_id("dump")
        art = SessionArtifacts(self.cfg.artifacts_path, sid,
                               {"kind": "dump", "path": path, "backend": "windbg"})
        be = self._make_backend("windbg", art.dir)
        be.session_id = sid
        sess = DebugSession(id=sid, backend_name="windbg", backend=be, artifacts=art)
        with self._lock:
            self.sessions[sid] = sess
        try:
            info = be.open_dump(path, symbols=symbols)
        except Exception:
            with self._lock:
                self.sessions.pop(sid, None)
            try:
                be.close()
            except Exception:
                pass
            raise
        art.set_meta(session_id=sid, backend="windbg", path=path, dump=info)
        art.event("dbg_open_dump", summary=f"dump opened {Path(path).name}")
        return sess

    def get(self, session_id: str) -> DebugSession:
        with self._lock:
            s = self.sessions.get(session_id)
        if not s:
            raise UrmError("DB_NOT_OPEN", f"no debug session {session_id!r}",
                           "call dbg_start or dbg_attach first", session_id=session_id)
        return s

    def list(self) -> list[dict]:
        with self._lock:
            return [s.summary() for s in self.sessions.values()]

    def close(self, session_id: str) -> dict:
        with self._lock:
            s = self.sessions.pop(session_id, None)
        if not s:
            raise UrmError("DB_NOT_OPEN", f"no debug session {session_id!r}")
        try:
            s.backend.close()
        finally:
            s.artifacts.event("dbg_close", summary="session closed")
        return {"closed": True, "session_id": session_id}

    def wait_event(self, session_id: str, timeout_s: float = 10,
                   kinds: list[str] | None = None) -> DebugEvent | None:
        s = self.get(session_id)
        ev = s.backend.wait_event(timeout_s=timeout_s, kinds=kinds)
        if ev:
            try:
                regs = s.backend.reg_read(which="gp")
                if regs.get("registers"):
                    s.reg_snapshots[ev.id] = regs["registers"]
            except Exception:
                pass
            s.artifacts.event("debug_event", summary=ev.kind, event=ev.to_dict())
        return ev
