"""AppContext shared by all tool registrations."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .artifacts import AuditLog
from .config import Config
from .doctor import scan, write_capabilities_md
from .session import SessionManager

#: seconds a doctor report stays fresh before a background rescan is kicked
DOCTOR_TTL = 600.0


@dataclass
class AppContext:
    cfg: Config
    doctor: dict[str, Any] = field(default_factory=dict)
    started: float = field(default_factory=time.time)
    sessions: SessionManager | None = None
    dal: Any = None
    proxies: Any = None
    symdb: Any = None
    recorder: Any = None
    root: Path = field(default_factory=lambda: Path.cwd())

    def __post_init__(self) -> None:
        self.sessions = SessionManager(self.cfg, self.doctor)
        try:
            from .symdb import SymbolDB
            self.symdb = SymbolDB(self.cfg.artifacts_path / "symbols.db")
        except Exception:
            self.symdb = None
        try:
            from .recorder import Recorder
            self.recorder = Recorder(self.cfg.artifacts_path / "recordings.db")
        except Exception:
            self.recorder = None
        # doctor: single-flight background scan + cache. The MCP thread must
        # never sit inside scan() (~15s of subprocess version probes) — IDEs
        # treat that as a hung server and interrupt.
        self._doctor_lock = threading.Lock()
        self._doctor_event = threading.Event()
        self._doctor_thread: threading.Thread | None = None
        self._doctor_at = 0.0

    # ------------------------------------------------------------------
    def doctor_start(self, force: bool = False, write: bool = True) -> None:
        """Kick off the environment scan in the background (single-flight)."""
        with self._doctor_lock:
            if self._doctor_thread and self._doctor_thread.is_alive():
                return
            if (not force and self._doctor_event.is_set()
                    and self.doctor
                    and (time.time() - self._doctor_at) < DOCTOR_TTL):
                return
            self._doctor_event.clear()

            def _run() -> None:
                try:
                    report = scan(self.cfg)
                    self.doctor = report
                    if self.sessions:
                        self.sessions.doctor = report
                    if self.dal:
                        self.dal.doctor = report
                    if write:
                        try:
                            write_capabilities_md(report, self.root / "CAPABILITIES.md")
                        except Exception:
                            pass
                except Exception:
                    pass
                finally:
                    self._doctor_at = time.time()
                    self._doctor_event.set()

            self._doctor_thread = threading.Thread(
                target=_run, name="doctor", daemon=True)
            self._doctor_thread.start()

    def doctor_wait(self, timeout: float = 0.0) -> dict[str, Any] | None:
        if self._doctor_event.wait(timeout):
            return self.doctor
        return None

    def refresh_doctor(self, write: bool = True, max_wait: float = 0.5,
                       force: bool = False) -> dict[str, Any]:
        """Return the host scan WITHOUT ever blocking the caller long.

        fresh cache  -> instant return (cached=true)
        stale/first  -> background rescan started; returns whatever exists
                        after max_wait, marked scanning=true. The agent just
                        calls env_doctor again a few seconds later.
        """
        if (not force and self._doctor_event.is_set() and self.doctor
                and (time.time() - self._doctor_at) < DOCTOR_TTL):
            return {**self.doctor, "cached": True}
        self.doctor_start(force=force, write=write)
        rep = self.doctor_wait(max_wait)
        if rep:
            return {**rep, "cached": not force}
        if self.doctor:
            return {**self.doctor, "scanning": True,
                    "note": "rescan running in background; call env_doctor again shortly"}
        try:
            engines = self.sessions.engine_availability() if self.sessions else {}
        except Exception:
            engines = {}
        return {"ok": True, "scanning": True,
                "note": "first host scan still running (~15s); call env_doctor again",
                "engines": engines}

    def audit(self, tool: str, args: dict[str, Any], session_id: str | None = None,
              result_code: str = "OK", risk: str = "safe") -> None:
        try:
            self.sessions.audit.record(tool, args, session_id, result_code, risk)  # type: ignore[union-attr]
        except Exception:
            pass

    def require_unsafe(self, what: str) -> None:
        if not self.cfg.unsafe:
            from .errors import UrmError
            raise UrmError("SAFETY_BLOCKED",
                           f"{what} requires --unsafe (mutate-target/dangerous tier)",
                           "restart the server with --unsafe after reviewing SECURITY.md")
