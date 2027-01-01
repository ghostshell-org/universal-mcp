"""Nexus-style session manager: one lease per (engine, database) (R2/R29)."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .artifacts import AuditLog, SessionArtifacts, new_session_id
from .config import Config
from .errors import UrmError
from .eal.protocol import AnalysisEngine, EngineInfo, parse_target


ENGINE_RANK = {"ida": 1, "ghidra": 2, "r2": 3, "ghidra-gui": 4}


@dataclass
class DbSession:
    id: str
    engine_name: str
    path: str
    engine: AnalysisEngine
    info: EngineInfo
    artifacts: SessionArtifacts
    created: float = field(default_factory=time.time)
    lease_owner: str | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)
    meta: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        return {
            "session_id": self.id,
            "engine": self.engine_name,
            "path": self.path,
            "created": self.created,
            "lease_owner": self.lease_owner,
            "image_base": self.info.image_base,
            "arch": self.info.arch,
            "bits": self.info.bits,
            "functions": self.info.functions,
            "sha256_short": (self.info.sha256 or "")[:16],
        }


class SessionManager:
    def __init__(self, cfg: Config, doctor_report: dict[str, Any] | None = None):
        self.cfg = cfg
        self.doctor = doctor_report or {}
        self.sessions: dict[str, DbSession] = {}
        self._lock = threading.Lock()
        self.audit = AuditLog(cfg.artifacts_path / "audit.jsonl")

    # ------------------------------------------------------------------
    def engine_availability(self) -> dict[str, dict[str, Any]]:
        eng = dict((self.doctor.get("engines") or {}))
        if not eng:  # doctor still scanning: fall back to path presence
            tp = self.cfg.paths
            eng = {
                "ida": {"available": bool(tp.ida_exe), "rank": 1,
                        "why": "IDA install detected (doctor pending)"},
                "ghidra": {"available": bool(tp.ghidra_dir), "rank": 2,
                           "why": "Ghidra install detected (doctor pending)"},
                "r2": {"available": bool(tp.r2_bin), "rank": 3,
                       "why": "radare2 detected (doctor pending)"},
            }
        if "ida" not in eng:
            eng["ida"] = {"available": False, "rank": 1, "why": "unknown"}
        if "ghidra" not in eng:
            eng["ghidra"] = {"available": False, "rank": 2, "why": "unknown"}
        if "r2" not in eng:
            eng["r2"] = {"available": False, "rank": 3, "why": "unknown"}
        bridge = (self.doctor.get("ghidra_bridge") or {})
        eng["ghidra-gui"] = {
            "available": bool(bridge.get("available")),
            "rank": 4,
            "why": "GhidraMCP GUI bridge :8080" if bridge.get("available") else "bridge down",
        }
        return eng

    def choose_engine(self, path: str, requested: str = "auto") -> tuple[str, str]:
        avail = self.engine_availability()
        if requested and requested != "auto":
            if requested not in avail:
                raise UrmError("ENGINE_UNSUPPORTED", f"unknown engine {requested!r}",
                               "use engine=auto|ida|ghidra|ghidra-gui|r2")
            if not avail[requested]["available"]:
                raise UrmError("ENGINE_MISSING", f"engine {requested!r} is not available on this host",
                               f"run env_doctor; install hint in CAPABILITIES.md ({avail[requested]['why']})")
            return requested, f"explicitly requested; {avail[requested]['why']}"
        usable = sorted((k for k, v in avail.items() if v.get("available")),
                        key=lambda k: ENGINE_RANK.get(k, 99))
        if not usable:
            raise UrmError("ENGINE_MISSING", "no static engine is available",
                           "run env_doctor and install IDA idalib, Ghidra/pyghidra, or radare2")
        suffix = Path(path).suffix.lower()
        # file-type hints: r2/ghidra handle exotic formats better; IDA wins on PE/ELF
        ranked = usable
        if suffix in (".img", ".bin", ".rom", ".hex", ".uf2", ".apk", ".dex"):
            ranked = [e for e in usable if e in ("ghidra", "r2")] or usable
        chosen = ranked[0]
        why = {
            "ida": "Hex-Rays decompiler, FLIRT, best PE/ELF fidelity",
            "ghidra": "free decompiler, broad loader/arch coverage",
            "r2": "fast triage, many loaders",
            "ghidra-gui": "live Ghidra session bridge",
        }.get(chosen, "")
        return chosen, f"auto-ranked first usable engine ({chosen}: {why})"

    # ------------------------------------------------------------------
    def _make_engine(self, engine: str, path: str, analyze: bool, artifacts_dir: Path) -> AnalysisEngine:
        if engine == "ida":
            from .eal.ida_engine import IdaEngine
            return IdaEngine(path, analyze=analyze, artifacts_dir=artifacts_dir,
                             timeout=self.cfg.tool_timeout_s)
        if engine == "ghidra":
            from .eal.ghidra_engine import GhidraEngine
            return GhidraEngine(path, analyze=analyze, artifacts_dir=artifacts_dir,
                                ghidra_dir=self.cfg.paths.ghidra_dir,
                                java_home=self.cfg.paths.java_home,
                                timeout=max(self.cfg.tool_timeout_s, 900))
        if engine == "ghidra-gui":
            from .eal.ghidra_engine import GhidraBridgeEngine
            return GhidraBridgeEngine(path, artifacts_dir=artifacts_dir)
        if engine == "r2":
            from .eal.r2_engine import R2Engine
            return R2Engine(path, analyze=analyze, artifacts_dir=artifacts_dir,
                            r2_bin=self.cfg.paths.r2_bin, timeout=self.cfg.tool_timeout_s)
        raise UrmError("ENGINE_UNSUPPORTED", f"engine {engine!r} not implemented")

    def open(
        self,
        path: str,
        engine: str = "auto",
        analyze: bool = True,
        lease_owner: str | None = None,
        session_id: str | None = None,
    ) -> DbSession:
        p = Path(path)
        if not p.exists():
            raise UrmError("NOT_FOUND", f"file not found: {path}", "pass an absolute path to an existing binary")
        chosen, why = self.choose_engine(str(p), engine)
        sid = session_id or new_session_id("db")
        art = SessionArtifacts(self.cfg.artifacts_path, sid,
                               {"kind": "database", "path": str(p), "engine": chosen})
        art.event("db_open_start", path=str(p), engine=chosen, why=why)
        t0 = time.time()
        eng = self._make_engine(chosen, str(p), analyze, art.dir)
        info = eng.info()
        sess = DbSession(id=sid, engine_name=chosen, path=str(p), engine=eng, info=info,
                         artifacts=art, lease_owner=lease_owner,
                         meta={"engine_reason": why, "analyze": analyze})
        with self._lock:
            self.sessions[sid] = sess
        art.set_meta(session_id=sid, engine=chosen, path=str(p), functions=info.functions,
                     sha256=info.sha256, open_seconds=round(time.time() - t0, 2))
        art.event("db_open", summary=f"{chosen} opened {p.name}",
                  functions=info.functions, seconds=round(time.time() - t0, 2))
        self.audit.record("db_open", {"path": str(p), "engine": chosen}, sid, "OK", "safe")
        return sess

    def get(self, session_id: str) -> DbSession:
        with self._lock:
            s = self.sessions.get(session_id)
        if not s:
            raise UrmError("DB_NOT_OPEN", f"no database session {session_id!r}",
                           "call db_list to see open sessions, or db_open first")
        return s

    def close(self, session_id: str, save: bool = False) -> dict:
        with self._lock:
            s = self.sessions.pop(session_id, None)
        if not s:
            raise UrmError("DB_NOT_OPEN", f"no database session {session_id!r}", "call db_list")
        try:
            with s.lock:
                s.engine.close(save=save)
        finally:
            s.artifacts.event("db_close", summary=f"{s.engine_name} closed", save=save)
            self.audit.record("db_close", {"save": save}, session_id, "OK",
                              "mutate-db" if save else "safe")
        return {"closed": True, "session_id": session_id, "saved": save,
                "engine": s.engine_name}

    def list(self) -> list[dict]:
        with self._lock:
            return [s.summary() for s in self.sessions.values()]

    def close_all(self) -> None:
        for sid in list(self.sessions.keys()):
            try:
                self.close(sid, save=False)
            except Exception:
                pass
