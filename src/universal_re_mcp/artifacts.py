"""Session artifacts: event log, timeline, and the audit log (R27/R35)."""

from __future__ import annotations

import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any


def new_session_id(prefix: str = "s") -> str:
    return f"{prefix}_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"


class JsonlLog:
    """Thread-safe append-only JSONL file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def append(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def tail(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self._lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        total = len(lines)
        sliced = lines[max(0, total - offset - limit): total - offset if offset else total]
        out = []
        for line in sliced:
            try:
                out.append(json.loads(line))
            except Exception:
                continue
        return out

    def count(self) -> int:
        if not self.path.exists():
            return 0
        with self._lock:
            return sum(1 for _ in self.path.open("r", encoding="utf-8"))


class AuditLog:
    """JSONL audit log for every mutating call (R35)."""

    def __init__(self, path: Path):
        self._log = JsonlLog(path)

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        session_id: str | None = None,
        result_code: str = "OK",
        risk: str = "safe",
        extra: dict[str, Any] | None = None,
    ) -> None:
        # never write secrets/scripts fully; keep a digest-ish preview
        clean: dict[str, Any] = {}
        for k, v in args.items():
            if isinstance(v, str) and len(v) > 200:
                clean[k] = v[:120] + f"...<{len(v)} chars>"
            else:
                clean[k] = v
        self._log.append({
            "ts": time.time(),
            "iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "session_id": session_id,
            "tool": tool,
            "risk": risk,
            "args": clean,
            "result_code": result_code,
            **({"extra": extra} if extra else {}),
        })


class SessionArtifacts:
    """Per-session artifact directory: events.jsonl, timeline.jsonl, meta.json."""

    def __init__(self, root: Path, session_id: str, meta: dict[str, Any] | None = None):
        self.session_id = session_id
        self.dir = Path(root) / session_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.events = JsonlLog(self.dir / "events.jsonl")
        self.timeline = JsonlLog(self.dir / "timeline.jsonl")
        self.meta_path = self.dir / "meta.json"
        self._meta = dict(meta or {})
        self._meta.setdefault("created", time.time())
        self._flush_meta()

    def _flush_meta(self) -> None:
        try:
            self.meta_path.write_text(json.dumps(self._meta, indent=2), encoding="utf-8")
        except Exception:
            pass

    def set_meta(self, **kw: Any) -> None:
        self._meta.update(kw)
        self._flush_meta()

    def event(self, kind: str, **data: Any) -> dict[str, Any]:
        ev = {"id": uuid.uuid4().hex[:12], "ts": time.time(), "kind": kind, **data}
        self.events.append(ev)
        self.timeline.append({"ts": ev["ts"], "kind": kind, "summary": data.get("summary", "")})
        return ev

    def get_events(self, limit: int = 50, offset: int = 0, kind: str | None = None) -> list[dict]:
        evs = self.events.tail(limit=max(limit * 4, 200), offset=0)
        if kind:
            evs = [e for e in evs if e.get("kind") == kind]
        total = len(evs)
        start = max(0, total - offset - limit)
        return evs[start: total - offset if offset else total]
