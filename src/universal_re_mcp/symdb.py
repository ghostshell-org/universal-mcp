"""Cross-session symbol memory (SQLite) — renames survive across engines and sessions."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS symbols (
    sha TEXT NOT NULL, ea INTEGER NOT NULL, name TEXT NOT NULL,
    engine TEXT, updated REAL, PRIMARY KEY (sha, ea)
);
"""


class SymbolDB:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.execute(_SCHEMA)
        self._db.commit()

    def record(self, sha: str, ea: int, name: str, engine: str = "") -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO symbols (sha, ea, name, engine, updated) VALUES (?,?,?,?,strftime('%s','now')) "
                "ON CONFLICT(sha, ea) DO UPDATE SET name=excluded.name, engine=excluded.engine, updated=excluded.updated",
                (sha[:16], int(ea), name, engine))
            self._db.commit()

    def recall(self, sha: str) -> dict[int, str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT ea, name FROM symbols WHERE sha=?", (sha[:16],)).fetchall()
        return {int(ea): n for ea, n in rows}

    def stats(self) -> dict:
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM symbols").fetchone()[0]
            files = self._db.execute("SELECT COUNT(DISTINCT sha) FROM symbols").fetchone()[0]
        return {"symbols": n, "files": files, "path": str(self.path)}
