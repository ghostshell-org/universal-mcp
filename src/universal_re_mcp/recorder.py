"""Session recording: every tool call (name, args, outcome, timing) lands in
SQLite with FTS5 full-text search when available (LIKE fallback otherwise).

Recording happens centrally in the server's tool wrapper — individual tools
stay unaware. Search / timeline / Markdown export are exposed as MCP tools.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    iso TEXT NOT NULL,
    tool TEXT NOT NULL,
    args TEXT,
    session_id TEXT,
    ok INTEGER,
    elapsed_ms INTEGER,
    summary TEXT
);
"""
_FTS = """
CREATE VIRTUAL TABLE IF NOT EXISTS calls_fts USING fts5(
    tool, args, summary, session_id, content='calls', content_rowid='id'
);
"""
_FTS_TRIGGERS = """
CREATE TRIGGER IF NOT EXISTS calls_ai AFTER INSERT ON calls BEGIN
    INSERT INTO calls_fts(rowid, tool, args, summary, session_id)
    VALUES (new.id, new.tool, new.args, new.summary, new.session_id);
END;
CREATE TRIGGER IF NOT EXISTS calls_ad AFTER DELETE ON calls BEGIN
    INSERT INTO calls_fts(calls_fts, rowid, tool, args, summary, session_id)
    VALUES ('delete', old.id, old.tool, old.args, old.summary, old.session_id);
END;
"""


def _clip(v: Any, limit: int = 300) -> str:
    try:
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    except Exception:
        s = str(v)
    s = s.replace("\x00", " ")
    return s if len(s) <= limit else s[:limit] + "..."


class Recorder:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False)
        self._db.execute(_SCHEMA)
        self.fts = True
        try:
            self._db.execute(_FTS)
            self._db.executescript(_FTS_TRIGGERS)
            self._db.commit()
        except Exception:
            self.fts = False

    # -- write side (called from the tool wrapper) ----------------------
    def record(self, tool: str, args: dict[str, Any], ok: bool,
               elapsed_ms: int, summary: Any, session_id: str | None) -> None:
        try:
            with self._lock:
                self._db.execute(
                    "INSERT INTO calls (ts, iso, tool, args, session_id, ok, elapsed_ms, summary) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (time.time(), time.strftime("%Y-%m-%dT%H:%M:%S"), tool,
                     _clip(args), session_id, 1 if ok else 0, int(elapsed_ms),
                     _clip(summary)))
                self._db.commit()
        except Exception:
            pass

    # -- read side (exposed as MCP tools) --------------------------------
    def search(self, query: str, tool: str | None = None,
               session_id: str | None = None, limit: int = 25) -> dict:
        q = query.strip()
        rows: list[tuple] = []
        mode = "off"
        with self._lock:
            if q and self.fts:
                try:
                    sql = ("SELECT c.id, c.iso, c.tool, c.args, c.session_id, c.ok, "
                           "c.elapsed_ms, c.summary FROM calls_fts f JOIN calls c ON c.id=f.rowid "
                           "WHERE calls_fts MATCH ?")
                    params: list[Any] = [_fts_escape(q)]
                    if tool:
                        sql += " AND c.tool=?"
                        params.append(tool)
                    if session_id:
                        sql += " AND c.session_id=?"
                        params.append(session_id)
                    sql += " ORDER BY c.id DESC LIMIT ?"
                    params.append(int(limit))
                    rows = self._db.execute(sql, params).fetchall()
                    mode = "fts5"
                except Exception:
                    rows = []
            if not rows:
                sql = "SELECT id, iso, tool, args, session_id, ok, elapsed_ms, summary FROM calls WHERE 1=1"
                params = []
                if q:
                    sql += " AND (tool LIKE ? OR args LIKE ? OR summary LIKE ?)"
                    like = f"%{q}%"
                    params += [like, like, like]
                if tool:
                    sql += " AND tool=?"
                    params.append(tool)
                if session_id:
                    sql += " AND session_id=?"
                    params.append(session_id)
                sql += " ORDER BY id DESC LIMIT ?"
                params.append(int(limit))
                rows = self._db.execute(sql, params).fetchall()
                mode = "like"
        out = [{"id": r[0], "ts": r[1], "tool": r[2], "args": r[3], "session_id": r[4],
                "ok": bool(r[5]), "elapsed_ms": r[6], "summary": r[7]} for r in rows]
        return {"matches": out, "returned": len(out), "mode": mode,
                "fts": self.fts, "db": str(self.path)}

    def timeline(self, session_id: str | None = None, limit: int = 100,
                 after_id: int = 0) -> dict:
        sql = "SELECT id, iso, tool, args, session_id, ok, elapsed_ms, summary FROM calls WHERE id>?"
        params: list[Any] = [int(after_id)]
        if session_id:
            sql += " AND session_id=?"
            params.append(session_id)
        sql += " ORDER BY id ASC LIMIT ?"
        params.append(int(limit))
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        out = [{"id": r[0], "ts": r[1], "tool": r[2], "args": r[3], "session_id": r[4],
                "ok": bool(r[5]), "elapsed_ms": r[6], "summary": r[7]} for r in rows]
        with self._lock:
            total = self._db.execute("SELECT COUNT(*) FROM calls").fetchone()[0]
        return {"events": out, "returned": len(out), "total_calls": total,
                "next_after_id": out[-1]["id"] if out else None}

    def export_markdown(self, session_id: str | None = None,
                        out_path: str | None = None) -> dict:
        tl = self.timeline(session_id=session_id, limit=10000)
        lines = ["# universal-re-mcp session recording",
                 f"exported: {time.strftime('%Y-%m-%dT%H:%M:%S')}",
                 f"filter: session_id={session_id or '<all>'}",
                 f"calls: {len(tl['events'])}", ""]
        for e in tl["events"]:
            mark = "ok" if e["ok"] else "FAIL"
            lines.append(f"## {e['ts']} · `{e['tool']}` [{mark}] · {e['elapsed_ms']}ms")
            lines.append(f"- session: `{e['session_id']}`")
            lines.append(f"- args: `{e['args']}`")
            lines.append(f"- result: {e['summary']}")
            lines.append("")
        out = Path(out_path) if out_path else (
            self.path.parent / f"recording_{session_id or 'all'}_"
            f"{time.strftime('%Y%m%d_%H%M%S')}.md")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(lines), encoding="utf-8")
        return {"exported": True, "path": str(out), "calls": len(tl["events"])}

    def stats(self) -> dict:
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM calls").fetchone()[0]
            tools = self._db.execute(
                "SELECT tool, COUNT(*) c FROM calls GROUP BY tool ORDER BY c DESC LIMIT 20").fetchall()
            fails = self._db.execute(
                "SELECT COUNT(*) FROM calls WHERE ok=0").fetchone()[0]
            slow = self._db.execute(
                "SELECT tool, MAX(elapsed_ms) m FROM calls GROUP BY tool ORDER BY m DESC LIMIT 5").fetchall()
        return {"calls": n, "failed": fails, "fts": self.fts, "db": str(self.path),
                "top_tools": [{"tool": t, "calls": c} for t, c in tools],
                "slowest": [{"tool": t, "worst_ms": m} for t, m in slow]}


def _fts_escape(q: str) -> str:
    """Make an arbitrary search string safe for FTS5 MATCH."""
    if q.startswith('"') and q.endswith('"') and len(q) > 1:
        return q
    return '"' + q.replace('"', '""') + '"'
