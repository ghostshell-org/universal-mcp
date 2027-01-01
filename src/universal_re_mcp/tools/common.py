"""Shared helpers for tool modules."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from ..context import AppContext
from ..errors import UrmError, fail
from ..session import DbSession


@contextmanager
def engine_session(
    ctx: AppContext, session_id: str, engine: str | None
) -> Iterator[DbSession]:
    """Use the bound session, or open a temporary session on another engine (R9)."""
    sess = ctx.sessions.get(session_id)  # type: ignore[union-attr]
    if not engine or engine in ("auto", sess.engine_name):
        yield sess
        return
    temp = ctx.sessions.open(sess.path, engine=engine, analyze=True,
                             lease_owner=f"tool-override:{engine}")  # type: ignore[union-attr]
    try:
        yield temp
    finally:
        try:
            ctx.sessions.close(temp.id, save=False)  # type: ignore[union-attr]
        except Exception:
            pass


def envelope(sess: DbSession, payload: dict[str, Any], detail: str = "normal") -> dict[str, Any]:
    out = {"ok": True, "session_id": sess.id, "engine": sess.engine_name,
           "path": sess.path}
    out.update(payload)
    if detail == "summary":
        for key in ("pseudocode", "instructions", "strings", "imports", "exports",
                    "xrefs", "functions", "types", "structs", "segments"):
            if key in out and isinstance(out[key], list) and len(out[key]) > 10:
                out[key] = out[key][:10]
                out.setdefault("note", "detail=summary truncated lists to 10 items")
    return out


def error(tool: str, exc: Exception, session_id: str | None = None) -> dict[str, Any]:
    d = fail("INTERNAL", f"{type(exc).__name__}: {exc}", retryable=True)
    d["tool"] = tool
    if session_id:
        d["session_id"] = session_id
    return d


def validate_pagination(offset: int, limit: int, max_limit: int = 1000) -> tuple[int, int]:
    offset = max(0, int(offset))
    limit = max(1, min(int(limit), max_limit))
    return offset, limit
