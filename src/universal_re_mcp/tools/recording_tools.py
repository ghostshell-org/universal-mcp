"""Session recording tools: search/timeline/export over every recorded tool
call (written centrally by the server tool wrapper into SQLite, FTS5 when
available). Always registered — no extension gate."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from .common import error


def register(mcp: FastMCP, ctx: AppContext) -> None:

    def _rec():
        r = ctx.recorder
        if r is None:
            from ..errors import fail
            raise RuntimeError("recorder unavailable (artifacts dir not writable)")
        return r

    @mcp.tool(name="recording_search",
              description="Full-text search over RECORDED tool calls (every call this server has "
                          "served: tool name, args, outcome, timing). Find how a past session "
                          "solved something. Example: recording_search(query='unpack oep')")
    def recording_search(query: str, tool: str | None = None,
                         session_id: str | None = None, limit: int = 25) -> dict[str, Any]:
        try:
            return _rec().search(query, tool=tool, session_id=session_id, limit=limit)
        except Exception as exc:
            return error("recording_search", exc)

    @mcp.tool(name="recording_timeline",
              description="Chronological timeline of recorded tool calls (optionally filtered to "
                          "one session_id; page with after_id). Replay what an agent did.")
    def recording_timeline(session_id: str | None = None, limit: int = 100,
                           after_id: int = 0) -> dict[str, Any]:
        try:
            return _rec().timeline(session_id=session_id, limit=limit, after_id=after_id)
        except Exception as exc:
            return error("recording_timeline", exc)

    @mcp.tool(name="recording_export",
              description="Export recorded tool calls as a Markdown report (default: whole history; "
                          "filter by session_id). Writes to the artifacts dir unless out_path given.")
    def recording_export(session_id: str | None = None,
                         out_path: str | None = None) -> dict[str, Any]:
        try:
            return _rec().export_markdown(session_id=session_id, out_path=out_path)
        except Exception as exc:
            return error("recording_export", exc)

    @mcp.tool(name="recording_stats",
              description="Recording statistics: total calls, failures, most-used tools, slowest "
                          "tools. Useful for tuning an agent's workflow.")
    def recording_stats() -> dict[str, Any]:
        try:
            return {"ok": True, **_rec().stats()}
        except Exception as exc:
            return error("recording_stats", exc)
