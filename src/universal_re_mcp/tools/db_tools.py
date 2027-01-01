"""Database lifecycle tools: db_* (R29)."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import envelope, error


def register(mcp: FastMCP, ctx: AppContext) -> None:

    @mcp.tool(name="db_open",
              description="Open a binary for static analysis and return a session_id. "
                          "engine=auto ranks IDA > Ghidra > r2 using env_doctor. "
                          "Use this before any static_*/sym_*/type_* call. "
                          "Example: db_open(path='C:/samples/a.exe')")
    def db_open(path: str, engine: str = "auto", analyze: bool = True,
                lease_owner: str | None = None, recall_symbols: bool = True) -> dict[str, Any]:
        try:
            sess = ctx.sessions.open(path, engine=engine, analyze=analyze, lease_owner=lease_owner)
            recalled = 0
            if recall_symbols and ctx.symdb and sess.info.sha256:
                for ea, name in ctx.symdb.recall(sess.info.sha256).items():
                    try:
                        sess.engine.rename(ea, name)
                        recalled += 1
                    except Exception:
                        continue
            return envelope(sess, {"session": sess.summary(), "symbols_recalled": recalled,
                                   "info": sess.info.to_dict(),
                                   "engine_reason": sess.meta.get("engine_reason"),
                                   "next_actions": [
                                       {"tool": "static_functions", "args": {"session_id": sess.id}},
                                       {"tool": "static_strings", "args": {"session_id": sess.id}},
                                       {"tool": "static_decompile", "args": {"session_id": sess.id, "address": "main"}},
                                   ]})
        except Exception as exc:
            return error("db_open", exc)

    @mcp.tool(name="db_close",
              description="Close a database session. save=false discards analysis edits; "
                          "save=true requires confirm=true. Example: db_close(session_id='db_...', save=true, confirm=true)")
    def db_close(session_id: str, save: bool = False, confirm: bool = False) -> dict[str, Any]:
        try:
            if save and not confirm:
                return fail("SAFETY_BLOCKED", "saving before close mutates the IDA database",
                            "pass confirm=true after checking the session with db_info")
            res = ctx.sessions.close(session_id, save=save)
            res["ok"] = True
            return res
        except Exception as exc:
            return error("db_close", exc, session_id)

    @mcp.tool(name="db_save",
              description="Save analysis edits (renames, comments, patches) into the engine database. "
                          "Mutates the database; does not touch the original binary.")
    def db_save(session_id: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            ctx.audit("db_save", {}, session_id, "OK", "mutate-db")
            res = sess.engine.save()
            return {"ok": True, "session_id": session_id, "engine": sess.engine_name, **res}
        except Exception as exc:
            return error("db_save", exc, session_id)

    @mcp.tool(name="db_list", description="List all open database sessions with engine, path and function counts.")
    def db_list() -> dict[str, Any]:
        sessions = ctx.sessions.list()
        return {"ok": True, "sessions": sessions, "total": len(sessions)}

    @mcp.tool(name="db_info", description="Show engine info, capabilities, and open sessions for one session_id.")
    def db_info(session_id: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            return envelope(sess, {"info": sess.info.to_dict(),
                                   "status": sess.engine.status(),
                                   "capabilities": sess.engine.capabilities.to_dict(),
                                   "lease_owner": sess.lease_owner})
        except Exception as exc:
            return error("db_info", exc, session_id)
