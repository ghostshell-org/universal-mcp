"""Engine, doctor, escape-hatch and cross-engine tools (R6/R10/R11)."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..eal.capabilities import get_matrix
from ..eal.cross import compare_decompilation, sync_symbols
from ..eal.selector import pick, sniff
from ..errors import fail
from .common import error


def register(mcp: FastMCP, ctx: AppContext) -> None:

    @mcp.tool(name="env_doctor",
              description="Scan the host for IDA/Ghidra/r2/debuggers/Frida and the local RE toolchain, "
                          "return versions as JSON and regenerate CAPABILITIES.md. "
                          "Never blocks: returns the cached report instantly; a rescan runs in the "
                          "background (first call right after startup may return scanning=true — "
                          "just call it again). force=true triggers a fresh scan, still non-blocking. "
                          "Run this first on a new machine, or when a tool reports ENGINE_MISSING.")
    def env_doctor(write_capabilities: bool = True, force: bool = False) -> dict[str, Any]:
        try:
            report = ctx.refresh_doctor(write=write_capabilities, force=force)
            return {"ok": True, **report}
        except Exception as exc:
            return error("env_doctor", exc)

    @mcp.tool(name="engine_list",
              description="List static engines with availability, rank, and the full capability matrix.")
    def engine_list() -> dict[str, Any]:
        avail = ctx.sessions.engine_availability()
        return {"ok": True, "engines": avail, "matrix": get_matrix(avail)}

    @mcp.tool(name="engine_pick",
              description="Recommend the best static engine for a file, with rationale and alternatives. "
                          "Example: engine_pick(path='C:/samples/a.exe')")
    def engine_pick(path: str) -> dict[str, Any]:
        try:
            avail = ctx.sessions.engine_availability()
            res = pick(path, avail)
            res["ok"] = True
            return res
        except Exception as exc:
            return error("engine_pick", exc)

    @mcp.tool(name="engine_capabilities",
              description="Return the static engine capability matrix, or check one feature "
                          "(decompiler, structs, types, signatures, patching...).")
    def engine_capabilities(engine: str | None = None, feature: str | None = None) -> dict[str, Any]:
        from ..eal.capabilities import check
        if engine and feature:
            return {"ok": True, **check(engine, feature)}
        avail = ctx.sessions.engine_availability()
        return {"ok": True, "matrix": get_matrix(avail)}

    @mcp.tool(name="compare_decompilation",
              description="Decompile the same function with two engines and show similarity + unified diff. "
                          "Great for validating AI-generated pseudocode. Example: compare_decompilation("
                          "session_id=..., address='check_pw', engine_b='ghidra')")
    def compare_decompilation_tool(session_id: str, address: str, engine_b: str = "ghidra",
                                   context_lines: int = 3) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            return compare_decompilation(ctx.sessions, sess, address, engine_b, context_lines)
        except Exception as exc:
            return error("compare_decompilation", exc, session_id)

    @mcp.tool(name="sync_symbols",
              description="Push renames from one engine's database into another (cross-engine symbol sync). "
                          "dry_run=true by default; set dry_run=false to apply. "
                          "Example: sync_symbols(src_session=..., dst_engine='ghidra', dry_run=false)")
    def sync_symbols_tool(src_session: str, dst_engine: str | None = None,
                          dst_session: str | None = None, limit: int = 200,
                          dry_run: bool = True) -> dict[str, Any]:
        try:
            src = ctx.sessions.get(src_session)
            return sync_symbols(ctx.sessions, src, dst_engine=dst_engine,
                                dst_session=dst_session, limit=limit, dry_run=dry_run)
        except Exception as exc:
            return error("sync_symbols", exc, src_session)

    # ------------------------------------------------------------------
    # gated script escape hatches (ext=script)
    # ------------------------------------------------------------------
    if not ctx.cfg.has_ext("script"):
        return

    @mcp.tool(name="script_ida_python",
              description="[ext=script] Execute IDAPython against an open IDA session. "
                          "Set `result` to return a value; stdout is captured and truncated. "
                          "Use only when a dedicated tool does not exist.")
    def script_ida_python(session_id: str, code: str, timeout_s: int = 120) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            if sess.engine_name != "ida":
                return fail("ENGINE_UNSUPPORTED", "IDAPython needs an engine=ida session",
                            "db_open(path=..., engine='ida')")
            if not ctx.cfg.unsafe:
                # R34: escape hatch limited unless unsafe. Still allow read-only-ish code.
                ctx.audit("script_ida_python", {"code": code}, session_id, "OK", "dangerous")
            res = sess.engine.py(code)  # type: ignore[attr-defined]
            out = {"ok": True, "session_id": session_id, "engine": "ida",
                   "output": res.get("output", "")[:20000],
                   "result": res.get("result")}
            return out
        except Exception as exc:
            return error("script_ida_python", exc, session_id)

    @mcp.tool(name="script_ghidra_python",
              description="[ext=script] Execute a PyGhidra/FlatProgramAPI snippet against an open Ghidra session. "
                          "Globals: currentProgram, program, api. Set `result` to return a value.")
    def script_ghidra_python(session_id: str, code: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            if sess.engine_name != "ghidra":
                return fail("ENGINE_UNSUPPORTED", "PyGhidra script needs an engine=ghidra session",
                            "db_open(path=..., engine='ghidra')")
            res = sess.engine.py(code)  # type: ignore[attr-defined]
            return {"ok": True, "session_id": session_id, "engine": "ghidra",
                    "output": res.get("output", "")[:20000], "result": res.get("result")}
        except Exception as exc:
            return error("script_ghidra_python", exc, session_id)

    @mcp.tool(name="script_r2_cmd",
              description="[ext=script] Run a raw radare2 command against an engine=r2 session. "
                          "Example: script_r2_cmd(session_id=..., command='afl~main')")
    def script_r2_cmd(session_id: str, command: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            if sess.engine_name != "r2":
                return fail("ENGINE_UNSUPPORTED", "raw r2 commands need an engine=r2 session",
                            "db_open(path=..., engine='r2')")
            out = sess.engine.raw(command)
            ctx.audit("script_r2_cmd", {"command": command}, session_id, "OK", "mutate-db")
            return {"ok": True, "session_id": session_id, "output": out[:20000],
                    "truncated": len(out) > 20000}
        except Exception as exc:
            return error("script_r2_cmd", exc, session_id)
