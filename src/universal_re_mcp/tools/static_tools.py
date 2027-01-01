"""Neutral static-analysis tools: static_*, sym_*, type_*, patch_* (R30)."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import engine_session, envelope, error, validate_pagination


def register(mcp: FastMCP, ctx: AppContext) -> None:

    @mcp.tool(name="static_decompile",
              description="Decompile a function to pseudocode. address accepts hex (0x140001490) or a symbol name. "
                          "Results are cached per function; pass refresh=true to force. "
                          "Use engine=... to decompile with a different engine temporarily. "
                          "Example: static_decompile(session_id=..., address='main')")
    def static_decompile(session_id: str, address: str, engine: str | None = None,
                         refresh: bool = False) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                if refresh:
                    sess.engine._cache.clear()  # type: ignore[attr-defined]
                res = sess.engine.decompile(address)
                out = envelope(sess, {"decompilation": res}, detail="full")
                return out
        except Exception as exc:
            return error("static_decompile", exc, session_id)

    @mcp.tool(name="static_disasm",
              description="Disassemble COUNT instructions starting at address. "
                          "Use static_functions first if you need a function entry. "
                          "Example: static_disasm(session_id=..., address='0x140001490', count=15)")
    def static_disasm(session_id: str, address: str, count: int = 20,
                      engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                res = sess.engine.disasm(address, count=count)
                return envelope(sess, res)
        except Exception as exc:
            return error("static_disasm", exc, session_id)

    @mcp.tool(name="static_functions",
              description="List analyzed functions with pagination (offset/limit) and optional name filter. "
                          "Start here after db_open. Example: static_functions(session_id=..., filter='check')")
    def static_functions(session_id: str, offset: int = 0, limit: int = 50,
                         filter: str | None = None, engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                res = sess.engine.functions(offset=offset, limit=limit, filter=filter)
                return envelope(sess, res)
        except Exception as exc:
            return error("static_functions", exc, session_id)

    @mcp.tool(name="static_strings",
              description="List strings with pagination and optional substring filter. "
                          "Great for finding flags/URLs/error messages. Example: static_strings(session_id=..., filter='flag')")
    def static_strings(session_id: str, offset: int = 0, limit: int = 50,
                       filter: str | None = None, min_length: int = 4,
                       engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                if min_length <= 4:
                    res = sess.engine.strings(offset=offset, limit=limit, filter=filter)
                else:
                    res = sess.engine.strings(offset=0, limit=max(limit * 4, 200), filter=filter)
                    items = [s for s in res.get("strings", [])
                             if len(s.get("string") or "") >= min_length]
                    total = len(items)
                    res = {"strings": items[offset: offset + limit], "total": total,
                           "returned": len(items[offset: offset + limit]), "offset": offset,
                           "next_offset": offset + limit if offset + limit < total else None}
                return envelope(sess, res)
        except Exception as exc:
            return error("static_strings", exc, session_id)

    @mcp.tool(name="static_imports",
              description="List imported functions (DLL/module + name). Useful for capability triage. "
                          "Example: static_imports(session_id=..., filter='socket')")
    def static_imports(session_id: str, offset: int = 0, limit: int = 100,
                       filter: str | None = None, engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                return envelope(sess, sess.engine.imports(offset=offset, limit=limit, filter=filter))
        except Exception as exc:
            return error("static_imports", exc, session_id)

    @mcp.tool(name="static_exports",
              description="List exported symbols/entry points of the binary.")
    def static_exports(session_id: str, offset: int = 0, limit: int = 100,
                       engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                return envelope(sess, sess.engine.exports(offset=offset, limit=limit))
        except Exception as exc:
            return error("static_exports", exc, session_id)

    @mcp.tool(name="static_xrefs",
              description="Cross-references to/from an address or symbol. direction='to' finds callers, "
                          "'from' finds callees/data used. Example: static_xrefs(session_id=..., address='check_pw', direction='to')")
    def static_xrefs(session_id: str, address: str, direction: str = "to",
                     limit: int = 50, engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                return envelope(sess, sess.engine.xrefs(address, direction=direction, limit=limit))
        except Exception as exc:
            return error("static_xrefs", exc, session_id)

    @mcp.tool(name="static_search",
              description="Search the binary: kind='bytes' uses IDA-style hex with wildcards (48 8B ?? 89), "
                          "kind='text' searches strings. Example: static_search(session_id=..., pattern='flag{', kind='text')")
    def static_search(session_id: str, pattern: str, kind: str = "text",
                      limit: int = 20, engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                if kind == "bytes":
                    return envelope(sess, sess.engine.search_bytes(pattern, limit=limit))
                return envelope(sess, sess.engine.search_text(pattern, limit=limit))
        except Exception as exc:
            return error("static_search", exc, session_id)

    @mcp.tool(name="static_types",
              description="List local types (structs/enums/typedefs) with filter and pagination.")
    def static_types(session_id: str, offset: int = 0, limit: int = 50,
                     filter: str | None = None, engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                return envelope(sess, sess.engine.types(offset=offset, limit=limit, filter=filter))
        except Exception as exc:
            return error("static_types", exc, session_id)

    @mcp.tool(name="static_structs", description="List struct/UDT types with size and declaration.")
    def static_structs(session_id: str, offset: int = 0, limit: int = 50,
                       engine: str | None = None) -> dict[str, Any]:
        try:
            offset, limit = validate_pagination(offset, limit)
            with engine_session(ctx, session_id, engine) as sess:
                return envelope(sess, sess.engine.structs(offset=offset, limit=limit))
        except Exception as exc:
            return error("static_structs", exc, session_id)

    @mcp.tool(name="static_segments",
              description="List memory segments/sections with address ranges and permissions.")
    def static_segments(session_id: str, engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                seg_fn = getattr(sess.engine, "segments", None)
                if not seg_fn:
                    return fail("CAPABILITY_UNSUPPORTED", "segments not exposed", "use engine=ida|ghidra|r2")
                return envelope(sess, seg_fn())
        except Exception as exc:
            return error("static_segments", exc, session_id)

    @mcp.tool(name="static_bytes",
              description="Read raw bytes at an address. Example: static_bytes(session_id=..., address='0x140004000', size=32)")
    def static_bytes(session_id: str, address: str, size: int = 64,
                     engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                fn = getattr(sess.engine, "get_bytes", None)
                if not fn:
                    return fail("CAPABILITY_UNSUPPORTED", "byte read not exposed", "use engine=ida|ghidra")
                return envelope(sess, fn(address, size=size))
        except Exception as exc:
            return error("static_bytes", exc, session_id)

    # ------------------------------------------------------------------
    # symbol operations (mutate-db, audited)
    # ------------------------------------------------------------------
    @mcp.tool(name="sym_rename",
              description="Rename a function/symbol in the analysis database (mutates the DB, not the binary). "
                          "Example: sym_rename(session_id=..., address='sub_140001000', new_name='decrypt_payload')")
    def sym_rename(session_id: str, address: str, new_name: str,
                   engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                ea = sess.engine.resolve_target(address)
                res = sess.engine.rename(address, new_name)
                try:
                    if ctx.symdb and sess.info.sha256:
                        ctx.symdb.record(sess.info.sha256, ea, new_name, sess.engine_name)
                except Exception:
                    pass
                ctx.audit("sym_rename", {"address": address, "new_name": new_name},
                          session_id, "OK", "mutate-db")
                sess.artifacts.event("rename", summary=f"{address} -> {new_name}")
                return envelope(sess, {**res, "next_actions": [
                    {"tool": "static_xrefs", "args": {"session_id": session_id, "address": new_name}},
                    {"tool": "db_save", "args": {"session_id": session_id}},
                ]})
        except Exception as exc:
            ctx.audit("sym_rename", {"address": address, "new_name": new_name},
                      session_id, "ERROR", "mutate-db")
            return error("sym_rename", exc, session_id)

    @mcp.tool(name="sym_comment",
              description="Set a comment at an address (mutates the DB). repeatable=true makes it a repeatable comment. "
                          "Example: sym_comment(session_id=..., address='0x140001490', text='checks the password')")
    def sym_comment(session_id: str, address: str, text: str, repeatable: bool = False,
                    engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                res = sess.engine.comment(address, text, repeatable=repeatable)
                ctx.audit("sym_comment", {"address": address, "text": text}, session_id, "OK", "mutate-db")
                return envelope(sess, res)
        except Exception as exc:
            return error("sym_comment", exc, session_id)

    @mcp.tool(name="sym_resolve",
              description="Resolve a symbol name to an address (and its containing function). "
                          "Use when ADDR_NOT_IN_MODULE/ADDR_NOT_FOUND suggests it.")
    def sym_resolve(session_id: str, name: str, engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                ea = sess.engine.resolve_target(name)
                fn = getattr(sess.engine, "resolve_target", None)
                return envelope(sess, {"name": name, "ea": ea})
        except Exception as exc:
            return fail("ADDR_NOT_FOUND", f"cannot resolve {name!r}: {exc}",
                        "call static_functions with filter= to list symbols", session_id=session_id)

    @mcp.tool(name="sym_normalize",
              description="Return the canonical cross-engine function identity: "
                          "(file sha256, image base, ea) so results compare across engines.")
    def sym_normalize(session_id: str, address: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            ea = sess.engine.resolve_target(address)
            return {"ok": True, "session_id": session_id, "engine": sess.engine_name,
                    "identity": {"file_sha256": sess.info.sha256,
                                 "sha256_short": sess.info.sha256[:16],
                                 "image_base": sess.info.image_base,
                                 "ea": ea,
                                 "name": address},
                    "canonical_key": f"{sess.info.sha256[:16]}:{sess.info.image_base:x}:{ea:x}"}
        except Exception as exc:
            return error("sym_normalize", exc, session_id)

    @mcp.tool(name="type_set",
              description="Apply a C type declaration to an address (mutates the DB). "
                          "Example: type_set(session_id=..., address='0x140004000', type_text='char[32]')")
    def type_set(session_id: str, address: str, type_text: str,
                 engine: str | None = None) -> dict[str, Any]:
        try:
            with engine_session(ctx, session_id, engine) as sess:
                fn = getattr(sess.engine, "set_type", None)
                if not fn:
                    return fail("CAPABILITY_UNSUPPORTED", "set_type not supported",
                                "use engine=ida (idc.SetType)")
                res = fn(address, type_text)
                ctx.audit("type_set", {"address": address, "type": type_text}, session_id, "OK", "mutate-db")
                return envelope(sess, res)
        except Exception as exc:
            return error("type_set", exc, session_id)

    @mcp.tool(name="patch_bytes",
              description="Patch bytes in the analysis database (NOT on disk). dry_run=true by default. "
                          "Actual patching requires --unsafe. Example: patch_bytes(session_id=..., address='0x140001490', hex_bytes='90 90')")
    def patch_bytes(session_id: str, address: str, hex_bytes: str,
                    dry_run: bool = True, confirm: bool = False,
                    engine: str | None = None) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            ea = sess.engine.resolve_target(address)
            preview = {"session_id": session_id, "engine": sess.engine_name,
                       "address": ea, "hex_bytes": hex_bytes, "dry_run": dry_run}
            if dry_run:
                return {"ok": True, **preview,
                        "note": "dry run; pass dry_run=false (and start with --unsafe) to apply",
                        "next_actions": [{"tool": "patch_bytes",
                                          "args": {"session_id": session_id, "address": address,
                                                   "hex_bytes": hex_bytes, "dry_run": False, "confirm": True}}]}
            ctx.require_unsafe("patching bytes")
            if not confirm:
                return fail("SAFETY_BLOCKED", "patch requires confirm=true",
                            "pass confirm=true after reviewing the dry-run")
            with engine_session(ctx, session_id, engine) as s:
                res = s.engine.patch_bytes(ea, hex_bytes)
            ctx.audit("patch_bytes", {"address": address, "hex": hex_bytes}, session_id, "OK", "mutate-db")
            return {"ok": True, **res, "session_id": session_id}
        except Exception as exc:
            return error("patch_bytes", exc, session_id)
