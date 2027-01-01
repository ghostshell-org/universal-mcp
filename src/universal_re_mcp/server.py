"""FastMCP assembly and CLI entry point (R1/R2/R3/R26).

ONE server, ONE config. Transport: stdio (default) or streamable HTTP.
Extensions gate tool groups:
    static (default), triage (default), dbg, script, proxy
--unsafe unlocks mutate-target/dangerous operations.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

# make `python server.py` work from a source checkout
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "universal_re_mcp"

from mcp.server.fastmcp import FastMCP

from .config import EXTENSIONS, load_config
from .context import AppContext
from .doctor import scan, write_capabilities_md


INSTRUCTIONS = """
universal-re-mcp is ONE agent-first MCP server for reverse engineering.
Static engines: IDA (Hex-Rays via idalib), Ghidra (PyGhidra headless), radare2.
Debuggers: GDB/MI (+gdbserver), x64dbg (automate), WinDbg/CDB, Frida, IDA GUI.
Long-tail: capa, FLOSS, YARA-X, DIE, UPX, jadx, dnSpy, strings, PE tools.

Workflow contract:
1. env_doctor once per machine/session.
2. triage_file to identify the target.
3. db_open (engine=auto) -> session_id.
4. static_functions / static_strings / static_imports to map the surface.
5. static_decompile / static_disasm / static_xrefs to understand logic.
6. sym_rename / sym_comment / db_save to annotate the database.
7. With ext=dbg: dbg_start/attach, bp_add, dbg_continue, dbg_wait_event,
   reg_read, mem_read to verify dynamically.
Every tool returns JSON. Errors carry {code, message, suggested_fix, retryable}.
Prefer pagination (offset/limit) and detail=summary before requesting full data.
""".strip()


def build_server(cfg, ctx: AppContext) -> FastMCP:
    mcp = FastMCP(
        name="universal-re-mcp",
        instructions=INSTRUCTIONS,
    )
    try:
        mcp.settings.host = cfg.host
        mcp.settings.port = cfg.port
    except Exception:
        pass

    # ------------------------------------------------------------------
    from .tools import db_tools, engine_tools, recording_tools, static_tools
    db_tools.register(mcp, ctx)
    static_tools.register(mcp, ctx)
    engine_tools.register(mcp, ctx)
    recording_tools.register(mcp, ctx)

    if cfg.has_ext("triage"):
        from .tools import anti_tools, devirt_tools, symbol_tools, triage_tools
        triage_tools.register(mcp, ctx)
        anti_tools.register_static(mcp, ctx)
        symbol_tools.register(mcp, ctx)
        devirt_tools.register(mcp, ctx)

    if cfg.has_ext("dbg"):
        from .dal.manager import DebuggerManager
        ctx.dal = DebuggerManager(cfg, ctx.doctor)
        from .tools import anti_tools, dal_tools, frida_tools, orchestrator_tools
        dal_tools.register(mcp, ctx)
        frida_tools.register(mcp, ctx)
        anti_tools.register_dbg(mcp, ctx)
        orchestrator_tools.register(mcp, ctx)

    if cfg.has_ext("proxy"):
        from .proxy.manager import ProxyManager
        ctx.proxies = ProxyManager()
        from .tools import proxy_tools
        proxy_tools.register(mcp, ctx)

    # ------------------------------------------------------------------
    # Never block the event loop (how production MCP servers behave): every
    # sync tool body is offloaded to a worker thread, so a long call — Ghidra
    # db_open with analysis, dbg_wait_event, unpack traces — can never stall
    # other requests, keepalives, or the IDE waiting on unrelated responses.
    # The same wrapper feeds the session recorder (every call: args, outcome,
    # timing) — individual tools stay unaware.
    import functools
    import inspect as _inspect
    import time as _time

    import anyio

    def _offload(tool_obj) -> None:
        fn = tool_obj.fn
        if _inspect.iscoroutinefunction(fn):
            return
        name = getattr(tool_obj, "name", None) or getattr(fn, "__name__", "tool")

        async def _runner(*args, **kwargs):
            t0 = _time.time()
            ok, result = True, None
            try:
                result = await anyio.to_thread.run_sync(
                    functools.partial(fn, *args, **kwargs))
                return result
            except Exception as exc:
                ok = False
                result = f"{type(exc).__name__}: {exc}"
                raise
            finally:
                if ctx.recorder is not None:
                    try:
                        a = kwargs or dict(zip(
                            getattr(fn, "__annotations__", {}) or {}, args))
                        summary = result if isinstance(result, dict) else result
                        if isinstance(summary, dict):
                            summary = {k: summary.get(k) for k in
                                       ("ok", "engine", "error", "returned", "total")
                                       if k in summary}
                        ctx.recorder.record(
                            name, a if isinstance(a, dict) else {}, ok,
                            int((_time.time() - t0) * 1000), summary,
                            (a or {}).get("session_id") if isinstance(a, dict) else None)
                    except Exception:
                        pass

        functools.wraps(fn)(_runner)
        tool_obj.fn = _runner
        tool_obj.is_async = True

    try:
        for _tool in mcp._tool_manager.list_tools():
            _offload(_tool)
    except Exception:
        pass  # private API drift: tools still work, just loop-blocking

    @mcp.resource("welcome://start", name="welcome", mime_type="text/markdown")
    def welcome() -> str:
        base = Path(__file__).resolve().parents[2]
        return (
            "# universal-re-mcp is ready\n\n"
            f"- Extensions enabled: **{', '.join(sorted(cfg.extensions))}**"
            f"{' + UNSAFE' if cfg.unsafe else ''}\n"
            f"- Docs: `{base / 'AGENTS.md'}` · `{base / 'TOOL_REFERENCE.md'}` · "
            f"`{base / 'CAPABILITIES.md'}` · `{base / 'SECURITY.md'}`\n"
            f"- Artifacts: `{cfg.artifacts_path}`\n\n"
            "## First calls\n"
            "1. `env_doctor()` — verify engines/toolchain on this host\n"
            "2. `triage_file(path=...)` — hashes, format, packer hints, PE/ELF facts\n"
            "3. `db_open(path=..., engine='auto')` — get a session_id\n"
            "4. `static_functions(session_id=...)` / `static_strings(...)` / `static_imports(...)`\n"
            "5. `static_decompile(session_id=..., address='main')`\n\n"
            "Read AGENTS.md for 10 full workflow recipes (triage, crackme, unpacking, "
            "protocol RE, patch diff, malware triage, cross-engine diffing).\n"
        )

    return mcp


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="universal-re-mcp",
                                 description="One MCP server for all reverse-engineering tools.")
    ap.add_argument("--config", default=None, help="path to universal-re-mcp.json")
    ap.add_argument("--ext", action="append", default=None,
                    help="enable extension(s): static,triage,dbg,script,proxy or all")
    ap.add_argument("--unsafe", action="store_true",
                    help="unlock mutate-target/dangerous tools (mem_write, patch, kill)")
    ap.add_argument("--transport", default=None, choices=["stdio", "streamable-http"])
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--profile", default=None, choices=["full", "core", "static"])
    ap.add_argument("--doctor", action="store_true", help="run env_doctor, write CAPABILITIES.md, exit")
    ap.add_argument("--json", action="store_true", help="with --doctor: print JSON only")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    cfg = load_config(
        config_file=args.config,
        cli_exts=args.ext,
        unsafe=args.unsafe,
        transport=args.transport,
        port=args.port,
        profile=args.profile,
    )
    if args.host:
        cfg.host = args.host

    root = Path(__file__).resolve().parents[2]
    ctx = AppContext(cfg=cfg, root=root)
    ctx.sessions.cfg = cfg  # type: ignore[union-attr]

    if args.doctor:
        report = scan(cfg)
        write_capabilities_md(report, root / "CAPABILITIES.md")
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"universal-re-mcp env_doctor · {report['generated_at']}")
            for k, v in report["engines"].items():
                print(f"  engine {k:<11} {'YES' if v['available'] else 'no ':<3} {v['why']}")
            for k, v in report["debuggers"].items():
                print(f"  backend {k:<10} {'YES' if v['available'] else 'no ':<3} {v['notes']}")
        return

    # doctor runs in the background so the MCP handshake is immediate;
    # engines/backends fall back to path-based availability until it lands
    ctx.doctor_start()

    mcp = build_server(cfg, ctx)
    transport = "streamable-http" if cfg.transport in ("http", "streamable-http") else "stdio"
    try:
        if transport == "stdio":
            mcp.run(transport="stdio")
        else:
            mcp.run(transport="streamable-http")
    finally:
        try:
            ctx.sessions.close_all()
        except Exception:
            pass


if __name__ == "__main__":
    main()
