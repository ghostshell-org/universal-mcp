"""Orchestrator tools (ext=dbg): compound cross-tier workflows.

ctxdebug-style one-shot pipelines implemented natively on OUR tiers:
  crash_analyze    open dump -> !analyze -v -> structured report
  crash_to_source  dump -> analyze -> static session on the faulting module
                   -> decompile the faulting function + its callers
  pivot_to_static  live debugger address -> static engine decompile/xrefs
                   (rebased across the runtime image base)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import error


def _summary(res: Any, limit: int = 400) -> str:
    try:
        s = str(res)
        return s if len(s) <= limit else s[:limit] + "..."
    except Exception:
        return "<unprintable>"


def register(mcp: FastMCP, ctx: AppContext) -> None:
    dm = ctx.dal

    # ------------------------------------------------------------------
    @mcp.tool(name="dbg_open_dump",
              description="Open a crash dump (.dmp/.mdmp) in a CDB session (windbg backend). "
                          "Returns a normal debug session_id: bp/reg/mem/stack tools work on the "
                          "frozen memory image. Pair with crash_analyze or crash_to_source. "
                          "Example: dbg_open_dump(path='C:/dumps/crash.dmp')")
    def dbg_open_dump(path: str, symbols: bool = False) -> dict[str, Any]:
        try:
            sess = dm.open_dump(path, symbols=symbols)
            ctx.audit("dbg_open_dump", {"path": path}, sess.id, "OK", "safe")
            st = sess.backend.status()
            return {"ok": True, "session_id": sess.id, "backend": "windbg",
                    "session_state": st["session_state"], "target_state": st["target_state"],
                    "dump": str(Path(path).resolve()),
                    "next_actions": [
                        {"tool": "crash_analyze", "args": {"session_id": sess.id}},
                        {"tool": "crash_to_source", "args": {"session_id": sess.id}},
                    ]}
        except Exception as exc:
            return error("dbg_open_dump", exc)

    @mcp.tool(name="crash_analyze",
              description="One-shot crash triage: runs !analyze -v on a dump session (or opens the "
                          "dump for you) and returns a STRUCTURED report — exception code, faulting "
                          "module+RVA, symbol, failure bucket, stack frames. No wall-of-text parsing. "
                          "Example: crash_analyze(path='C:/dumps/crash.dmp')")
    def crash_analyze(path: str | None = None, session_id: str | None = None,
                      timeout_s: float = 300, symbols: bool = False) -> dict[str, Any]:
        try:
            owns = False
            if session_id is None:
                if not path:
                    return fail("BAD_ARGS", "pass path or session_id")
                sess = dm.open_dump(path, symbols=symbols)
                session_id, owns = sess.id, True
            be = dm.get(session_id).backend
            report = be.analyze_crash(timeout=timeout_s)
            report.update({"ok": True, "session_id": session_id})
            if report.get("faulting_ip"):
                report["next_actions"] = [
                    {"tool": "crash_to_source", "args": {"session_id": session_id}},
                    {"tool": "stack_backtrace", "args": {"session_id": session_id}},
                ]
            else:
                report["next_actions"] = [
                    {"tool": "dbg_command", "args": {"session_id": session_id,
                                                     "command": "kv"}},
                ]
            bucket = (report.get("failure_bucket") or "")
            if "wrong_symbols" in bucket.lower() and not symbols:
                report["note"] = ("analyzed WITHOUT system symbols (fast mode). The "
                                  "faulting module+RVA is still valid; retry with "
                                  "symbols=true for a full bucket/stack "
                                  "(downloads ntdll PDBs once, cached afterwards)")
            ctx.audit("crash_analyze", {"path": path}, session_id, "OK", "safe")
            if owns:
                report["note"] = "dump session left open — dbg_close it when done"
            return report
        except Exception as exc:
            return error("crash_analyze", exc)

    # ------------------------------------------------------------------
    def _static_for_module(module_hint: str | None, module_path_hint: str | None,
                           engine: str) -> tuple[Any, int]:
        """Open a static session on the faulting module; return (session, image_base)."""
        candidates = []
        if module_path_hint:
            candidates.append(module_path_hint)
        sess_dir = Path(ctx.cfg.artifacts_path)
        # nothing else to go on without a path: raise a precise error
        for c in candidates:
            if Path(c).exists():
                s = ctx.sessions.open(c, engine=engine)
                return s, int(s.info.image_base or 0)
        raise FileNotFoundError(
            f"cannot locate the faulting module on disk (hint={module_hint!r}, "
            f"path={module_path_hint!r}). Search the crash binary next to the dump "
            f"({sess_dir}) or pass module_path explicitly.")

    @mcp.tool(name="crash_to_source",
              description="Full crash->source pipeline in ONE call: opens the dump, runs !analyze -v, "
                          "locates the faulting module, opens it in a static engine (IDA/Ghidra/r2), "
                          "rebases the faulting RVA, decompiles the crashing function and lists its "
                          "callers. Returns pseudocode + crash facts together. "
                          "Example: crash_to_source(path='C:/dumps/crash.dmp') "
                          "(or session_id from dbg_open_dump; module_path overrides auto-detection)")
    def crash_to_source(path: str | None = None, session_id: str | None = None,
                        module_path: str | None = None, engine: str = "auto",
                        keep_dump_session: bool = True,
                        symbols: bool = False) -> dict[str, Any]:
        try:
            owns = False
            if session_id is None:
                if not path:
                    return fail("BAD_ARGS", "pass path or session_id")
                sess = dm.open_dump(path, symbols=symbols)
                session_id, owns = sess.id, True
            be = dm.get(session_id).backend
            crash = be.analyze_crash(timeout=300)
            ip = crash.get("faulting_ip") or {}
            rva = ip.get("rva")
            if rva is None:
                if owns and not keep_dump_session:
                    dm.close(session_id)
                return {"ok": False, "error": {"code": "NO_FAULTING_IP",
                        "message": "!analyze did not yield a faulting IP",
                        "suggested_fix": "inspect crash_analyze raw output; the dump may be "
                                          "corrupt or lack module data"},
                        "crash": {k: crash.get(k) for k in
                                  ("exception_code", "exception_string", "failure_bucket",
                                   "faulting_module", "symbol", "stack")}}
            mp = module_path or crash.get("module_path_hint")
            if not mp:
                # common layout: dump and binaries side by side; trust the
                # resolved faulting IP's module (wrong-symbol buckets fabricate
                # MODULE_NAME/IMAGE_NAME)
                ip_mod = (crash.get("faulting_ip") or {}).get("module") or ""
                guesses = [crash.get("image_name") or "",
                           ip_mod + ".exe" if ip_mod else "",
                           crash.get("faulting_module") or ""]
                dump_dir = Path(getattr(be, "program", "") or ".").parent
                for g in filter(None, guesses):
                    cand = dump_dir / g
                    if cand.exists():
                        mp = str(cand)
                        break
            try:
                sstatic, img_base = _static_for_module(crash.get("faulting_module"), mp, engine)
            except FileNotFoundError as exc:
                return {"ok": False,
                        "error": {"code": "MODULE_NOT_FOUND", "message": str(exc),
                                  "suggested_fix": "pass module_path=<binary that crashed>"},
                        "crash": {k: crash.get(k) for k in
                                  ("exception_code", "faulting_module", "faulting_ip", "symbol")}}
            static_ea = img_base + int(rva)
            out: dict[str, Any] = {
                "ok": True, "session_id": session_id,
                "static_session_id": sstatic.id, "engine": sstatic.info.engine,
                "crash": {k: crash.get(k) for k in
                          ("exception_code", "exception_string", "failure_bucket",
                           "faulting_module", "symbol")},
                "faulting": {"rva": hex(int(rva)), "static_ea": hex(static_ea),
                             "image_base": hex(img_base)},
            }
            try:
                dec = sstatic.engine.decompile(static_ea)
                out["decompilation"] = {"name": dec.get("name"),
                                        "pseudocode": dec.get("pseudocode"),
                                        "lines": dec.get("lines")}
            except Exception as exc:
                out["decompilation"] = {"error": str(exc)[:200],
                                        "hint": "function may not exist at the RVA "
                                                "(skipped frames?) — try static_disasm"}
            try:
                xr = sstatic.engine.xrefs(static_ea, direction="to", limit=15)
                out["callers"] = xr.get("xrefs", [])
            except Exception:
                out["callers"] = []
            out["next_actions"] = [
                {"tool": "static_decompile", "args": {"session_id": sstatic.id,
                                                      "address": hex(static_ea)}},
                {"tool": "static_xrefs", "args": {"session_id": sstatic.id,
                                                  "address": hex(static_ea)}},
                {"tool": "dbg_close", "args": {"session_id": session_id}},
            ]
            ctx.audit("crash_to_source", {"path": path, "module": mp}, session_id, "OK", "safe")
            if owns and not keep_dump_session:
                dm.close(session_id)
                out["dump_session_closed"] = True
            return out
        except Exception as exc:
            return error("crash_to_source", exc)

    # ------------------------------------------------------------------
    @mcp.tool(name="pivot_to_static",
              description="Cross-debugger pivot: take a RUNTIME address from a live debug session "
                          "(any backend), map it to the main module's static image, open/reuse a "
                          "static engine session on the same binary, decompile the containing "
                          "function and list callers. The dynamic->static bridge. "
                          "Example: pivot_to_static(session_id='dbg_1', address='0x7ff6abc123')")
    def pivot_to_static(session_id: str, address: str | int, engine: str = "auto") -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            be = sess.backend
            addr = int(str(address).replace("`", ""), 16 if str(address).lower().startswith("0x") else 0) \
                if not isinstance(address, int) else address
            # runtime base of the main module
            rt_base = None
            for getter in ("main_module_base", "image_base"):
                fn = getattr(be, getter, None)
                if callable(fn):
                    try:
                        rt_base = fn()
                        if isinstance(rt_base, str):
                            rt_base = int(rt_base, 16)
                        if rt_base:
                            break
                    except Exception:
                        continue
            program = getattr(be, "program", None)
            if not program or not Path(program).exists() or getattr(be, "is_dump", False):
                if getattr(be, "is_dump", False) and program:
                    pass  # dumps: program points at the .dmp; resolve module below
                else:
                    return fail("BAD_ARGS",
                                f"backend {be.name} has no on-disk program to pivot to "
                                f"(program={program!r})",
                                "pivot works on sessions started from a file path")
            mods = {}
            try:
                lm = be.lm() if hasattr(be, "lm") else {}
                for mmm in lm.get("modules", []):
                    mods[mmm["name"].lower().rstrip(".exe").rstrip(".dll")] = mmm
            except Exception:
                pass
            mod_name = (getattr(be, "program", "") or "").lower()
            if getattr(be, "is_dump", False):
                # find the module containing the address, pivot needs its file
                for mmm in mods.values():
                    if mmm["base"] <= addr < mmm["end"]:
                        mod_name = mmm["name"].lower()
                        break
            if not rt_base and mods:
                stem = Path(mod_name).stem.lower()
                mmm = mods.get(stem)
                if mmm:
                    rt_base = mmm["base"]
            if rt_base is None:
                return fail("INTERNAL", "could not determine the runtime image base",
                            "call dbg_command('lm') and pass a module-relative address")
            # resolve the binary file (dump sessions: guess next to the dump)
            bin_path = None
            if program and Path(program).exists() and not getattr(be, "is_dump", False):
                bin_path = program
            else:
                ddir = Path(program or ".").parent
                stem = Path(mod_name or "x").stem
                for ext in (".exe", ".dll", ".sys"):
                    if (ddir / (stem + ext)).exists():
                        bin_path = str(ddir / (stem + ext))
                        break
            if not bin_path:
                return fail("NOT_FOUND", "cannot find the module binary on disk",
                            "place the binary next to the dump or start the target from a file")
            sstatic = ctx.sessions.open(bin_path, engine=engine)
            img_base = int(sstatic.info.image_base or 0)
            static_ea = img_base + (addr - rt_base)
            out = {"ok": True, "session_id": session_id,
                   "static_session_id": sstatic.id, "engine": sstatic.info.engine,
                   "runtime_base": hex(rt_base), "image_base": hex(img_base),
                   "rva": hex(addr - rt_base), "static_ea": hex(static_ea)}
            try:
                dec = sstatic.engine.decompile(static_ea)
                out["decompilation"] = {"name": dec.get("name"),
                                        "pseudocode": dec.get("pseudocode"),
                                        "lines": dec.get("lines")}
            except Exception as exc:
                out["decompilation"] = {"error": str(exc)[:200]}
            try:
                out["callers"] = sstatic.engine.xrefs(static_ea, direction="to",
                                                      limit=15).get("xrefs", [])
            except Exception:
                out["callers"] = []
            out["next_actions"] = [
                {"tool": "static_disasm", "args": {"session_id": sstatic.id,
                                                   "address": hex(static_ea)}},
                {"tool": "static_xrefs", "args": {"session_id": sstatic.id,
                                                  "address": hex(static_ea)}},
            ]
            ctx.audit("pivot_to_static", {"address": str(address)}, session_id, "OK", "safe")
            return out
        except Exception as exc:
            return error("pivot_to_static", exc)
