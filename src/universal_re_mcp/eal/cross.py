"""Cross-engine intelligence (R11): decompiler diffing and symbol sync."""

from __future__ import annotations

import difflib
import re
from typing import Any

from ..errors import UrmError
from ..session import DbSession, SessionManager


_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")


def _normalize(text: str) -> str:
    lines = []
    for line in text.splitlines():
        line = line.split("//")[0].rstrip()
        line = _ADDR_RE.sub("ADDR", line)
        line = re.sub(r"\b(sub|loc|LAB|FUN|byte|dword|qword)_[0-9a-fA-F]+\b", "SYM", line)
        if line.strip():
            lines.append(line.strip())
    return "\n".join(lines)


def compare_decompilation(
    mgr: SessionManager,
    session: DbSession,
    target: str | int,
    engine_b: str = "ghidra",
    context_lines: int = 3,
) -> dict[str, Any]:
    """Decompile one function with two engines and return a similarity report."""
    a = session.engine
    b_name, _why = mgr.choose_engine(session.path, engine_b)

    ea_a = a.resolve_target(target)
    da = a.decompile(ea_a)

    temp = None
    if session.engine_name == b_name:
        b = a
        db = da
    else:
        temp = mgr.open(session.path, engine=b_name, analyze=True,
                        lease_owner="compare_decompilation")
        try:
            ea_b = temp.engine.resolve_target(ea_a if b_name != "r2" else hex(ea_a))
            db = temp.engine.decompile(ea_b)
        finally:
            mgr.close(temp.id, save=False)

    na, nb = _normalize(da.get("pseudocode", "")), _normalize(db.get("pseudocode", ""))
    ratio = difflib.SequenceMatcher(None, na, nb).ratio() if (na or nb) else 0.0
    diff = list(difflib.unified_diff(na.splitlines(), nb.splitlines(),
                                     fromfile=str(session.engine_name), tofile=b_name,
                                     lineterm="", n=context_lines))
    return {
        "ok": True,
        "target": target,
        "engine_a": session.engine_name,
        "engine_b": b_name,
        "similarity": round(ratio, 3),
        "diff_lines": diff[:400],
        "diff_truncated": len(diff) > 400,
        "a": {"name": da.get("name"), "ea": da.get("ea"),
              "lines": len(da.get("pseudocode", "").splitlines())},
        "b": {"name": db.get("name"), "ea": db.get("ea"),
              "lines": len(db.get("pseudocode", "").splitlines())},
        "next_actions": [
            {"tool": "static_decompile", "args": {"session_id": session.id, "address": target,
                                                  "engine": session.engine_name}},
            {"tool": "sync_symbols", "args": {"src_session": session.id,
                                              "dst_engine": b_name}},
        ],
    }


def sync_symbols(
    mgr: SessionManager,
    src: DbSession,
    dst_engine: str | None = None,
    dst_session: str | None = None,
    limit: int = 200,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Push user/renamed functions from one engine's DB into another.

    Strategy: walk source functions, compare against the destination's name at
    the same address, and rename where they differ (skipping auto-generated
    names like sub_/FUN_/fcn.).
    """
    temp = None
    if dst_session:
        dst = mgr.get(dst_session)
    else:
        if not dst_engine:
            raise UrmError("BAD_ARGS", "provide dst_session or dst_engine")
        temp = mgr.open(src.path, engine=dst_engine, analyze=True, lease_owner="sync_symbols")
        dst = temp

    try:
        src_funcs = src.engine.functions(offset=0, limit=100000)
        dst_funcs = dst.engine.functions(offset=0, limit=100000)
        by_addr = {}
        for f in dst_funcs.get("functions", []):
            if f.get("ea") is not None:
                by_addr[int(f["ea"])] = f
        auto = re.compile(r"^(sub_|FUN_|fcn\.|loc_|LAB_|j_sub)", re.I)
        planned, applied, skipped = [], [], 0
        for f in src_funcs.get("functions", []):
            if len(planned) >= limit:
                break
            ea = f.get("ea")
            name = f.get("name") or ""
            if ea is None or not name or auto.match(name):
                continue
            d = by_addr.get(int(ea))
            if not d:
                continue
            dname = d.get("name") or ""
            if dname == name:
                continue
            if auto.match(dname) or True:
                planned.append({"ea": int(ea), "src_name": name, "dst_name": dname})
        if not dry_run:
            for item in planned:
                try:
                    dst.engine.rename(item["ea"], item["src_name"])
                    applied.append(item)
                except Exception as exc:
                    item["error"] = str(exc)
        result = {
            "ok": True,
            "dry_run": dry_run,
            "src_engine": src.engine_name,
            "dst_engine": dst.engine_name,
            "candidates": len(planned),
            "applied": len(applied),
            "renames": applied if not dry_run else planned[:50],
            "next_actions": ([
                {"tool": "sync_symbols", "args": {"src_session": src.id,
                                                  "dst_session": dst.id, "dry_run": False}},
            ] if dry_run else []),
        }
        if temp:
            mgr.close(temp.id, save=not dry_run)
        return result
    finally:
        pass
