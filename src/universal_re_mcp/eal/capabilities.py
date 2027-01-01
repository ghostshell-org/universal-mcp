"""Per-engine capability matrix (R8). Tools query this and degrade honestly."""

from __future__ import annotations

from typing import Any

MATRIX: dict[str, dict[str, Any]] = {
    "ida": {
        "decompiler": True, "decompiler_quality": "hexrays (best-in-class)",
        "structs": True, "types": True, "signatures": "flirt",
        "xrefs": True, "search": True, "patching": True, "scripting": "idapython",
        "headless": True, "appcall": "ida-native only",
        "notes": "idalib ships analysis, not the debugger; debug via DAL backends.",
    },
    "ghidra": {
        "decompiler": True, "decompiler_quality": "ghidra (very good)",
        "structs": True, "types": True, "signatures": "functionid",
        "xrefs": True, "search": True, "patching": True, "scripting": "pyghidra/flatapi",
        "headless": True, "appcall": False,
        "notes": "No FLIRT; use FunctionID or switch engine=ida for signatures.",
    },
    "ghidra-gui": {
        "decompiler": True, "decompiler_quality": "ghidra GUI bridge",
        "structs": False, "types": False, "signatures": "functionid",
        "xrefs": True, "search": False, "patching": False, "scripting": False,
        "headless": False, "appcall": False,
        "notes": "Requires Ghidra GUI + GhidraMCP plugin on :8080.",
    },
    "r2": {
        "decompiler": True, "decompiler_quality": "pdc builtin (install r2ghidra for pdg)",
        "structs": False, "types": False, "signatures": "none",
        "xrefs": True, "search": True, "patching": True, "scripting": "r2pipe/commands",
        "headless": True, "appcall": False,
        "notes": "Great triage speed; weakest decompiler unless r2ghidra is installed.",
    },
}

DEGRADATION = {
    "flirt": "Ghidra has no FLIRT: use FunctionID, or open the same file with engine=ida.",
    "decompiler_quality": "If quality matters, compare with compare_decompilation(engine_a='ida', engine_b='ghidra').",
    "structs": "This engine cannot list structs; use engine=ida or engine=ghidra.",
    "types": "This engine cannot list types; use engine=ida or engine=ghidra.",
}


def get_matrix(availability: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for engine, caps in MATRIX.items():
        avail = (availability or {}).get(engine, {})
        out[engine] = {
            **caps,
            "available": bool(avail.get("available", engine in ("ida", "ghidra", "r2"))),
            "rank": avail.get("rank"),
        }
    return out


def check(engine: str, feature: str) -> dict[str, Any]:
    caps = MATRIX.get(engine, {})
    supported = bool(caps.get(feature))
    return {
        "engine": engine,
        "feature": feature,
        "supported": supported,
        "note": None if supported else DEGRADATION.get(feature, f"{engine} does not support {feature}"),
    }
