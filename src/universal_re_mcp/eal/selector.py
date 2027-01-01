"""Engine auto-selection with rationale (R9/R11)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

MAGIC_HINTS = {
    b"MZ": ("pe", "Windows PE"),
    b"\x7fELF": ("elf", "ELF"),
    b"\xca\xfe\xba\xbe": ("macho", "Mach-O fat"),
    b"\xcf\xfa\xed\xfe": ("macho", "Mach-O 64"),
    b"\xce\xfa\xed\xfe": ("macho", "Mach-O 32"),
    b"dex\n": ("dex", "Android DEX"),
    b"PK\x03\x04": ("zip", "ZIP/APK/JAR"),
}


def sniff(path: str) -> dict[str, Any]:
    p = Path(path)
    info: dict[str, Any] = {"path": str(p), "suffix": p.suffix.lower(),
                            "size": p.stat().st_size if p.exists() else None}
    try:
        with p.open("rb") as fh:
            head = fh.read(8)
        for magic, (kind, label) in MAGIC_HINTS.items():
            if head.startswith(magic):
                info["kind"], info["label"] = kind, label
                break
        else:
            info["kind"], info["label"] = "raw", "unknown/raw"
    except Exception as exc:
        info["kind"], info["label"] = "error", str(exc)
    return info


def pick(path: str, availability: dict[str, dict[str, Any]]) -> dict[str, Any]:
    info = sniff(path)
    usable = {k: v for k, v in availability.items() if v.get("available")}
    ranked = sorted(usable, key=lambda k: usable[k].get("rank", 99))
    kind = info.get("kind")
    notes: list[str] = []

    if kind == "pe":
        order = [e for e in ranked if e in ("ida", "ghidra", "r2")]
        notes.append("PE: IDA first for FLIRT/types; Ghidra for a second decompiler opinion")
    elif kind == "elf":
        order = [e for e in ranked if e in ("ida", "ghidra", "r2")]
        notes.append("ELF: IDA first, Ghidra is a strong free fallback")
    elif kind in ("raw", "zip", "dex", "macho"):
        order = [e for e in ranked if e in ("ghidra", "r2", "ida")]
        notes.append(f"{info['label']}: broader loaders (ghidra/r2) before IDA")
    else:
        order = ranked
    recommended = order[0] if order else None
    if recommended is None:
        return {"recommended": None, "file": info, "available": [], "rationale": "no engine available",
                "suggested_fix": "run env_doctor and install an engine"}
    alt = [e for e in order[1:3]]
    matrix_notes = {
        "ida": "Hex-Rays decompiler + FLIRT signatures; requires idalib for headless.",
        "ghidra": "Ghidra decompiler + FunctionID; free and broad-arch.",
        "r2": "fastest triage; weakest decompiler unless r2ghidra is installed.",
        "ghidra-gui": "only if your Ghidra GUI is already open with GhidraMCP.",
    }
    return {
        "recommended": recommended,
        "alternatives": alt,
        "file": info,
        "available": ranked,
        "rationale": "; ".join(notes + [matrix_notes.get(recommended, "")]),
        "capabilities": {e: availability[e].get("why") for e in order[:3]},
    }
