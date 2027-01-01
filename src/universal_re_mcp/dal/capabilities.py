"""Per-backend debugger capability matrix (R14)."""

from __future__ import annotations

from typing import Any

MATRIX: dict[str, dict[str, Any]] = {
    "gdb": {
        "step": True, "step_out": True, "hw_breakpoints": True, "conditional_bp": True,
        "watchpoints": True, "mem_read": True, "mem_write": True, "registers_read": True,
        "registers_write": True, "threads": True, "backtrace": True, "locals": True,
        "appcall": False, "snapshots": False, "tracing": False, "remote": True,
        "kernel": False, "attach": True, "spawn": True,
    },
    "gdbserver": {
        "step": True, "step_out": True, "hw_breakpoints": True, "conditional_bp": True,
        "watchpoints": True, "mem_read": True, "mem_write": True, "registers_read": True,
        "registers_write": True, "threads": True, "backtrace": True, "locals": True,
        "appcall": False, "snapshots": False, "tracing": False, "remote": True,
        "kernel": False, "attach": True, "spawn": True,
    },
    "x64dbg": {
        "step": True, "step_out": True, "hw_breakpoints": True, "conditional_bp": True,
        "watchpoints": True, "mem_read": True, "mem_write": True, "registers_read": True,
        "registers_write": True, "threads": True, "backtrace": True, "locals": False,
        "appcall": True, "snapshots": True, "tracing": False, "remote": False,
        "kernel": False, "attach": True, "spawn": True,
    },
    "windbg": {
        "step": True, "step_out": True, "hw_breakpoints": True, "conditional_bp": True,
        "watchpoints": True, "mem_read": True, "mem_write": True, "registers_read": True,
        "registers_write": True, "threads": True, "backtrace": True, "locals": True,
        "appcall": True, "snapshots": True, "tracing": False, "remote": True,
        "kernel": True, "attach": True, "spawn": True,
    },
    "frida": {
        "step": False, "step_out": False, "hw_breakpoints": False, "conditional_bp": False,
        "watchpoints": False, "mem_read": True, "mem_write": False, "registers_read": True,
        "registers_write": False, "threads": True, "backtrace": True, "locals": False,
        "appcall": True, "snapshots": False, "tracing": True, "remote": True,
        "kernel": False, "attach": True, "spawn": True,
    },
    "ida-native": {
        "step": True, "step_out": True, "hw_breakpoints": True, "conditional_bp": True,
        "watchpoints": True, "mem_read": True, "mem_write": True, "registers_read": True,
        "registers_write": True, "threads": True, "backtrace": True, "locals": True,
        "appcall": True, "snapshots": False, "tracing": True, "remote": True,
        "kernel": False, "attach": True, "spawn": True,
    },
}

DEGRADE = {
    "watchpoints": "watchpoints unsupported by this backend; use frida_hook on the accessing function instead",
    "step": "this backend cannot step; use frida_hook/frida_stalker for execution insight",
    "mem_write": "memory writes unsupported; use a write-enabled backend (gdb/x64dbg/windbg/ida-native)",
    "tracing": "instruction tracing unsupported; use frida_stalker or trace_start on gdb (bounded stepping)",
    "appcall": "appcall requires x64dbg/windbg/frida/ida-native",
    "snapshots": "checkpoints unsupported by this backend; restart instead",
}


def get_matrix(availability: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    out = {}
    for backend, caps in MATRIX.items():
        avail = (availability or {}).get(backend, {})
        out[backend] = {**caps, "available": bool(avail.get("available")),
                        "notes": avail.get("notes")}
    return out


def check(backend: str, feature: str) -> dict[str, Any]:
    caps = MATRIX.get(backend, {})
    supported = bool(caps.get(feature))
    return {"backend": backend, "feature": feature, "supported": supported,
            "note": None if supported else DEGRADE.get(feature, f"{backend} does not support {feature}")}
