"""devirt_auto: protector-aware orchestration of the devirtualization toolset."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .anti_tools import _run_tool, detect_protector

# protector family -> candidate tools (reference dirs under references/)
TOOL_MAP: dict[str, list[dict[str, str]]] = {
    "vmprotect": [
        {"name": "vmpstatic", "dir": "",
         "cmd": "vmpstatic packed.exe unpacked.exe",
         "note": "static VMProtect unpacker (recovers packed data/OEP/IAT; "
                 "single exe — auto-runs when installed via fetch_tools.py)"},
        {"name": "NoVmp", "dir": "NoVmp",
         "cmd": "NoVmp.exe -t unpacked.exe",
         "note": "static devirt to VTIL; build with VS/LLVM first (see repo)"},
        {"name": "vmpdump", "dir": "vmpdump",
         "cmd": "python -m vmpdump --target <pid>",
         "note": "dynamic dumper; needs vmpattack deps"},
        {"name": "vmprotect-dumper", "dir": "vmprotect-dumper",
         "cmd": "python vmprotect-dumper.py target.exe",
         "note": "monitors section unpack + IAT rebuild"},
    ],
    "themida": [
        {"name": "themida-unmutate", "dir": "themida-unmutate",
         "cmd": "python -m themida_unmutate.cli input output",
         "note": "de-mutates Themida/CV mutation (Recon 2024)"},
        {"name": "themida-devirt", "dir": "themida-devirt",
         "cmd": "see repo README (IDA-assisted)",
         "note": "VM bytecode -> logic restoration"},
    ],
    "codevirtualizer": [
        {"name": "themida-unmutate", "dir": "themida-unmutate",
         "cmd": "python -m themida_unmutate.cli input output",
         "note": "same Oreans mutation engine"},
    ],
    "dotnet-protected": [
        {"name": "OldRod", "dir": "OldRod",
         "cmd": "OldRod --file app.exe --out app.devirt.exe",
         "note": "KoiVM/ConfuserEx -> CIL; requires .NET runtime"},
        {"name": "unlicense", "dir": "unlicense",
         "cmd": "dotnet unlicense.dll app.exe",
         "note": "general .NET unpacker (Themida/.NET Reactor)"},
    ],
}


def _dir_ready(root: Path, d: str) -> bool:
    return (root / "references" / d).exists()


def register(mcp: FastMCP, ctx: AppContext) -> None:

    @mcp.tool(name="devirt_auto",
              description="Identify the protector, pick the right devirtualization tool from the curated set "
                          "(NoVmp/vmpdump for VMProtect, themida-unmutate for Themida/CV, OldRod/unlicense for "
                          ".NET VMs), check its readiness, run it if possible, and always return the exact "
                          "command + full playbook. Agent-friendly: every outcome includes next_actions. "
                          "Example: devirt_auto(path='C:/t.exe')")
    def devirt_auto(path: str, tool: str = "auto", run: bool = False) -> dict[str, Any]:
        try:
            det = detect_protector(path)
            protector = det.get("protector")
            if not protector:
                return {"ok": False, "error": {"code": "NOT_FOUND",
                        "message": "no protector identified",
                        "suggested_fix": "run unpack_scan; unprotected binaries need no devirt"}}
            family = protector
            if protector in ("themida", "codevirtualizer", "enigma", "execryptor") and protector not in TOOL_MAP:
                family = "themida"
            cands = TOOL_MAP.get(family, [])
            if not cands:
                return {"ok": False, "protector": protector,
                        "suggested_fix": "no curated devirt tool; follow DEVIRTUALIZATION.md manually"}
            chosen = next((c for c in cands if c["name"].lower() == tool.lower()), cands[0])
            root = ctx.root
            rdir = root / "references" / chosen["dir"]
            ready = _dir_ready(root, chosen["dir"]) if chosen["dir"] else False
            result: dict[str, Any] = {
                "ok": True, "path": str(Path(path).resolve()), "protector": protector,
                "difficulty": det.get("difficulty"), "tool": chosen["name"],
                "command": chosen["cmd"].replace("input", str(Path(path).resolve())),
                "reference_dir": str(rdir) if chosen["dir"] else None,
                "cloned": ready,
                "note": chosen["note"], "ran": False,
            }
            if run:
                # vmpstatic: single exe on the local toolchain — auto-run it
                if chosen["name"] == "vmpstatic":
                    exe = ctx.cfg.paths.vmpstatic
                    out = str(Path(path).with_suffix(".vmpstatic.exe"))
                    if exe:
                        rc, out_t = _run_tool([exe, path, out, "-v"], 600)
                        result.update({"ran": True, "rc": rc, "output": out_t[-3000:],
                                       "out_file": out,
                                       "installed": True, "tool_path": exe})
                    else:
                        result.update({
                            "ran": False,
                            "note": result["note"] + " — NOT installed; "
                                    "run scripts/fetch_tools.py --tools vmpstatic"})
                elif chosen["name"] == "OldRod" and ready:
                    exe = next((rdir).rglob("OldRod*.exe"), None)
                    dll = next((rdir).rglob("OldRod.dll"), None)
                    out = str(Path(path).with_suffix(".devirt.exe"))
                    if exe:
                        rc, out_t = _run_tool([str(exe), "--file", path, "--out", out], 600)
                    elif dll:
                        rc, out_t = _run_tool(["dotnet", str(dll), "--file", path, "--out", out], 600)
                    else:
                        rc, out_t = -1, "no built binary in the reference dir (build it or grab a release)"
                    result.update({"ran": True, "rc": rc, "output": out_t[-3000:], "out_file": out})
                else:
                    result["note"] += " (auto-run only implemented for vmpstatic/OldRod; run the command yourself)"
            result["next_actions"] = [
                {"tool": "anti_bypass", "args": {"path": path}},
                {"tool": "unpack_run", "args": {"path": path}},
                {"tool": "db_open", "args": {"path": path}},
            ]
            ctx.audit("devirt_auto", {"path": path, "tool": chosen["name"]}, None, "OK", "safe")
            return result
        except Exception as exc:
            return {"ok": False, "error": {"code": "INTERNAL", "message": str(exc), "retryable": True}}
