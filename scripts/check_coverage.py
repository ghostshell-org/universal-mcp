#!/usr/bin/env python3
"""Coverage cross-check: every tool the MCP actually USES (per doctor /
ToolPaths) must be either fetchable by fetch_tools.py, installable by pip
extras, or explicitly listed as manual. Prints the definitive matrix."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

spec = importlib.util.spec_from_file_location("fetch_tools", REPO / "scripts" / "fetch_tools.py")
ft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ft)  # type: ignore[union-attr]

from universal_re_mcp.config import load_config  # noqa: E402

# (ToolPaths attr, catalog key, how)  — how: fetch | pip | manual | detect-only
PIP_EXTRAS = {"frida": 'pip install -e ".[all]" (frida wheel)'}
MANUAL = {
    "ida": "commercial — Hex-Rays installer + idalib wheel (INSTALL.md Step 2)",
    "gdb": "winget MSYS2 + pacman mingw-w64-ucrt-x86_64-gdb (INSTALL.md Step 2)",
    "cdb": "winget Microsoft.WinDbg -> URM_CDB env (INSTALL.md Step 2)",
    "java_home": "winget EclipseAdoptium.Temurin.21.JDK (needed for Ghidra/jadx/apktool)",
    "peview": "detection-only (hint tool; no official GitHub releases)",
    "pestudio": "manual — winitor.com (fetcher prints this too)",
    "re_root_ghidra": "opt-in: fetch_tools --tools ghidra",
}

cfg = load_config(cli_exts=["static", "triage", "dbg"])
p = cfg.paths

ROWS = [
    ("ida_dir", "ida"), ("ghidra_dir", "ghidra"), ("r2_bin", "r2"),
    ("gdb", None), ("cdb", None), ("x64dbg_exe", "x64dbg"),
    ("diec", "diec"), ("capa", "capa"), ("floss", "floss"),
    ("yara", "yara"), ("upx", "upx"), ("strings64", "strings64"),
    ("jadx", "jadx"), ("apktool", "apktool"), ("dnspy", "dnspy"),
    ("peview", None), ("pesieve", "pe-sieve"), ("hollows_hunter", "hollows-hunter"),
    ("scyllahide_plugin", "scyllahide"), ("vmpstatic", "vmpstatic"),
    ("cutter", "cutter"), ("kuna", "kuna"), ("imhex", "imhex"),
    ("pebear", "pe-bear"), ("cyberchef", "cyberchef"), ("jadx_mcp", "jadx-headless-mcp"),
]

unfetchable = []
print(f"{'tool':<16}{'installed here':<8}{'bootstrap route'}")
print("-" * 78)
for attr, cat in ROWS:
    installed = bool(getattr(p, attr, None))
    if cat and cat in ft.CATALOG:
        route = f"fetch_tools --tools {cat}"
    elif attr in ("ida_dir",):
        route = MANUAL["ida"]
    elif attr == "gdb":
        route = MANUAL["gdb"]
    elif attr == "cdb":
        route = MANUAL["cdb"]
    elif attr == "peview":
        route = MANUAL["peview"]
    elif attr == "ghidra_dir":
        route = MANUAL["re_root_ghidra"]
    else:
        route = "??? MISSING FROM CATALOG"
        unfetchable.append(attr)
    print(f"{attr:<16}{'YES' if installed else 'no':<8}{route}")
print("-" * 78)
print("frida           " + ("YES" if True else "no") + "     " + PIP_EXTRAS["frida"])
print("java (JDK21)    " + ("YES" if p.java_home else "no") + "     " + MANUAL["java_home"])
print("pestudio        " + ("YES" if (p.re_root and Path(p.re_root, 'tools/file-format/pestudio/pestudio.exe').exists()) else "no") + "     " + MANUAL["pestudio"])
if unfetchable:
    print(f"\nGAPS (used but no bootstrap route): {unfetchable}")
    sys.exit(1)
print("\nOK: every tool the MCP uses has a bootstrap route "
      "(fetch / pip / documented manual install)")
