#!/usr/bin/env python3
"""fetch_references.py — clone the curated RE/devirtualization reference
repos into ./references on demand (shallow).

These are third-party open-source projects the MCP orchestrates for
devirtualization/unpacking workflows (devirt_auto points at them). They are
NOT bundled with the server; agents clone only what they need.

Usage:
    python scripts/fetch_references.py                     # core devirt set
    python scripts/fetch_references.py --all               # everything
    python scripts/fetch_references.py --only NoVmp,OldRod
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

REFS = Path(__file__).resolve().parents[1] / "references"

# name -> (url, group)
CATALOG = {
    # devirtualization / unpacking
    "NoVmp":                    ("https://github.com/can1357/NoVmp", "core"),
    "VTIL-Core":                ("https://github.com/vtil-project/VTIL-Core", "core"),
    "vmpdump":                  ("https://github.com/0xnobody/vmpdump", "core"),
    "vmprotect-dumper":         ("https://github.com/nelj14/vmprotect-dumper", "core"),
    "VMProtect-devirtualization": ("https://github.com/JonathanSalwan/VMProtect-devirtualization", "core"),
    "themida-unmutate":         ("https://github.com/ergrelet/themida-unmutate", "core"),
    "themida-devirt":           ("https://github.com/back-engineering/themida-devirt", "core"),
    "OldRod":                   ("https://github.com/Washi1337/OldRod", "core"),
    "unlicense":                ("https://github.com/ergrelet/unlicense", "core"),
    "dotnet-deobfuscator-list": ("https://github.com/NotPrab/.NET-Deobfuscator", "core"),
    # anti-analysis validation
    "al-khaser":                ("https://github.com/LordNoteworthy/al-khaser", "core"),
    "pafish":                   ("https://github.com/a0rtega/pafish", "core"),
    # dump / import reconstruction
    "Scylla":                   ("https://github.com/NtQuery/Scylla", "core"),
    "scyllahide":               ("https://github.com/x64dbg/ScyllaHide", "core"),
    "pe-sieve":                 ("https://github.com/hasherezade/pe-sieve", "core"),
    # symbol / debug-info reconstruction
    "DebugInfoWorkbench":       ("https://github.com/zeroKilo/DebugInfoWorkbench", "core"),
    # tool catalog / installer
    "retoolkit":                ("https://github.com/mentebinaria/retoolkit", "extra"),
    # x64dbg automation (server talks to the plugin over ZMQ)
    "dariushoule-x64dbg-automate": ("https://github.com/dariushoule/x64dbg-automate", "extra"),
    # inspiration / adjacent MCP servers studied during design
    "LaurieWired-GhidraMCP":    ("https://github.com/LaurieWired/GhidraMCP", "extra"),
    "mrexodia-ida-pro-mcp":     ("https://github.com/mrexodia/ida-pro-mcp", "extra"),
    "ida-headless-mcp":         ("https://github.com/zboralski/ida-headless-mcp", "extra"),
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="clone every catalog entry")
    ap.add_argument("--only", default=None, help="comma list of catalog names")
    args = ap.parse_args()

    wanted = set()
    if args.all:
        wanted = set(CATALOG)
    elif args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
    else:
        wanted = {k for k, (_, g) in CATALOG.items() if g == "core"}

    REFS.mkdir(exist_ok=True)
    failed = []
    for name in sorted(wanted):
        url, _ = CATALOG[name]
        dest = REFS / name
        if dest.exists():
            print(f"[{name}] already present")
            continue
        print(f"[{name}] cloning {url}")
        r = subprocess.run(["git", "clone", "--depth", "1", url, str(dest)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"[{name}] FAILED: {r.stderr.strip()[:200]}")
            failed.append(name)
    print(f"\nreferences dir: {REFS}")
    if failed:
        print(f"failed: {', '.join(failed)}")
    return 1 if failed and not wanted - set(failed) else 0


if __name__ == "__main__":
    sys.exit(main())
