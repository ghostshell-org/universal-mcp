#!/usr/bin/env python3
"""fetch_tools.py — Windows tool bootstrap for universal-re-mcp.

Agent-friendly: safe to re-run (skips anything already installed), downloads
ONLY from official GitHub release pages / vendor hosts, extracts into the
`tools/` layout the server auto-detects, and prints a machine-readable
summary at the end.

Usage:
    python scripts/fetch_tools.py                    # default toolset
    python scripts/fetch_tools.py --tools r2,upx     # subset
    python scripts/fetch_tools.py --tools ghidra     # opt-in big downloads
    python scripts/fetch_tools.py --list             # show catalog

Exit code 0 even when optional tools fail (they get a "failed" status and an
install hint); the MCP server works without them.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOOLS_ROOT = REPO_ROOT.parent / "tools"          # sibling of the repo
GH_API = "https://api.github.com/repos/{repo}/releases/latest"

# key -> catalog entry.
#   repo        GitHub <owner>/<name> for latest-release lookup
#   asset       substring(s) matched against release asset names (first hit wins)
#   dest        destination under <tools-root> (matches config.py detect_paths)
#   marker      file whose existence means "already installed"
#   flatten     move extracted payload from subdirectory to dest root
#   hint        fallback instructions when download is not possible
CATALOG: dict[str, dict] = {
    "r2": {
        "repo": "radareorg/radare2", "asset": ("w64", "windows"),
        "dest": "disassemblers/radare2", "marker": "bin/radare2.exe",
        "flatten": "radare2-*", "hint": "https://github.com/radareorg/radare2/releases",
    },
    "upx": {
        "repo": "upx/upx", "asset": ("win64.zip", "win64.x64.zip"),
        "dest": "unpacking/upx", "marker": "upx.exe",
        "flatten": "upx-*-win64", "hint": "https://upx.github.io/",
    },
    "diec": {
        "repo": "horsicq/DIE-engine", "asset": ("die_win64_portable", "die_win64_"),
        "dest": "file-format/die", "marker": "diec.exe",
        "flatten": None, "hint": "https://github.com/horsicq/DIE-engine/releases",
    },
    "capa": {
        "repo": "mandiant/capa", "asset": ("win.exe.zip", "windows.zip", "win.zip"),
        "dest": "malware-analysis/capa", "marker": "capa.exe",
        "flatten": None, "hint": "https://github.com/mandiant/capa/releases",
    },
    "floss": {
        "repo": "mandiant/flare-floss", "asset": ("windows", "win"),
        "dest": "malware-analysis/floss", "marker": "floss.exe",
        "flatten": None, "hint": "https://github.com/mandiant/flare-floss/releases",
    },
    "yara": {
        "repo": "VirusTotal/yara-x", "asset": ("yara-x-v", "x86_64-pc-windows-msvc"),
        "dest": "signatures/yara-x", "marker": "yr.exe",
        "flatten": "yara-x-v", "hint": "https://github.com/VirusTotal/yara-x/releases (or: cargo install yara-x)",
    },
    "pe-sieve": {
        "repo": "hasherezade/pe-sieve", "asset": ("pe-sieve64.exe",),
        "dest": "unpacking/pe-sieve", "marker": "pe-sieve64.exe", "raw_exe": "pe-sieve64.exe",
        "hint": "https://github.com/hasherezade/pe-sieve/releases",
    },
    "hollows-hunter": {
        "repo": "hasherezade/hollows_hunter", "asset": ("hollows_hunter64.exe",),
        "dest": "unpacking/pe-sieve", "marker": "hollows_hunter64.exe", "raw_exe": "hollows_hunter64.exe",
        "hint": "https://github.com/hasherezade/hollows_hunter/releases",
    },
    "strings64": {
        "direct": "https://live.sysinternals.com/strings64.exe",
        "dest": "sysinternals", "marker": "strings64.exe",
        "hint": "https://learn.microsoft.com/sysinternals/downloads/strings",
    },
    "x64dbg": {
        "repo": "x64dbg/x64dbg", "asset": ("snapshot",),
        "dest": "debuggers/x64dbg", "marker": "release/x64/x64dbg.exe",
        "flatten": None, "hint": "https://github.com/x64dbg/x64dbg/releases",
    },
    "scyllahide": {
        "repo": "x64dbg/ScyllaHide", "asset": (".zip",),
        "dest": "anti-analysis/scyllahide", "marker": "HookLibraryx64.dll",
        "post": "scyllahide", "hint": "https://github.com/x64dbg/ScyllaHide/releases",
    },
    "x64dbg-automate": {
        "repo": "dariushoule/x64dbg-automate", "asset": ("release64",),
        "dest": "anti-analysis/x64dbg-automate", "marker": "x64dbg-automate.dp64",
        "post": "x64dbg-automate",
        "hint": "https://github.com/dariushoule/x64dbg-automate (plugin; pair with the "
                "pip package: pip install x64dbg-automate)",
    },
    "jadx": {
        "repo": "skylot/jadx", "asset": (".zip", "-no-jre.zip"),
        "dest": "android/jadx", "marker": "bin/jadx.bat",
        "flatten": "jadx-*", "post": "jadx",
        "hint": "https://github.com/skylot/jadx/releases (needs Java)",
    },
    "ghidra": {
        "repo": "NationalSecurityAgency/ghidra", "asset": ("Ghidra_", "_PUBLIC_"),
        "dest": "disassemblers/ghidra", "marker": "ghidraRun.bat",
        "flatten": "ghidra_*", "big": True,
        "hint": "https://github.com/NationalSecurityAgency/ghidra/releases (~400 MB, needs JDK 21+)",
    },
    # --- extra local-toolchain coverage (all official GitHub releases) ---
    "cutter": {
        "repo": "rizinorg/cutter", "asset": ("Windows-x86_64.zip",),
        "dest": "disassemblers/cutter", "marker": "cutter.exe",
        "flatten": "Cutter-v", "hint": "https://github.com/rizinorg/cutter/releases",
    },
    "kuna": {
        "repo": "Noelo-Lab/kuna", "asset": ("windows-x86_64",),
        "dest": "disassemblers/kuna", "marker": "kuna.exe",
        "flatten": "kuna-v", "hint": "https://github.com/Noelo-Lab/kuna (agent-first Ghidra-decompiler port)",
    },
    "imhex": {
        "repo": "WerWolv/ImHex", "asset": ("Windows-x86_64", "Windows_x86_64"),
        "dest": "hex/imhex", "marker": "imhex.exe",
        "flatten": "imhex-", "hint": "https://github.com/WerWolv/ImHex/releases",
    },
    "pe-bear": {
        "repo": "hasherezade/PE-bear", "asset": ("qt5_x64_win", "qt6_x64_win"),
        "dest": "file-format/pe-bear", "marker": "PE-bear.exe",
        "flatten": None, "hint": "https://github.com/hasherezade/PE-bear/releases",
    },
    "cyberchef": {
        "repo": "gchq/CyberChef", "asset": (".zip",),
        "dest": "utils/cyberchef", "marker": "CyberChef.html",
        "flatten": None, "hint": "https://github.com/gchq/CyberChef/releases (offline web app)",
    },
    "dnspy": {
        "repo": "dnSpyEx/dnSpy", "asset": ("net-win64.zip",),
        "dest": "dotnet/dnspy", "marker": "dnSpy.exe",
        "flatten": None, "hint": "https://github.com/dnSpyEx/dnSpy/releases (.NET debugger/decompiler)",
    },
    "vmpstatic": {
        "repo": "notsnakesilent/VMPStatic", "asset": ("vmpstatic.exe",),
        "dest": "unpacking/vmpstatic", "marker": "vmpstatic.exe", "raw_exe": "vmpstatic.exe",
        "hint": "https://github.com/notsnakesilent/VMPStatic (static VMProtect unpacker)",
    },
    "jadx-headless-mcp": {
        "repo": "1013503897/jadx-headless-mcp", "asset": ("-all.jar",),
        "dest": "android/jadx-headless-mcp", "marker": "jadx-headless-mcp-all.jar",
        "raw_exe": "jadx-headless-mcp-all.jar",
        "hint": "https://github.com/1013503897/jadx-headless-mcp (headless jadx MCP; needs Java)",
    },
    "apktool": {
        "repo": "iBotPeaches/Apktool", "asset": (".jar",),
        "dest": "android/apktool", "marker": "apktool.jar", "raw_exe": "apktool.jar",
        "post": "apktool", "hint": "https://apktool.org/ (releases ship the jar; needs Java)",
    },
    "kestrel": {
        "repo": "ghostshell-org/kestrel", "asset": ("kestrel-windows-x64",),
        "dest": "runtimes/kestrel", "marker": "python/kestrel/__init__.py",
        "post": "kestrel",
        "hint": "https://github.com/ghostshell-org/kestrel (hardened rebranded "
                "Frida fork; preferred instrumentation engine)",
    },
    # --- NOT on GitHub, but installable via other official routes ---
    "resource-hacker": {
        "direct": "http://www.angusj.com/resourcehacker/resource_hacker.zip",
        "dest": "file-format/resource-hacker", "marker": "ResourceHacker.exe",
        "hint": "http://www.angusj.com/resourcehacker/ (freeware; stable direct zip)",
    },
    "pestudio": {
        "direct": "https://www.winitor.com/tools/pestudio/current/pestudio.zip",
        "dest": "file-format/pestudio", "marker": "pestudio.exe",
        "hint": "https://www.winitor.com/download (free tier; 'current' direct link)",
    },
    "windbg": {
        "winget": "Microsoft.WinDbg",
        "dest": "_winget", "marker": "__never__",
        "env_hint": "after install, set URM_CDB to %LOCALAPPDATA%\\Microsoft\\WindowsApps\\"
                    "Microsoft.WinDbg_*\\cdbX64.exe",
        "hint": "winget install -e --id Microsoft.WinDbg",
    },
    "jdk21": {
        "winget": "EclipseAdoptium.Temurin.21.JDK",
        "dest": "_winget", "marker": "__never__",
        "env_hint": "after install, set JAVA_HOME to the JDK dir "
                    "(C:\\Program Files\\Eclipse Adoptium\\jdk-21...)",
        "hint": "winget install -e --id EclipseAdoptium.Temurin.21.JDK",
    },
    "msys2-gdb": {
        "winget": "MSYS2.MSYS2",
        "dest": "_winget", "marker": "__never__",
        "pacman": "pacman -S --noconfirm mingw-w64-ucrt-x86_64-gdb",
        "env_hint": "after pacman, add C:\\msys64\\ucrt64\\bin to PATH (gdb.exe)",
        "hint": "winget MSYS2 + pacman mingw-w64-ucrt-x86_64-gdb",
    },
}

DEFAULT = ["r2", "upx", "diec", "capa", "floss", "pe-sieve",
           "hollows-hunter", "strings64", "x64dbg", "scyllahide",
           "x64dbg-automate"]

ALIASES = {
    "yara-x": "yara", "die": "diec", "pesieve": "pe-sieve",
    "scylla": "scyllahide", "automate": "x64dbg-automate",
    "jadx-mcp": "jadx-headless-mcp",
    "pebear": "pe-bear", "hollows": "hollows-hunter", "x64": "x64dbg",
}


def _log(msg: str) -> None:
    print(msg, flush=True)


def _http_get(url: str, timeout: float = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "universal-re-mcp-fetch"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _latest_asset(repo: str, patterns: tuple[str, ...]) -> str | None:
    url = GH_API.format(repo=repo)
    req = urllib.request.Request(url, headers={
        "User-Agent": "universal-re-mcp-fetch", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if any(p.lower() in name.lower() for p in patterns) and name.lower().endswith((".zip", ".exe")):
            # prefer exact extensions
            if any(p.lower() == name.lower() for p in patterns):
                return asset["browser_download_url"]
    # second pass: substring match (stable ordering); skip dev artifacts
    for asset in data.get("assets", []):
        name = asset.get("name", "")
        if any(x in name.lower() for x in ("capi", ".sbom", "r2blob", "arm64")):
            continue
        if any(p.lower() in name.lower() for p in patterns):
            return asset["browser_download_url"]
    return None


def _already_installed(tools_root: Path, entry: dict) -> str | None:
    dest = tools_root / entry["dest"]
    marker = dest / entry["marker"]
    if marker.exists():
        return str(marker)
    # versioned filenames (CyberChef_v11*.html, *-0.9.0-all.jar, ...)
    stem = Path(entry["marker"]).stem
    if dest.is_dir():
        hits = sorted(dest.glob(stem + "*"))
        if hits:
            return str(hits[0])
    exe = Path(entry["marker"]).name
    hit = shutil.which(exe)
    return hit


def _install_zip(url: str, dest: Path, flatten: str | None) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "dl.zip"
        zpath.write_bytes(_http_get(url, timeout=600))
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(td)
        src = Path(td)
        if flatten:
            hits = [p for p in src.iterdir() if p.is_dir() and p.name.startswith(flatten.rstrip("*"))]
            if hits:
                src = hits[0]
        for item in src.iterdir():
            if item.name == "dl.zip":
                continue
            target = dest / item.name
            if target.exists():
                if target.is_dir():
                    shutil.rmtree(target, ignore_errors=True)
                else:
                    target.unlink()
            shutil.move(str(item), str(target))


def _post_scyllahide(tools_root: Path) -> str:
    """Wire ScyllaHide into the x64dbg plugins dir when x64dbg is present."""
    src = tools_root / "anti-analysis" / "scyllahide"
    plugs = tools_root / "debuggers" / "x64dbg" / "release" / "x64" / "plugins"
    # official zip layout: x64dbg/x64/plugins/*.dp64 (+ HookLibrary, ini)
    cand = src / "x64dbg" / "x64" / "plugins"
    if not cand.is_dir():
        # older layouts shipped a flat x64/ or root-level files
        cand = src / "x64" if (src / "x64").is_dir() else src
    if not plugs.parent.exists():
        return f"extracted to {src} (install into x64dbg manually: copy {cand}/* -> plugins)"
    plugs.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in cand.iterdir():
        if f.is_file():
            shutil.copy2(f, plugs / f.name)
            n += 1
    return f"installed {n} files into {plugs}"


def _post_x64dbg_automate(tools_root: Path) -> str:
    """Copy the automate plugin + its libzmq dependency into x64dbg."""
    src = tools_root / "anti-analysis" / "x64dbg-automate"
    plugs = tools_root / "debuggers" / "x64dbg" / "release" / "x64" / "plugins"
    if not plugs.parent.exists():
        return f"extracted to {src} (x64dbg not fetched — copy Release/* into its plugins dir)"
    plugs.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in src.rglob("*"):
        if f.is_file() and (f.suffix.lower() in (".dp64", ".dll")):
            shutil.copy2(f, plugs / f.name)
            n += 1
    return f"installed {n} files into {plugs}"


def _post_kestrel(tools_root: Path) -> str:
    """Install the kestrel python package (+agent/helper binaries) into the
    RUNNING interpreter's site-packages, so `import kestrel` works in the
    MCP venv. Keep the zip extract under tools/runtimes/kestrel as source of
    truth; re-running refreshes the copy."""
    import sysconfig
    src = tools_root / "runtimes" / "kestrel"
    sp = Path(sysconfig.get_paths()["purelib"])
    pkg_src = src / "python" / "kestrel"
    if not pkg_src.is_dir():
        return "python/kestrel package not found in extract"
    dst = sp / "kestrel"
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(pkg_src, dst,
                    ignore=shutil.ignore_patterns("__pycache__"))
    # agent/helper binaries: keep them beside the package so the runtime
    # resolves them, and also leave a copy in the tools tree
    bin_dst = dst / "bin"
    if bin_dst.exists():
        shutil.rmtree(bin_dst, ignore_errors=True)
    if (src / "bin").is_dir():
        shutil.copytree(src / "bin", bin_dst)
    # quick import self-check
    try:
        import subprocess
        r = subprocess.run([sys.executable, "-c",
                            "import kestrel; print(kestrel.__version__)"],
                           capture_output=True, text=True, timeout=60)
        ver = (r.stdout or "").strip() or "?"
        ok = r.returncode == 0
    except Exception:
        ver, ok = "?", False
    check = ("OK " + ver) if ok else "FAILED — see README in tools/runtimes/kestrel"
    return f"installed into {dst} (import check: {check})"


def _install_winget(key: str, entry: dict, results: dict) -> None:
    """winget-routed install (WinDbg / JDK21 / MSYS2-GDB): not on GitHub,
    but fully automatable via the official winget package repo."""
    pkg = entry["winget"]
    try:
        r = subprocess.run(["winget", "list", "--id", pkg, "-e"],
                           capture_output=True, text=True, timeout=90)
        already = pkg.lower() in (r.stdout or "").lower()
    except Exception:
        already = False
    if already:
        results[key] = {"status": "found", "note": f"winget: {pkg} already installed"}
        _log(f"[{key}] already installed (winget {pkg})")
    else:
        _log(f"[{key}] installing via winget: {pkg} ...")
        r = subprocess.run(
            ["winget", "install", "-e", "--id", pkg,
             "--accept-source-agreements", "--accept-package-agreements"],
            capture_output=True, text=True, timeout=1800)
        ok = r.returncode == 0
        results[key] = {"status": "installed" if ok else "failed",
                        "rc": r.returncode,
                        "output": ((r.stdout or "") + (r.stderr or ""))[-500:]}
        _log(f"[{key}] winget install rc={r.returncode}")
    note = entry.get("env_hint") or ""
    if entry.get("pacman") and results[key]["status"] == "installed":
        # msys2: install the gdb package inside the fresh MSYS2 shell
        try:
            subprocess.run([r"C:\msys64\usr\bin\bash.exe", "-lc", entry["pacman"]],
                           capture_output=True, text=True, timeout=900)
            note += " | ran: " + entry["pacman"]
        except Exception as exc:
            note += f" | run manually: {entry['pacman']} ({exc})"
    if note:
        results[key]["note"] = note
        _log(f"[{key}] NEXT: {note}")


def _run_post(key: str, entry: dict, tools_root: Path, results: dict) -> None:
    """Idempotent post-install wiring steps."""
    try:
        if entry.get("post") == "scyllahide":
            note = _post_scyllahide(tools_root)
            results[key]["note"] = note
            _log(f"[{key}] {note}")
        elif entry.get("post") == "x64dbg-automate":
            note = _post_x64dbg_automate(tools_root)
            results[key]["note"] = note
            _log(f"[{key}] {note}")
        elif entry.get("post") == "jadx":
            # wrapper at the category root (tools/android/jadx.bat) — the
            # layout the server's path detection expects
            bat = tools_root / "android" / "jadx.bat"
            bat.write_text('@call "%~dp0jadx\\bin\\jadx.bat" %*\r\n',
                           encoding="ascii")
            _log(f"[{key}] wrapper ready: {bat} (requires Java on PATH)")
        elif entry.get("post") == "apktool":
            bat = tools_root / "android" / "apktool.bat"
            bat.write_text('@java -jar "%~dp0apktool\\apktool.jar" %*\r\n',
                           encoding="ascii")
            _log(f"[{key}] wrapper ready: {bat} (requires Java on PATH)")
        elif entry.get("post") == "kestrel":
            note = _post_kestrel(tools_root)
            results[key]["note"] = note
            _log(f"[{key}] {note}")
    except Exception as exc:
        _log(f"[{key}] post-step failed: {exc}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", default=",".join(DEFAULT),
                    help=f"comma list from: {','.join(CATALOG)} (default: standard set)")
    ap.add_argument("--tools-root", default=str(DEFAULT_TOOLS_ROOT),
                    help="tools install root (default: <repo-parent>/tools)")
    ap.add_argument("--list", action="store_true", help="print the catalog and exit")
    args = ap.parse_args()

    if args.list:
        for k, v in CATALOG.items():
            tag = " [big]" if v.get("big") else ""
            _log(f"{k:<15} -> tools/{v['dest']}{tag}   {v.get('hint', '')}")
        return 0

    if os.name != "nt":
        _log("ERROR: this bootstrap is Windows-only (per project scope).")
        return 2

    tools_root = Path(args.tools_root).resolve()
    tools_root.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}

    for key in [k.strip() for k in args.tools.split(",") if k.strip()]:
        key = ALIASES.get(key, key)
        entry = CATALOG.get(key)
        if not entry:
            results[key] = {"status": "unknown-tool"}
            _log(f"[{key}] UNKNOWN — run with --list")
            continue
        try:
            if entry.get("winget"):
                _install_winget(key, entry, results)
                continue
            found = _already_installed(tools_root, entry)
            if found:
                results[key] = {"status": "found", "path": found}
                _log(f"[{key}] already installed: {found}")
                _run_post(key, entry, tools_root, results)  # idempotent wiring
                continue
            if entry.get("manual"):
                results[key] = {"status": "manual", "hint": entry["manual"]}
                _log(f"[{key}] MANUAL DOWNLOAD REQUIRED — {entry['manual']}")
                continue

            dest = tools_root / entry["dest"]
            if entry.get("direct"):
                dest.mkdir(parents=True, exist_ok=True)
                out = dest / Path(entry["marker"]).name
                out.write_bytes(_http_get(entry["direct"], timeout=300))
                results[key] = {"status": "installed", "path": str(out)}
                _log(f"[{key}] downloaded -> {out}")
            elif entry.get("raw_exe"):
                dest.mkdir(parents=True, exist_ok=True)
                url = _latest_asset(entry["repo"], entry["asset"])
                if not url:
                    raise RuntimeError("no matching release asset")
                out = dest / entry["raw_exe"]
                out.write_bytes(_http_get(url, timeout=300))
                results[key] = {"status": "installed", "path": str(out)}
                _log(f"[{key}] downloaded -> {out}")
            else:
                url = _latest_asset(entry["repo"], entry["asset"])
                if not url:
                    raise RuntimeError("no matching release asset")
                _log(f"[{key}] downloading {url}")
                _install_zip(url, dest, entry.get("flatten"))
                results[key] = {"status": "installed", "path": str(dest / entry['marker'])}
                _log(f"[{key}] installed -> {dest / entry['marker']}")

            if entry.get("post"):
                _run_post(key, entry, tools_root, results)
        except Exception as exc:
            results[key] = {"status": "failed", "error": str(exc), "hint": entry.get("hint")}
            _log(f"[{key}] FAILED: {exc} — hint: {entry.get('hint')}")

    # x64dbg-automate pyclient plugin wiring (pip package ships the plugin dll)
    try:
        import x64dbg_automate  # type: ignore
        pkg = Path(x64dbg_automate.__file__).parent
        plugs = tools_root / "debuggers" / "x64dbg" / "release" / "x64" / "plugins"
        dp64 = list(pkg.rglob("*.dp64")) + list(pkg.rglob("x64dbg_automate*.dp64"))
        if plugs.parent.exists() and dp64:
            for f in dp64:
                shutil.copy2(f, plugs / f.name)
            _log(f"[x64dbg-automate] plugin -> {plugs}")
    except Exception:
        pass

    ok = sum(1 for r in results.values() if r["status"] in ("found", "installed"))
    _log("")
    _log(json.dumps({"tools_root": str(tools_root), "ok": ok,
                     "total": len(results), "results": results}, indent=2))
    _log(f"\nNext: .venv\\Scripts\\python -m universal_re_mcp.server --doctor")
    return 0


if __name__ == "__main__":
    sys.exit(main())
