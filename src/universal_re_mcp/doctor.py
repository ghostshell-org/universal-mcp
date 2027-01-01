"""env_doctor — detect already-installed RE tooling, never reinstall (R6).

Produces machine-readable JSON, a human table, and writes CAPABILITIES.md.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config, ToolPaths


def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str]:
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return -1, "not found"
    except subprocess.TimeoutExpired:
        return -2, "timeout"
    except Exception as exc:
        return -3, f"{type(exc).__name__}: {exc}"


def _first_line(text: str) -> str:
    return text.splitlines()[0].strip() if text.strip() else ""


@dataclass
class ToolStatus:
    key: str
    name: str
    category: str
    found: bool = False
    path: str | None = None
    version: str | None = None
    notes: list[str] = field(default_factory=list)
    install_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "category": self.category,
            "found": self.found,
            "path": self.path,
            "version": self.version,
            "notes": self.notes,
            "install_hint": None if self.found else self.install_hint,
        }


def _ghidra_version(ghidra_dir: str | None) -> str | None:
    if not ghidra_dir:
        return None
    props = Path(ghidra_dir) / "Ghidra" / "application.properties"
    if props.exists():
        m = re.search(r"application\.version=([^\r\n]+)", props.read_text(encoding="utf-8", errors="replace"))
        if m:
            return m.group(1).strip()
    return None


def _pe_file_version(path: str | None) -> str | None:
    if not path or not Path(path).exists():
        return None
    try:
        import pefile  # lazy / optional
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                if getattr(entry, "Key", b"") == b"ProductVersion":
                    raw = entry.StringTable.entries[0].entries
                    return raw.get(b"ProductVersion", b"").decode("utf-8", "replace").strip("\x00")
    except Exception:
        return None
    return None


def _port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_json(url: str, timeout: float = 1.2) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


def probe_ghidra_bridge(port: int = 8080) -> dict[str, Any]:
    if not _port_open("127.0.0.1", port):
        return {"available": False, "port": port, "reason": "port closed"}
    data = _http_json(f"http://127.0.0.1:{port}/health")
    if data is None:
        return {"available": False, "port": port, "reason": "no JSON /health response"}
    return {"available": True, "port": port, "info": data}


def _idalib_probe(timeout: float = 60.0) -> tuple[bool, str | None, str]:
    """Check idalib importability from a SUBPROCESS: IDA's init.py calls
    signal.signal(), which only works in the main thread — an in-process
    import would fail whenever the scan runs off the main thread."""
    code = (
        "import idapro\n"
        "try:\n"
        "    print(idapro.get_library_version())\n"
        "except Exception:\n"
        "    print('idalib')\n"
    )
    try:
        p = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, timeout=timeout, errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception as exc:
        return False, None, f"idalib probe failed: {type(exc).__name__}: {exc}"
    if p.returncode == 0:
        out = (p.stdout or "").strip().splitlines()
        ver = out[-1] if out else "idalib"
        if isinstance(ver, tuple) or (ver.startswith("(") and ver.endswith(")")):
            ver = ".".join(str(x) for x in ver.strip("()").split(", "))
        return True, ver, ""
    tail = ((p.stderr or "") + (p.stdout or "")).strip().splitlines()
    msg = tail[-1][:200] if tail else f"exit {p.returncode}"
    return False, None, f"idalib import failed: {msg}"


def scan(cfg: Config) -> dict[str, Any]:
    """Run the full host scan. Runs in a background thread — keep every probe
    time-bounded and thread-safe."""
    tp: ToolPaths = cfg.paths
    tools: list[ToolStatus] = []

    # ------------------------------------------------------------- IDA
    t = ToolStatus("ida", "IDA Pro", "static", bool(tp.ida_exe), tp.ida_exe,
                   install_hint="python scripts/fetch_tools.py --tools ida "
                                "(our one-click package: silent install + patch + "
                                "license + idalib wiring; or hex-rays.com/ida-pro/)")
    idalib_ok, idalib_note = False, ""
    if tp.ida_dir:
        wheel = list((Path(tp.ida_dir) / "idalib" / "python").glob("idapro-*.whl"))
        idalib_ok, idalib_ver, idalib_note = _idalib_probe()
        if idalib_ok:
            t.version = idalib_ver or "idalib"
        if not idalib_ok and wheel:
            idalib_note += f"; install: pip install {wheel[0]} && python {Path(tp.ida_dir) / 'idalib' / 'python' / 'py-activate-idalib.py'}"
    t.notes.append("idalib OK" if idalib_ok else (idalib_note or "idalib not importable"))
    if not t.version:
        m = re.search(r"IDA (?:Professional )?([\d.]+)", tp.ida_dir or "")
        t.version = m.group(1) if m else None
    t.notes.append("headless engine=ida available" if idalib_ok else "headless unavailable; GUI bridge only")
    tools.append(t)

    # ------------------------------------------------------------ Ghidra
    gver = _ghidra_version(tp.ghidra_dir)
    t = ToolStatus("ghidra", "Ghidra", "static", bool(gver), tp.ghidra_dir, gver,
                   install_hint="https://github.com/NationalSecurityAgency/ghidra/releases")
    pyghidra_ok = False
    try:
        import pyghidra  # noqa: F401
        pyghidra_ok = True
        try:
            t.notes.append(f"pyghidra {getattr(pyghidra, '__version__', '?')}")
        except Exception:
            t.notes.append("pyghidra OK")
    except Exception as exc:
        t.notes.append(f"pyghidra missing: {exc}")
        t.install_hint = "pip install pyghidra (and set GHIDRA_INSTALL_DIR + JAVA_HOME)"
    if tp.analyze_headless:
        t.notes.append("analyzeHeadless present")
    if tp.ghidra_dir:
        ext = list((Path(tp.ghidra_dir) / "Extensions" / "Ghidra").glob("*GhidraMCP*"))
        if ext:
            t.notes.append(f"GhidraMCP extension: {ext[0].name}")
    bridge = probe_ghidra_bridge()
    t.notes.append(f"GUI bridge :8080 {'UP' if bridge.get('available') else 'down'}")
    tools.append(t)

    # ------------------------------------------------------------- radare2
    t = ToolStatus("r2", "radare2", "static", bool(tp.r2_bin), tp.r2_bin,
                   install_hint="install radare2 6.x or set URM_R2")
    if tp.r2_bin:
        rc, out = _run([tp.r2_bin, "-v"], timeout=4)
        t.version = _first_line(out) or None
    tools.append(t)

    # ------------------------------------------------------------- GDB
    t = ToolStatus("gdb", "GDB", "debugger", bool(tp.gdb), tp.gdb,
                   install_hint="apt install gdb / pacman -S gdb / mingw-w64-gdb")
    if tp.gdb:
        rc, out = _run([tp.gdb, "--version"], timeout=4)
        t.version = _first_line(out) or None
    t.notes.append(f"gdbserver: {tp.gdbserver or 'missing'}")
    tools.append(t)

    # -------------------------------------------------- Frida / Kestrel
    # Kestrel (ghostshell-org) is the preferred engine: hardened, rebranded
    # Frida fork, API-identical — stealthier against anti-instrumentation.
    t = ToolStatus("frida", "Frida / Kestrel (instrumentation)", "instrumentation",
                   False, None,
                   install_hint="python scripts/fetch_tools.py --tools kestrel "
                                "(hardened fork; or pip install frida frida-tools)")
    try:
        from .dal.instr import load_instrumentation
        mod, engine = load_instrumentation()
        t.found = True
        t.version = f"{engine} {getattr(mod, '__version__', '?')}"
        t.path = getattr(mod, "__file__", None)
        t.notes.append(f"engine: {engine}"
                       + (" (hardened frida fork — stealth hooks available)"
                          if engine == "kestrel" else " (stock frida; kestrel recommended: "
                          "fetch_tools.py --tools kestrel)"))
    except Exception:
        pass
    tools.append(t)

    # ------------------------------------------------------------- x64dbg
    plugins64 = Path(tp.x64dbg_dir) / "release" / "x64" / "plugins" if tp.x64dbg_dir else None
    auto_plugin = None
    if plugins64 and plugins64.exists():
        cands = [p for p in plugins64.rglob("*") if p.is_file() and
                 ("automate" in p.name.lower() or "xauto" in p.name.lower())]
        auto_plugin = str(cands[0]) if cands else None
    pyclient_ok = False
    try:
        import x64dbg_automate  # noqa: F401
        pyclient_ok = True
    except Exception:
        pass
    t = ToolStatus("x64dbg", "x64dbg", "debugger", bool(tp.x64dbg_exe), tp.x64dbg_exe,
                   install_hint="https://github.com/x64dbg/x64dbg/releases")
    t.notes.append(f"automate plugin: {auto_plugin or 'MISSING'}")
    t.notes.append(f"pyclient: {'OK' if pyclient_ok else 'MISSING (pip install x64dbg-automate)'}")
    t.notes.append("backend via ZMQ/MessagePack (x64dbg-automate)")
    tools.append(t)

    # ------------------------------------------------------------- CDB/kd
    t = ToolStatus("windbg", "WinDbg / CDB", "debugger", bool(tp.cdb or tp.kd), tp.cdb or tp.kd,
                   install_hint="winget install Microsoft.WinDbg, or install Windows SDK Debugging Tools")
    if tp.cdb:
        rc, out = _run([tp.cdb, "-version"], timeout=4)
        t.version = _first_line(out) or None
        if rc != 0:
            t.notes.append("cdb present; -version returned non-zero")
    t.notes.append(f"kd: {tp.kd or 'missing'}")
    tools.append(t)

    # ------------------------------------------------------------- ida-native bridge
    bridge_up = _port_open("127.0.0.1", 13370, timeout=0.5)
    t = ToolStatus("ida-native", "IDA GUI debugger bridge", "debugger", bridge_up,
                   install_hint="IDA Pro running with universal_bridge plugin installed")
    assist = Path(os.environ.get("APPDATA", "")) / "Hex-Rays" / "IDA Pro" / "plugins" / "assist" / "bin" / "assist.exe"
    if assist.exists():
        t.notes.append(f"IDA Assist installed: {assist}")
    t.notes.append("bridge :13370 " + ("UP" if bridge_up else "down (install plugin + open IDA)"))
    tools.append(t)

    # ------------------------------------------------------------- toolchain
    def add(key: str, name: str, path: str | None, args: list[str], category: str = "toolchain", hint: str | None = None):
        st = ToolStatus(key, name, category, bool(path), path, install_hint=hint)
        if path:
            if args:
                rc, out = _run([path] + args, timeout=5)
                st.version = _first_line(out) or None
        tools.append(st)

    add("diec", "Detect It Easy", tp.diec, ["--version"], hint="https://github.com/horsicq/Detect-It-Easy")
    add("capa", "capa", tp.capa, ["--version"], hint="https://github.com/mandiant/capa")
    add("floss", "FLOSS", tp.floss, ["--version"], hint="https://github.com/mandiant/flare-floss")
    add("yara", "YARA-X", tp.yara, ["--version"], hint="https://github.com/VirusTotal/yara-x")
    add("upx", "UPX", tp.upx, ["--version"], hint="https://upx.github.io/")
    add("strings64", "Sysinternals strings", tp.strings64, [], hint="Sysinternals")
    add("jadx", "jadx", tp.jadx, ["--version"], hint="https://github.com/skylot/jadx")
    add("apktool", "apktool", tp.apktool, ["--version"], hint="https://apktool.org/")
    add("dnspy", "dnSpyEx", tp.dnspy, [], hint="https://github.com/dnSpyEx/dnSpy")
    add("peview", "PeView", tp.peview, [], hint="local")

    # extra toolchain (path detection only; no version subprocesses — the
    # doctor must stay fast). All downloadable via scripts/fetch_tools.py.
    def add_path(key: str, name: str, path: str | None, category: str,
                 hint: str | None = None):
        tools.append(ToolStatus(key, name, category, bool(path), path,
                                install_hint=hint or
                                "python scripts/fetch_tools.py --tools " + key))

    def manual_path(*parts: str) -> str | None:
        if not tp.re_root:
            return None
        p = Path(tp.re_root).joinpath(*parts)
        return str(p) if p.exists() else None

    add_path("vmpstatic", "VMPStatic (static VMProtect unpacker)", tp.vmpstatic,
             "anti-analysis")
    add_path("cutter", "Cutter (rizin GUI)", tp.cutter, "static")
    add_path("kuna", "kuna (agent-first Ghidra-decompiler port)", tp.kuna, "static")
    add_path("imhex", "ImHex (hex editor)", tp.imhex, "toolchain")
    add_path("pe-bear", "PE-bear", tp.pebear, "file-format")
    add_path("cyberchef", "CyberChef (offline web app)", tp.cyberchef, "toolchain")
    add_path("jadx-headless-mcp", "jadx-headless-mcp jar", tp.jadx_mcp, "android")
    add_path("pestudio", "pestudio",
             manual_path("tools", "file-format", "pestudio", "pestudio.exe"),
             "file-format", hint="python scripts/fetch_tools.py --tools pestudio "
                                 "(direct from winitor.com)")
    add_path("resource-hacker", "Resource Hacker",
             manual_path("tools", "file-format", "resource-hacker", "ResourceHacker.exe"),
             "toolchain", hint="python scripts/fetch_tools.py --tools resource-hacker "
                               "(direct from angusj.com)")

    # anti-analysis / unpacking
    t = ToolStatus("scyllahide", "ScyllaHide (anti-anti-debug)", "anti-analysis",
                   bool(tp.scyllahide_plugin), tp.scyllahide_plugin,
                   install_hint="https://github.com/x64dbg/ScyllaHide/releases -> copy into x64dbg plugins")
    t.notes.append(f"ini: {tp.scyllahide_ini or 'missing'}")
    t.notes.append("auto-hooks PEB/NtQueryInformationProcess/NtClose/... in x64dbg")
    tools.append(t)
    add("pe-sieve", "PE-sieve (dump/unpack)", tp.pesieve, [], category="anti-analysis",
        hint="https://github.com/hasherezade/pe-sieve/releases")
    add("hollows-hunter", "hollows_hunter (hidden module dumper)", tp.hollows_hunter, [],
        category="anti-analysis", hint="https://github.com/hasherezade/hollows_hunter/releases")
    add("diworkbench", "DebugInfo Workbench (PDB/DWARF reconstruction)",
        str(Path(tp.re_root) / "universal-re-mcp" / "references" / "DebugInfoWorkbench"
            if tp.re_root else "") or None, [], category="symbols",
        hint="git clone https://github.com/zeroKilo/DebugInfoWorkbench into references/")
    add("retoolkit", "retoolkit (RE tool catalog/installer)",
        str(Path(tp.re_root) / "tools" / "retoolkit" if tp.re_root else "") or None, [],
        category="toolchain", hint="https://github.com/mentebinaria/retoolkit/releases")

    # ------------------------------------------------------------- devirt engines
    for key, mod, name in (("unicorn","unicorn","Unicorn (emulation)"),
                            ("miasm","miasm","Miasm (symbolic)"),
                            ("angr","angr","angr (symbolic)"),
                            ("triton","triton","Triton (DSE)")):
        t = ToolStatus(key, name, "devirt", False,
                       install_hint=f"pip install {mod}")
        try:
            __import__(mod)
            t.found = True
        except Exception:
            pass
        tools.append(t)

    # ------------------------------------------------------------- runtimes
    t = ToolStatus("python", "Python", "runtime", True, sys.executable, sys.version.split()[0])
    t.notes.append(f"uv: {shutil.which('uv') or 'missing'}")
    t.notes.append(f"node: {shutil.which('node') or 'missing'}")
    tools.append(t)

    # ------------------------------------------------------------- ranking
    engines: dict[str, dict[str, Any]] = {}
    by_key = {x.key: x for x in tools}
    if by_key["ida"].found and idalib_ok:
        engines["ida"] = {"available": True, "rank": 1, "why": "Hex-Rays decompiler + FLIRT + types"}
    else:
        engines["ida"] = {"available": False, "rank": 99, "why": "idalib not importable"}
    if by_key["ghidra"].found and pyghidra_ok:
        engines["ghidra"] = {"available": True, "rank": 2, "why": "free decompiler, wide arch support"}
    else:
        engines["ghidra"] = {"available": False, "rank": 99, "why": "pyghidra/Ghidra unavailable"}
    engines["r2"] = {"available": by_key["r2"].found, "rank": 3, "why": "fast triage, wide loaders"}

    backends: dict[str, dict[str, Any]] = {
        "gdb": {"available": by_key["gdb"].found, "notes": "GDB/MI local + gdbserver remote"},
        "x64dbg": {"available": bool(tp.x64dbg_exe and auto_plugin and pyclient_ok), "notes": "automate plugin + pyclient required"},
        "windbg": {"available": bool(tp.cdb), "notes": "cdb/kd subprocess"},
        "frida": {"available": by_key["frida"].found, "notes": "dynamic instrumentation"},
        "ida-native": {"available": bridge_up, "notes": "needs IDA GUI + universal_bridge plugin :13370"},
    }

    report = {
        "ok": True,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "host": {"platform": sys.platform, "python": sys.version.split()[0]},
        "tools": [x.to_dict() for x in tools],
        "engines": engines,
        "debuggers": backends,
        "ghidra_bridge": bridge,
    }
    return report


def write_capabilities_md(report: dict[str, Any], path: Path) -> Path:
    lines: list[str] = []
    lines.append("# CAPABILITIES — live host scan\n")
    lines.append(f"Generated: `{report['generated_at']}` · host `{report['host']['platform']}` · Python {report['host']['python']}\n")
    lines.append("This file is generated by `env_doctor`; do not hand-edit.\n")

    lines.append("## Static analysis engines\n")
    lines.append("| engine | usable | rank | why |\n|---|---|---|---|")
    for k, v in report["engines"].items():
        lines.append(f"| `{k}` | {'YES' if v['available'] else 'no'} | {v['rank']} | {v['why']} |")
    lines.append("")

    lines.append("## Debugger / instrumentation backends\n")
    lines.append("| backend | usable | notes |\n|---|---|---|")
    for k, v in report["debuggers"].items():
        lines.append(f"| `{k}` | {'YES' if v['available'] else 'no'} | {v['notes']} |")
    lines.append("")

    lines.append("## Installed tools\n")
    lines.append("| key | tool | found | version | path | notes |\n|---|---|---|---|---|---|")
    for t in report["tools"]:
        notes = "; ".join(t.get("notes") or [])[:160]
        lines.append(
            f"| `{t['key']}` | {t['name']} | {'YES' if t['found'] else 'no'} | {t.get('version') or ''} "
            f"| `{t.get('path') or ''}` | {notes} |"
        )
    lines.append("")
    missing = [t for t in report["tools"] if not t["found"] and t.get("install_hint")]
    if missing:
        lines.append("## Missing (install hints)\n")
        for t in missing:
            lines.append(f"- **{t['name']}**: {t['install_hint']}")
        lines.append("")
    lines.append("## GhidraMCP GUI bridge\n")
    b = report.get("ghidra_bridge", {})
    lines.append(f"- port 8080: {'UP' if b.get('available') else 'down'}")
    if b.get("info"):
        lines.append(f"- info: `{json.dumps(b['info'])[:300]}`")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
