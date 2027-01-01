"""Configuration: ONE config file (JSON) + environment variables + CLI flags.

Precedence: CLI > environment > config file > auto-detected defaults.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

EXTENSIONS = ("static", "script", "dbg", "proxy", "triage")
PROFILES = ("full", "core", "static")


def _first_existing(candidates: list[str | None]) -> str | None:
    for c in candidates:
        if c and Path(c).exists():
            return str(Path(c))
    return None


def _which(*names: str) -> str | None:
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


@dataclass
class ToolPaths:
    """Everything the server may need, auto-detected but overridable."""

    ida_dir: str | None = None
    ida_exe: str | None = None
    idat_exe: str | None = None
    ghidra_dir: str | None = None
    analyze_headless: str | None = None
    java_home: str | None = None
    r2_bin: str | None = None
    r2_home: str | None = None
    rabin2: str | None = None
    gdb: str | None = None
    gdbserver: str | None = None
    lldb: str | None = None
    cdb: str | None = None
    kd: str | None = None
    x64dbg_dir: str | None = None
    x64dbg_exe: str | None = None
    x32dbg_exe: str | None = None
    re_root: str | None = None
    # local long-tail toolchain
    diec: str | None = None
    capa: str | None = None
    floss: str | None = None
    yara: str | None = None
    upx: str | None = None
    strings64: str | None = None
    jadx: str | None = None
    apktool: str | None = None
    dnspy: str | None = None
    peview: str | None = None
    # anti-analysis / unpacking toolchain
    pesieve: str | None = None
    hollows_hunter: str | None = None
    scyllahide_plugin: str | None = None
    scyllahide_ini: str | None = None
    vmpstatic: str | None = None
    # extra local toolchain
    cutter: str | None = None
    kuna: str | None = None
    imhex: str | None = None
    pebear: str | None = None
    cyberchef: str | None = None
    jadx_mcp: str | None = None


def detect_paths() -> ToolPaths:
    re_root_candidates = [
        os.environ.get("RE_ROOT"),
        str(Path(__file__).resolve().parents[3]),  # repo root's parent = tools/ sibling
        str(Path.home() / "Hacking" / "Reverse Engeneering"),
    ]
    re_root = _first_existing(re_root_candidates)
    tp = ToolPaths(re_root=re_root)

    # --- IDA -----------------------------------------------------------
    tp.ida_dir = _first_existing([
        os.environ.get("IDA_INSTALL_DIR"),
        r"C:\Program Files\IDA Professional 9.5",
        r"C:\Program Files\IDA Professional 9.4",
        r"C:\Program Files\IDA Pro 9.2",
        r"C:\Program Files\IDA Pro 9.1",
        r"C:\Program Files\IDA Pro 9.0",
        r"C:\Program Files\IDA Pro 8.4",
    ])
    if tp.ida_dir:
        tp.ida_exe = _first_existing([str(Path(tp.ida_dir) / "ida.exe")])
        tp.idat_exe = _first_existing([str(Path(tp.ida_dir) / "idat.exe")])

    # --- Ghidra --------------------------------------------------------
    tp.ghidra_dir = _first_existing([
        os.environ.get("GHIDRA_INSTALL_DIR"),
        (str(Path(re_root) / "tools" / "disassemblers" / "ghidra") if re_root else None),
        r"C:\ghidra",
        r"C:\Program Files\ghidra",
    ])
    if tp.ghidra_dir:
        tp.analyze_headless = _first_existing([
            str(Path(tp.ghidra_dir) / "support" / "analyzeHeadless.bat"),
            str(Path(tp.ghidra_dir) / "support" / "analyzeHeadless"),
        ])
    java_candidates = [
        os.environ.get("JAVA_HOME"),
        (str(Path(re_root) / "tools" / "runtimes" / "jdk21") if re_root else None),
        (str(Path(re_root) / "tools" / "runtimes" / "jdk25") if re_root else None),
    ]
    tp.java_home = _first_existing(java_candidates)
    if not tp.java_home:
        javac = _which("javac", "java")
        if javac:
            tp.java_home = str(Path(javac).parent.parent)

    # --- radare2 -------------------------------------------------------
    tp.r2_bin = _which("radare2", "r2") or _first_existing([
        (str(Path(re_root) / "tools" / "disassemblers" / "radare2" / "bin" / "radare2.exe") if re_root else None),
    ])
    if tp.r2_bin:
        tp.r2_home = str(Path(tp.r2_bin).parent)
        tp.rabin2 = _first_existing([str(Path(tp.r2_home) / "rabin2.exe"), _which("rabin2")])

    # --- debuggers -----------------------------------------------------
    tp.gdb = _which("gdb") or _first_existing([r"D:\Tools\mingw64\bin\gdb.exe"])
    tp.gdbserver = _which("gdbserver") or _first_existing([r"D:\Tools\mingw64\bin\gdbserver.exe"])
    tp.lldb = _which("lldb")
    tp.cdb = _which("cdb") or _first_existing([
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe",
        r"C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe",
    ])
    tp.kd = _which("kd") or _first_existing([
        r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe",
        r"C:\Program Files\Windows Kits\10\Debuggers\x64\kd.exe",
    ])
    tp.x64dbg_dir = _first_existing([
        os.environ.get("X64DBG_DIR"),
        (str(Path(re_root) / "tools" / "debuggers" / "x64dbg") if re_root else None),
        r"C:\Program Files\x64dbg",
    ])
    if tp.x64dbg_dir:
        tp.x64dbg_exe = _first_existing([str(Path(tp.x64dbg_dir) / "release" / "x64" / "x64dbg.exe")])
        tp.x32dbg_exe = _first_existing([str(Path(tp.x64dbg_dir) / "release" / "x86" / "x32dbg.exe")])

    # --- long-tail RE toolkit ------------------------------------------
    def re_tool(*parts: str) -> str | None:
        return _first_existing([str(Path(re_root).joinpath(*parts)) if re_root else None])

    tp.diec = re_tool("tools", "file-format", "die", "diec.exe")
    tp.capa = re_tool("tools", "malware-analysis", "capa", "capa.exe")
    tp.floss = re_tool("tools", "malware-analysis", "floss", "floss.exe")
    tp.yara = re_tool("tools", "signatures", "yara-x", "yr.exe")
    tp.upx = re_tool("tools", "unpacking", "upx", "upx.exe")
    tp.strings64 = re_tool("tools", "sysinternals", "strings64.exe")
    tp.jadx = re_tool("tools", "android", "jadx.bat")
    tp.apktool = re_tool("tools", "android", "apktool.bat")
    tp.dnspy = re_tool("tools", "dotnet", "dnspy", "dnSpy.exe")
    tp.peview = re_tool("tools", "file-format", "peview", "CMD", "x64", "PeView.exe")
    tp.pesieve = re_tool("tools", "unpacking", "pe-sieve", "pe-sieve64.exe")
    tp.hollows_hunter = re_tool("tools", "unpacking", "pe-sieve", "hollows_hunter64.exe")
    tp.vmpstatic = re_tool("tools", "unpacking", "vmpstatic", "vmpstatic.exe")
    tp.cutter = re_tool("tools", "disassemblers", "cutter", "cutter.exe")
    tp.kuna = re_tool("tools", "disassemblers", "kuna", "kuna.exe")
    tp.imhex = re_tool("tools", "hex", "imhex", "imhex.exe")
    tp.pebear = re_tool("tools", "file-format", "pe-bear", "PE-bear.exe")

    def re_glob(*parts: str) -> str | None:
        if not re_root:
            return None
        d = Path(re_root).joinpath(*parts[:-1])
        if not d.is_dir():
            return None
        hits = sorted(d.glob(parts[-1]))
        return str(hits[0]) if hits else None

    tp.cyberchef = re_glob("tools", "utils", "cyberchef", "CyberChef*.html")
    tp.jadx_mcp = re_glob("tools", "android", "jadx-headless-mcp", "jadx-headless-mcp-*.jar")
    tp.scyllahide_plugin = re_tool(
        "tools", "debuggers", "x64dbg", "release", "x64", "plugins",
        "ScyllaHideX64DBGPlugin.dp64")
    tp.scyllahide_ini = re_tool(
        "tools", "debuggers", "x64dbg", "release", "x64", "scylla_hide.ini")

    return tp


@dataclass
class Config:
    extensions: set[str] = field(default_factory=lambda: {"static", "triage"})
    unsafe: bool = False
    profile: str = "full"
    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8765
    artifacts_root: str = ""
    allow_exec_globs: list[str] = field(default_factory=lambda: ["*"])
    tool_timeout_s: int = 300
    decompile_cache: bool = True
    paths: ToolPaths = field(default_factory=detect_paths)
    config_file: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    @property
    def artifacts_path(self) -> Path:
        if self.artifacts_root:
            return Path(self.artifacts_root)
        # anchored to the user home so state (symbol memory, audit log) is
        # shared across IDEs/projects regardless of the server's cwd
        return Path.home() / ".universal-re-mcp" / "artifacts"

    def has_ext(self, ext: str) -> bool:
        return ext in self.extensions

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["extensions"] = sorted(self.extensions)
        return d


def _parse_exts(values: list[str] | None) -> set[str]:
    out: set[str] = set()
    for v in values or []:
        for part in str(v).replace(",", " ").split():
            part = part.lower().strip()
            if part in ("all", "*"):
                out.update(EXTENSIONS)
            elif part == "unsafe":
                out.add("unsafe")
            elif part in EXTENSIONS:
                out.add(part)
            elif part:
                raise ValueError(f"unknown extension {part!r}; known: {', '.join(EXTENSIONS)}")
    return out


def load_config(
    config_file: str | None = None,
    cli_exts: list[str] | None = None,
    unsafe: bool = False,
    transport: str | None = None,
    port: int | None = None,
    profile: str | None = None,
) -> Config:
    """Build a Config from the one config file + env + CLI overrides."""
    cfg = Config()
    path = config_file or os.environ.get("URM_CONFIG")
    if not path:
        cwd_candidate = Path.cwd() / "universal-re-mcp.json"
        if cwd_candidate.exists():
            path = str(cwd_candidate)
    data: dict[str, Any] = {}
    if path and Path(path).exists():
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            cfg.config_file = str(Path(path).resolve())
        except Exception as exc:  # never die on a malformed config
            cfg.extra["config_error"] = f"{path}: {exc}"

    # simple scalars
    if "extensions" in data:
        cfg.extensions = _parse_exts(list(data["extensions"]))
    env_ext = os.environ.get("URM_EXT")
    if env_ext:
        cfg.extensions = _parse_exts(env_ext.split(","))
    if cli_exts:
        cfg.extensions = _parse_exts(cli_exts)

    cfg.unsafe = bool(unsafe or os.environ.get("URM_UNSAFE") == "1" or data.get("unsafe", False))
    cfg.profile = profile or os.environ.get("URM_PROFILE") or data.get("profile") or "full"
    cfg.transport = transport or os.environ.get("URM_TRANSPORT") or data.get("transport") or "stdio"
    cfg.host = os.environ.get("URM_HOST") or data.get("host") or "127.0.0.1"
    cfg.port = int(port or os.environ.get("URM_PORT") or data.get("port") or 8765)
    cfg.artifacts_root = (
        os.environ.get("URM_ARTIFACTS") or data.get("artifacts_root") or cfg.artifacts_root
    )
    if "allow_exec_globs" in data:
        cfg.allow_exec_globs = list(data["allow_exec_globs"])
    if "tool_timeout_s" in data:
        cfg.tool_timeout_s = int(data["tool_timeout_s"])

    # path overrides from config file
    path_data = data.get("paths") or {}
    for k, v in path_data.items():
        if hasattr(cfg.paths, k) and v is not None:
            setattr(cfg.paths, k, str(v))
    # env overrides for the most common paths
    env_map = {
        "URM_IDA_DIR": "ida_dir",
        "GHIDRA_INSTALL_DIR": "ghidra_dir",
        "JAVA_HOME": "java_home",
        "URM_R2": "r2_bin",
        "URM_R2_HOME": "r2_home",
        "URM_GDB": "gdb",
        "URM_CDB": "cdb",
        "X64DBG_DIR": "x64dbg_dir",
    }
    for env, attr in env_map.items():
        if os.environ.get(env):
            setattr(cfg.paths, attr, os.environ[env])
    if cfg.paths.r2_home is None and cfg.paths.r2_bin:
        cfg.paths.r2_home = str(Path(cfg.paths.r2_bin).parent)
    return cfg
