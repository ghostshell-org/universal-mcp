"""Long-tail RE toolchain tools: triage, capa, FLOSS, YARA-X, UPX, strings,
Android (jadx), .NET detection. All local, no extra MCP servers required."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import error


def _run(cmd: list[str], timeout: float = 120, cwd: str | None = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", cwd=cwd,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return -1, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -2, f"timeout after {timeout}s: {' '.join(cmd[:2])}"
    except Exception as exc:
        return -3, f"{type(exc).__name__}: {exc}"


def _hashes(path: str) -> dict[str, str]:
    h = {"sha256": hashlib.sha256(), "sha1": hashlib.sha1(), "md5": hashlib.md5()}
    with open(path, "rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            for x in h.values():
                x.update(b)
    return {k: v.hexdigest() for k, v in h.items()}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in freq if c), 3)


def _pe_facts(path: str) -> dict[str, Any]:
    try:
        import pefile
    except Exception:
        return {"note": "pefile not installed"}
    try:
        pe = pefile.PE(path, fast_load=True)
    except Exception as exc:
        return {"note": f"not a PE or unreadable: {exc}"}
    machines = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64", 0x1c0: "arm"}
    facts: dict[str, Any] = {
        "machine": machines.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "subsystem": pe.OPTIONAL_HEADER.Subsystem if hasattr(pe, "OPTIONAL_HEADER") else None,
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint) if hasattr(pe, "OPTIONAL_HEADER") else None,
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase) if hasattr(pe, "OPTIONAL_HEADER") else None,
        "sections": [],
        "is_dotnet": False,
    }
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("latin-1", "replace")
        data = sec.get_data()
        facts["sections"].append({
            "name": name,
            "vaddr": hex(sec.VirtualAddress),
            "vsize": sec.Misc_VirtualSize,
            "raw_size": sec.SizeOfRawData,
            "entropy": _entropy(data[:1 << 20]),
            "executable": bool(sec.Characteristics & 0x20000000),
            "writable": bool(sec.Characteristics & 0x80000000),
        })
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
        facts["is_dotnet"] = bool(getattr(pe, "NET_DIRECTORY_ENTRY", None))
    except Exception:
        pass
    try:
        facts["import_dlls"] = []
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            facts["import_dlls"].append(entry.dll.decode("latin-1", "replace"))
    except Exception:
        pass
    try:
        pe.close()
    except Exception:
        pass
    return facts


def _elf_facts(path: str) -> dict[str, Any]:
    try:
        from elftools.elf.elffile import ELFFile
    except Exception:
        return {"note": "pyelftools not installed"}
    try:
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            return {
                "class": elf.elfclass,
                "machine": elf.get_machine_arch(),
                "type": elf.header.e_type,
                "entry": hex(elf.header.e_entry),
                "sections": [s.name for s in elf.iter_sections()][:40],
            }
    except Exception as exc:
        return {"note": f"not an ELF: {exc}"}


def register(mcp: FastMCP, ctx: AppContext) -> None:
    p = ctx.cfg.paths

    @mcp.tool(name="triage_file",
              description="First call for any unknown binary: hashes, format sniff, PE/ELF facts, "
                          "section entropy, packer hints (DIE), .NET detection, and a recommended next step. "
                          "Example: triage_file(path='C:/samples/unknown.exe')")
    def triage_file(path: str, run_die: bool = True) -> dict[str, Any]:
        if not Path(path).exists():
            return fail("NOT_FOUND", f"file not found: {path}", "pass an absolute path")
        try:
            from ..eal.selector import sniff
            out: dict[str, Any] = {"ok": True, "path": str(Path(path).resolve()),
                                   "size": Path(path).stat().st_size,
                                   "hashes": _hashes(path), "file": sniff(path)}
            kind = out["file"].get("kind")
            if kind == "pe":
                out["pe"] = _pe_facts(path)
                if out["pe"].get("is_dotnet"):
                    out["dotnet"] = {"detected": True,
                                     "suggested_tool": p.dnspy or "dnSpyEx",
                                     "note": "use dnSpy for .NET; IDA/Ghidra see only the native stub"}
            elif kind == "elf":
                out["elf"] = _elf_facts(path)
            packed = []
            if p.diec and run_die:
                rc, txt = _run([p.diec, "-j", "-e", "-i", path], timeout=60)
                try:
                    die = json.loads(txt) if txt.strip().startswith(("{", "[")) else txt
                except Exception:
                    die = txt
                out["die"] = die
                blob = json.dumps(die).lower() if not isinstance(die, str) else die.lower()
                for hint in ("upx", "packed", "protector", "themida", "vmprotect", "aspack", "mpress", "enigma"):
                    if hint in blob:
                        packed.append(hint)
            out["packer_hints"] = sorted(set(packed))
            rec = "db_open(engine=auto)"
            if out["packer_hints"]:
                rec = ("capa_analyze/floss_strings still work statically; for unpacking use "
                       "upx_unpack (if UPX) or debug with ext=dbg and dump at OEP")
            elif out.get("dotnet"):
                rec = "open with dnSpy (GUI) for .NET; use db_open only for the native stub"
            out["recommended_next"] = rec
            out["next_actions"] = [{"tool": "db_open", "args": {"path": path}},
                                   {"tool": "strings_extract", "args": {"path": path}}]
            ctx.audit("triage_file", {"path": path}, None, "OK", "safe")
            return out
        except Exception as exc:
            return error("triage_file", exc)

    @mcp.tool(name="capa_analyze",
              description="Run Mandiant capa to identify capabilities (ATT&CK/MBC mapped) of a PE/ELF. "
                          "Slow on big binaries; returns rule names + counts. Example: capa_analyze(path=...)")
    def capa_analyze(path: str, timeout_s: int = 300, verbose: bool = False) -> dict[str, Any]:
        if not p.capa:
            return fail("TOOL_MISSING", "capa.exe not found", "set paths.capa in universal-re-mcp.json")
        if not Path(path).exists():
            return fail("NOT_FOUND", f"file not found: {path}")
        rc, txt = _run([p.capa, "-j", path], timeout=timeout_s)
        if rc != 0:
            return fail("INTERNAL", f"capa failed (rc={rc}): {txt[:800]}", retryable=True)
        try:
            data = json.loads(txt)
        except Exception:
            return {"ok": True, "raw": txt[:4000], "note": "capa output was not JSON"}
        rules = data.get("rules") or {}
        names = sorted(rules.keys())
        return {"ok": True, "path": path, "rule_count": len(names), "rules": names[:200],
                "truncated": len(names) > 200,
                "meta": data.get("meta", {}),
                "next_actions": [{"tool": "floss_strings", "args": {"path": path}},
                                 {"tool": "db_open", "args": {"path": path}}]}

    @mcp.tool(name="floss_strings",
              description="Run FLOSS to extract obfuscated/stack/decoded strings from a PE. "
                          "Use after triage_file when static_strings looks empty. Example: floss_strings(path=...)")
    def floss_strings(path: str, timeout_s: int = 300, limit: int = 200) -> dict[str, Any]:
        if not p.floss:
            return fail("TOOL_MISSING", "floss.exe not found", "set paths.floss in universal-re-mcp.json")
        rc, txt = _run([p.floss, "-j", path], timeout=timeout_s)
        if rc != 0:
            return fail("INTERNAL", f"floss failed (rc={rc}): {txt[:800]}", retryable=True)
        try:
            data = json.loads(txt)
        except Exception:
            return {"ok": True, "raw": txt[:4000]}
        out: dict[str, Any] = {"ok": True, "path": path}
        strings = data.get("strings") or {}
        for kind, vals in strings.items():
            items = []
            for v in (vals or []):
                s = v.get("string") if isinstance(v, dict) else v
                if s:
                    items.append(s)
            out[kind] = items[:limit]
            out[f"{kind}_total"] = len(items)
        return out

    @mcp.tool(name="yara_scan",
              description="Scan a file with YARA-X rules. rules_path is a .yar/.yara file or directory. "
                          "Example: yara_scan(path=..., rules_path='C:/rules/malware.yar')")
    def yara_scan(path: str, rules_path: str, timeout_s: int = 120) -> dict[str, Any]:
        if not p.yara:
            return fail("TOOL_MISSING", "yr.exe (YARA-X) not found", "install yara-x or set paths.yara")
        rc, txt = _run([p.yara, "scan", rules_path, path], timeout=timeout_s)
        if rc not in (0, 1):
            return fail("INTERNAL", f"yara scan failed (rc={rc}): {txt[:800]}")
        matches = [ln for ln in txt.splitlines() if ln.strip()]
        return {"ok": True, "path": path, "rules_path": rules_path,
                "matches": matches[:200], "returned": len(matches), "raw_tail": txt[-2000:]}

    @mcp.tool(name="strings_extract",
              description="Extract printable strings with Sysinternals strings64 (fallback: pure Python). "
                          "Example: strings_extract(path=..., min_length=6, limit=300)")
    def strings_extract(path: str, min_length: int = 6, limit: int = 300,
                        unicode: bool = True) -> dict[str, Any]:
        if p.strings64:
            args = [p.strings64, "-n", str(min_length)]
            if unicode:
                args.append("-u")
            args.append(path)
            rc, txt = _run(args, timeout=120)
            lines = [ln for ln in txt.splitlines() if ln.strip()]
        else:
            import re
            data = Path(path).read_bytes()
            lines = [m.group().decode("latin-1") for m in
                     re.finditer(rb"[\x20-\x7e]{%d,}" % max(4, min_length), data)]
        return {"ok": True, "path": path, "total": len(lines), "strings": lines[:limit],
                "truncated": len(lines) > limit}

    @mcp.tool(name="upx_unpack",
              description="Unpack a UPX-packed binary. dry_run=true by default. "
                          "Writing the unpacked file requires --unsafe and confirm=true. "
                          "Example: upx_unpack(path=..., dry_run=false, confirm=true)")
    def upx_unpack(path: str, out_path: str | None = None, dry_run: bool = True,
                   confirm: bool = False) -> dict[str, Any]:
        if not p.upx:
            return fail("TOOL_MISSING", "upx.exe not found", "install UPX or set paths.upx")
        out = out_path or str(Path(path).with_suffix(Path(path).suffix + ".unpacked"))
        if dry_run:
            return {"ok": True, "dry_run": True, "would_run": [p.upx, "-d", path, "-o", out],
                    "next_actions": [{"tool": "upx_unpack",
                                      "args": {"path": path, "out_path": out,
                                               "dry_run": False, "confirm": True}}]}
        try:
            ctx.require_unsafe("UPX unpack writes a new file")
        except Exception as exc:
            return error("upx_unpack", exc)
        if not confirm:
            return fail("SAFETY_BLOCKED", "unpacking requires confirm=true", "review the dry run first")
        rc, txt = _run([p.upx, "-d", path, "-o", out], timeout=300)
        ctx.audit("upx_unpack", {"path": path, "out": out}, None, "OK" if rc == 0 else "ERROR",
                  "mutate-target")
        return {"ok": rc == 0, "output_path": out, "rc": rc, "output": txt[-2000:]}

    @mcp.tool(name="android_decompile",
              description="Decompile an APK/AAB/DEX to Java sources with jadx. Requires --unsafe "
                          "(writes an output directory). Example: android_decompile(path='app.apk', out_dir='app_src')")
    def android_decompile(path: str, out_dir: str | None = None, timeout_s: int = 600) -> dict[str, Any]:
        if not p.jadx:
            return fail("TOOL_MISSING", "jadx.bat not found", "install jadx or set paths.jadx")
        try:
            ctx.require_unsafe("jadx writes a full source tree to disk")
        except Exception as exc:
            return error("android_decompile", exc)
        out = out_dir or str(Path(path).with_suffix("")) + "_jadx"
        rc, txt = _run([p.jadx, "-d", out, path], timeout=timeout_s,
                       cwd=str(Path(p.jadx).parent))
        ctx.audit("android_decompile", {"path": path, "out": out}, None,
                  "OK" if rc == 0 else "ERROR", "mutate-target")
        return {"ok": rc == 0, "out_dir": out, "rc": rc, "tail": txt[-3000:],
                "next_actions": [{"tool": "strings_extract", "args": {"path": path}}]}
