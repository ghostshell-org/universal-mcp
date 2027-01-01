"""Anti-analysis & unpacking subsystem.

Two halves:
  * static: protector/packer identification + anti-debug/anti-VM indicators
    (VMProtect, Themida, CodeVirtualizer, Enigma, PELock, EXECryptor, ASProtect,
    UPX, MPRESS, .NET, ...).
  * dynamic: run-to-OEP under a hardened debugger, then dump + rebuild imports
    with PE-sieve (Frida/x64dbg/GDB), plus a Frida anti-anti-debug hook suite
    and ScyllaHide integration for x64dbg.

References cloned under references/: scyllahide, pe-sieve, al-khaser, pafish,
NoVmp (VMProtect devirtualization research), Scylla (import reconstruction).
"""

from __future__ import annotations

import math
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import error


# ---------------------------------------------------------------------------
# Knowledge bases (from al-khaser / pafish / ScyllaHide / field experience)
# ---------------------------------------------------------------------------
PROTECTORS: dict[str, dict[str, Any]] = {
    "vmprotect": {
        "sections": {".vmp0", ".vmp1", ".vmp2", "vmp0", "vmp1"},
        "strings": ["vmprotect", ".vmp"],
        "strategy": ("VMProtect: use unpack_run (section-hop OEP) + ScyllaHide, then "
                     "unpack_dump (pe-sieve /imp 3). Fully virtualized functions stay "
                     "virtualized — analyze the VM handler table in IDA (see AGENTS.md "
                     "recipe 'VMProtect'). NoVmp (references/NoVmp) can devirtualize "
                     "some VMP 2.x builds."),
        "difficulty": "hard",
    },
    "themida": {
        "sections": {".themida", ".tdbuild", "themida"},
        "strings": ["themida", "winlicense"],
        "strategy": ("Themida/WinLicense: x64dbg + ScyllaHide (VMProtect profile works "
                     "well), let the stub decrypt, break on section hop, dump with "
                     "pe-sieve /imp 3. Watch for anti-VM gates (pafish checks)."),
        "difficulty": "hard",
    },
    "codevirtualizer": {
        "sections": {".cvdata", ".cvcode"},
        "strings": ["codevirtualizer", "oreans"],
        "strategy": ("CodeVirtualizer (Oreans): same engine family as Themida. "
                     "unpack_run + ScyllaHide + pe-sieve dump."),
        "difficulty": "hard",
    },
    "enigma": {
        "sections": {".enigma1", ".enigma2"},
        "strings": ["enigma protector", "enigma"],
        "strategy": ("Enigma Protector: often x86 + heavy anti-debug. Use x64dbg with "
                     "ScyllaHide, section-hop OEP, pe-sieve dump, then fix resources."),
        "difficulty": "medium",
    },
    "pelock": {
        "sections": {".pelock", "pec1", "pec2", "pec3"},
        "strings": ["pelock"],
        "strategy": ("PELock: classic packer — ESP-trick or section-hop to OEP, dump, "
                     "rebuild IAT (pe-sieve /imp 3)."),
        "difficulty": "medium",
    },
    "execryptor": {
        "sections": {".themida", "execrypt"},
        "strings": ["execryptor", "strongbit"],
        "strategy": ("EXECryptor: aggressive anti-debug; ScyllaHide + x64dbg, trace to "
                     "OEP outside the packer section, dump with pe-sieve."),
        "difficulty": "hard",
    },
    "asprotect": {
        "sections": {".aspack", ".asdata", "asprotect"},
        "strings": ["asprotect", "aspack"],
        "strategy": ("ASProtect/ASPack: section-hop to OEP, dump, pe-sieve /imp 3. "
                     "Stolen bytes are common — compare with a clean install if available."),
        "difficulty": "medium",
    },
    "upx": {
        "sections": {"upx0", "upx1", "upx2", "upx3"},
        "strings": ["upx!", "this program cannot be run in dos"],
        "strategy": "UPX: static upx_unpack tool is fastest; fallback dump at OEP.",
        "difficulty": "easy",
    },
    "mpress": {
        "sections": {".mpress1", ".mpress2"},
        "strings": ["mpress"],
        "strategy": "MPRESS: run to OEP (section hop) and dump with pe-sieve.",
        "difficulty": "easy",
    },
    "dotnet-protected": {
        "sections": set(),
        "strings": ["#Strings", "#GUID", "mscoree.dll"],
        "strategy": ".NET: use dnSpy (paths.dnspy); for dumping run ExtremeDumper/dnSpy attach.",
        "difficulty": "varies",
    },
}

ANTI_DEBUG_IMPORTS = {
    "isdebuggerpresent": ("peb-beingdebugged", "high"),
    "checkremotedebuggerpresent": ("debugger-present", "high"),
    "ntqueryinformationprocess": ("processdebugport/object/flags", "high"),
    "ntsetinformationthread": ("threadhidefromdebugger", "high"),
    "ntqueryobject": ("debug-object enumeration", "medium"),
    "ntclose": ("invalid-handle trap", "medium"),
    "outputdebugstringa": ("outputdebugstring trap", "medium"),
    "outputdebugstringw": ("outputdebugstring trap", "medium"),
    "gettickcount": ("timing", "low"),
    "gettickcount64": ("timing", "low"),
    "queryperformancecounter": ("timing", "medium"),
    "queryperformancefrequency": ("timing", "low"),
    "ntqueryperformancecounter": ("timing", "medium"),
    "getlocaltime": ("timing", "low"),
    "getsystemtime": ("timing", "low"),
    "getsystemtimeasfiletime": ("timing", "low"),
    "findwindowa": ("debugger-window scan", "medium"),
    "findwindoww": ("debugger-window scan", "medium"),
    "getforegroundwindow": ("debugger-window scan", "low"),
    "createtoolhelp32snapshot": ("tool scan", "medium"),
    "enumprocesses": ("tool scan", "medium"),
    "ntquerysysteminformation": ("kernel-debugger info", "medium"),
    "setunhandledexceptionfilter": ("exception-based anti-debug", "medium"),
    "ntcreatethreadex": ("thread-hiding flag", "low"),
    "blockinput": ("input denial", "low"),
    "getthreadcontext": ("debug-register scan", "medium"),
    "suspendthread": ("self-tamper", "low"),
    "debugactiveprocess": ("self-debugging", "medium"),
}

ANTI_VM_STRINGS = [
    "vboxservice", "vboxtray", "vboxmouse", "vboxguest", "vboxvideo", "virtualbox",
    "vmtoolsd", "vmware", "vmmouse", "vmci", "qemu", "xen", "sandboxie", "sbiedll",
    "wine_get_version", "parallels", "prl_tools", "hyper-v", "wireshark",
    "procmon", "process monitor", "ollydbg", "x64dbg", "ida64", "windbg",
    "cheat engine", "fiddler", "httpdebugger", "jd-gui", "dnspy",
]

ANTI_VM_DEVICES = [r"\\.\vboxguest", r"\\.\vboxtray", r"\\.\vmci", r"\\.\cuckoo"]

MAC_PREFIXES = ["080027", "0005 69", "000c29", "005056", "001c14"]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c)


def _pe_sections(path: str) -> list[dict[str, Any]]:
    import pefile
    pe = pefile.PE(path, fast_load=True)
    out = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace").lower()
        out.append({
            "name": name,
            "rva": int(s.VirtualAddress),
            "vsize": int(s.Misc_VirtualSize),
            "raw_size": int(s.SizeOfRawData),
            "entropy": round(_entropy(s.get_data()[:1 << 20]), 3),
            "exec": bool(s.Characteristics & 0x20000000),
        })
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    image_base = int(pe.OPTIONAL_HEADER.ImageBase)
    tls = 0
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"]])
        d = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        tls = len(d.AddressOfCallBacks.get_data()) if d and d.AddressOfCallBacks else (1 if d else 0)
    except Exception:
        pass
    imports = 0
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            imports += len(e.imports)
    except Exception:
        pass
    pe.close()
    return {"sections": out, "ep_rva": int(ep), "image_base": image_base,
            "tls_callbacks": tls, "import_count": imports}


def detect_protector(path: str) -> dict[str, Any]:
    """Static protector/packer detection with strategy (no engine needed)."""
    try:
        info = _pe_sections(path)
    except Exception as exc:
        return {"ok": True, "path": path, "error": f"not a PE: {exc}",
                "kind": "non-pe", "confidence": "none",
                "strategy": "Use triage_file + engine_pick; non-PE targets are unpacked "
                            "with format-specific tooling (see AGENTS.md)."}
    secs = info["sections"]
    sec_names = {s["name"] for s in secs}
    ep_sec = next((s for s in secs if s["rva"] <= info["ep_rva"] < s["rva"] + max(s["vsize"], 1)), None)
    matches: dict[str, int] = {}
    for pname, sig in PROTECTORS.items():
        score = 0
        hit_secs = sec_names & {x.lower() for x in sig["sections"]}
        if hit_secs:
            score += 2
        if pname == "dotnet-protected":
            continue  # handled below
        if score:
            matches[pname] = score
    # generic heuristics
    max_entropy = max((s["entropy"] for s in secs if s["raw_size"] > 0x400), default=0)
    exec_secs = [s for s in secs if s["exec"]]
    generic_packed = bool(
        max_entropy > 7.15
        or (info["import_count"] <= 12 and Path(path).stat().st_size > 80_000)
        or (ep_sec and ep_sec["name"] not in (".text", "code", "init") and ep_sec["entropy"] > 6.5)
    )
    best = max(matches, key=matches.get) if matches else None
    if not best:
        if any(s["name"].startswith(".") is False and s["entropy"] > 7 for s in exec_secs):
            best, conf = "unknown-packer", "medium"
        elif generic_packed:
            best, conf = "generic-packed", "medium"
        else:
            best, conf = None, "none"
    else:
        conf = "high" if matches[best] >= 2 else "medium"
    try:
        import pefile
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]])
        if getattr(pe, "NET_DIRECTORY_ENTRY", None):
            best, conf = "dotnet-protected", "high"
        pe.close()
    except Exception:
        pass
    out: dict[str, Any] = {
        "ok": True, "path": str(Path(path).resolve()),
        "protector": best, "confidence": conf,
        "ep_section": ep_sec["name"] if ep_sec else None,
        "max_section_entropy": max_entropy,
        "import_count": info["import_count"],
        "tls_callbacks": info["tls_callbacks"],
        "sections": secs,
        "image_base": info["image_base"],
        "ep_rva": info["ep_rva"],
    }
    if best:
        out["difficulty"] = PROTECTORS.get(best, {}).get("difficulty")
        out["strategy"] = PROTECTORS.get(best, {}).get("strategy", "generic unpack flow")
    if info["tls_callbacks"]:
        out["notes"] = ["TLS callbacks present — first code that runs; analyze them for anti-debug."]
    return out


# ---------------------------------------------------------------------------
# Frida anti-anti-debug suite
# ---------------------------------------------------------------------------
FRIDA_BYPASS_JS = r"""
function urmExp(mod, name) {
  try { if (Module.getExportByName) return urmExp(mod, name); } catch (e) {}
  try { return Process.getModuleByName(mod).getExportByName(name); } catch (e) {}
  return Module.getGlobalExportByName(name);
}
var results = {};
function ok(name) { results[name] = results[name] || 0; results[name]++; }

// --- keep the real NtQueryInformationProcess before replacing it
var ntdll = 'ntdll.dll';
var realNtQIP = new NativeFunction(urmExp(ntdll, 'NtQueryInformationProcess'),
    'int', ['pointer', 'int', 'pointer', 'uint', 'pointer']);

// --- PEB hardening (BeingDebugged, NtGlobalFlag, ProcessHeap flags)
// NOTE: native calls deadlock on a suspended process, so this is exposed as
// globalThis.__pebPatch and invoked AFTER the target has been resumed.
globalThis.__pebPatch = function () {
  try {
    var GetCurrentProcess = new NativeFunction(urmExp('kernel32.dll', 'GetCurrentProcess'), 'pointer', []);
    var pbi = Memory.alloc(64); var retLen = Memory.alloc(4);
    realNtQIP(GetCurrentProcess(), 0 /*ProcessBasicInformation*/, pbi, 64, retLen);
    var peb = pbi.add(16).readPointer();         // PebBaseAddress (x64)
    if (peb.toUInt32() < 0x10000) peb = pbi.add(8).readPointer();
    globalThis.__peb = peb;
    peb.add(2).writeU8(0);                        // BeingDebugged = 0
    try { peb.add(0xBC).writeU32(0); } catch (e) {} // NtGlobalFlag = 0
    try {
      var heap = peb.add(0x30).readPointer();      // ProcessHeap
      heap.add(0x70).writeU32(0);                  // Flags = 0
      heap.add(0x74).writeU32(0);                  // ForceFlags = 0
    } catch (e) {}
    return 'ok';
  } catch (e) { return 'error: ' + e; }
};

// --- IsDebuggerPresent -> FALSE
try {
  Interceptor.replace(urmExp('kernel32.dll', 'IsDebuggerPresent'),
    new NativeCallback(function () { ok('IsDebuggerPresent'); return 0; }, 'int', []));
} catch (e) {}

// --- CheckRemoteDebuggerPresent -> FALSE, zero the out param
try {
  Interceptor.attach(urmExp('kernel32.dll', 'CheckRemoteDebuggerPresent'), {
    onEnter: function (a) { this.out = a[1]; },
    onLeave: function (r) { if (!this.out.isNull()) this.out.writeU32(0); r.replace(0); ok('CheckRemoteDebuggerPresent'); }
  });
} catch (e) {}

// --- NtQueryInformationProcess: hide debug port/object/flags
try {
  Interceptor.replace(urmExp(ntdll, 'NtQueryInformationProcess'),
    new NativeCallback(function (h, cls, info, len, retLen) {
      if (cls === 7 /*DebugPort*/ || cls === 30 /*DebugObjectHandle*/ || cls === 31 /*DebugFlags*/) {
        if (!info.isNull()) {
          if (cls === 31) info.writeU32(1); else info.writePointer(ptr(0));
        }
        if (!retLen.isNull()) retLen.writeU32(4);
        ok('NtQueryInformationProcess#' + cls);
        return 0;
      }
      return realNtQIP(h, cls, info, len, retLen);
    }, 'int', ['pointer', 'int', 'pointer', 'uint', 'pointer']));
} catch (e) {}

// --- NtSetInformationThread: swallow ThreadHideFromDebugger (0x11)
try {
  var realNtSIT = new NativeFunction(urmExp(ntdll, 'NtSetInformationThread'),
    'int', ['pointer', 'int', 'pointer', 'uint']);
  Interceptor.replace(urmExp(ntdll, 'NtSetInformationThread'),
    new NativeCallback(function (h, cls, info, len) {
      if (cls === 0x11) { ok('NtSetInformationThread:hide'); return 0; }
      return realNtSIT(h, cls, info, len);
    }, 'int', ['pointer', 'int', 'pointer', 'uint']));
} catch (e) {}

// --- timing: freeze GetTickCount / QueryPerformanceCounter deltas
try {
  var t0 = Date.now();
  Interceptor.attach(urmExp('kernel32.dll', 'GetTickCount'), {
    onLeave: function (r) { r.replace(t0); ok('GetTickCount'); }
  });
  Interceptor.attach(urmExp('kernel32.dll', 'GetTickCount64'), {
    onLeave: function (r) { r.replace(t0); ok('GetTickCount64'); }
  });
  var qpc0 = Memory.alloc(8); qpc0.writeS64(0);
  Interceptor.attach(urmExp('kernel32.dll', 'QueryPerformanceCounter'), {
    onEnter: function (a) { this.out = a[0]; },
    onLeave: function (r) { if (!this.out.isNull()) this.out.writeS64(1337); ok('QueryPerformanceCounter'); }
  });
} catch (e) {}

// --- OutputDebugString: no trap
try {
  Interceptor.replace(urmExp('kernel32.dll', 'OutputDebugStringW'),
    new NativeCallback(function () { ok('OutputDebugStringW'); }, 'void', ['pointer']));
  Interceptor.replace(urmExp('kernel32.dll', 'OutputDebugStringA'),
    new NativeCallback(function () { ok('OutputDebugStringA'); }, 'void', ['pointer']));
} catch (e) {}

// --- NtClose: invalid-handle trick -> STATUS_SUCCESS
try {
  Interceptor.attach(urmExp(ntdll, 'NtClose'), {
    onLeave: function (r) {
      if (r.toInt32() === -1073741510 /*0xC000023A*/) { r.replace(0); ok('NtClose'); }
    }
  });
} catch (e) {}

// --- NtQuerySystemInformation: SystemKernelDebuggerInformation -> zeros
try {
  var realNtQSI = new NativeFunction(urmExp(ntdll, 'NtQuerySystemInformation'),
    'int', ['int', 'pointer', 'uint', 'pointer']);
  Interceptor.replace(urmExp(ntdll, 'NtQuerySystemInformation'),
    new NativeCallback(function (cls, info, len, retLen) {
      if (cls === 0x23 && !info.isNull()) { info.writeU16(0); info.add(2).writeU16(0); ok('NtQuerySystemInformation'); return 0; }
      return realNtQSI(cls, info, len, retLen);
    }, 'int', ['int', 'pointer', 'uint', 'pointer']));
} catch (e) {}

// --- FindWindowA/W: hide debugger windows
try {
  var bad = /olly|x64dbg|dbg|ida|windbg|cheat|scylla|dnspy|procmon|process/i;
  ['FindWindowA', 'FindWindowW', 'FindWindowExA', 'FindWindowExW'].forEach(function (n) {
    try {
      Interceptor.attach(urmExp('user32.dll', n), {
        onEnter: function (a) {
          try {
            var s = a[0].isNull() ? '' : (n.endsWith('W') ? a[0].readUtf16String() : a[0].readAnsiString());
            if (s && bad.test(s)) this.hide = true;
          } catch (e) {}
        },
        onLeave: function (r) { if (this.hide) { r.replace(ptr(0)); ok('FindWindow:' + n); } }
      });
    } catch (e) {}
  });
} catch (e) {}

rpc.exports = { pebpatch: function () { return globalThis.__pebPatch(); } };
send({event: 'message', note: 'anti-anti-debug suite installed', techniques: results});
"""


def _run_tool(cmd: list[str], timeout: float = 300) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()
    except FileNotFoundError:
        return -1, f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -2, f"timeout after {timeout}s"


def _virtual_dump(be: Any, program: str, out_path: Path,
                  base: int | None = None) -> dict[str, Any]:
    """Dump the main module from the paused process as a 'virtual' PE:
    raw pointers = virtual addresses, so the dump opens in IDA/Ghidra directly."""
    import pefile
    pe = pefile.PE(program, fast_load=True)
    size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
    pref_base = int(pe.OPTIONAL_HEADER.ImageBase)
    ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    sections = [(s.Name, int(s.VirtualAddress), int(s.Misc_VirtualSize)) for s in pe.sections]
    pe.close()
    if base is None:
        base = getattr(be, "_main_module_base", lambda: None)() or \
            getattr(be, "image_base", lambda: None)()
    if not base:
        return {"error": "runtime image base unknown"}
    data = bytearray()
    chunk = 1 << 20
    got = 0
    while got < size_of_image:
        n = min(chunk, size_of_image - got)
        part = be.mem_read(hex(base + got), n, fmt="raw")
        raw = bytes(part.get("bytes") or [])
        if not raw:
            # fill unmapped gaps so the dump stays aligned
            raw = b"\x00" * n
        data += raw
        got += len(raw)
    # rebuild section table for a 'virtual' layout
    pe2 = pefile.PE(data=bytes(data))
    for s in pe2.sections:
        s.PointerToRawData = s.VirtualAddress
        s.SizeOfRawData = max(s.Misc_VirtualSize, 0x200)
    blob = pe2.write()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return {"path": str(out_path), "size": len(blob), "base": hex(base),
            "ep_rva": hex(ep_rva), "oep_va": hex(base + ep_rva),
            "sections": len(sections)}


def _pesieve_dump(pesieve: str, pid: int, out_dir: Path, imports: int = 3,
                  extra: list[str] | None = None, timeout: int = 600) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [pesieve, "/pid", str(pid), "/dir", str(out_dir),
           "/imp", str(imports), "/data", "2", "/quiet"]
    if extra:
        cmd += extra
    rc, out = _run_tool(cmd, timeout=timeout)
    dumped = [str(p) for p in out_dir.rglob("*.exe") if p.is_file()]
    dumped += [str(p) for p in out_dir.rglob("*.dll") if p.is_file()]
    return {"rc": rc, "output": out[-4000:], "dumped": dumped, "out_dir": str(out_dir)}


# ---------------------------------------------------------------------------
# registration: static half (ext=triage) and dynamic half (ext=dbg)
# ---------------------------------------------------------------------------
def register_static(mcp: FastMCP, ctx: AppContext) -> None:
    p = ctx.cfg.paths

    @mcp.tool(name="unpack_scan",
              description="Identify packers/protectors statically (VMProtect, Themida, CodeVirtualizer, "
                          "Enigma, PELock, EXECryptor, ASProtect, UPX, MPRESS, .NET) with section entropy, "
                          "EP section, import-collapse and TLS analysis, and a per-protector unpacking strategy. "
                          "Example: unpack_scan(path='C:/samples/target.exe')")
    def unpack_scan(path: str) -> dict[str, Any]:
        try:
            if not Path(path).exists():
                return fail("NOT_FOUND", f"file not found: {path}")
            res = detect_protector(path)
            ctx.audit("unpack_scan", {"path": path}, None, "OK", "safe")
            res["next_actions"] = [
                {"tool": "anti_scan_static", "args": {"path": path}},
                {"tool": "unpack_run", "args": {"path": path}} if res.get("protector") else
                {"tool": "db_open", "args": {"path": path}},
            ]
            return res
        except Exception as exc:
            return error("unpack_scan", exc)

    @mcp.tool(name="anti_scan_static",
              description="Scan a file (no debug session) for anti-debug / anti-VM / anti-analysis "
                          "indicators: imports, strings, MAC prefixes, device names. "
                          "For live targets use anti_scan on a debug session.")
    def anti_scan_static(path: str) -> dict[str, Any]:
        try:
            if not Path(path).exists():
                return fail("NOT_FOUND", f"file not found: {path}")
            findings: list[dict[str, Any]] = []
            try:
                import pefile
                pe = pefile.PE(path, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                    for imp in entry.imports:
                        name = (imp.name or b"").decode("latin-1", "replace").lower()
                        if name in ANTI_DEBUG_IMPORTS:
                            cat, sev = ANTI_DEBUG_IMPORTS[name]
                            findings.append({"category": "anti-debug", "api": name,
                                             "dll": entry.dll.decode("latin-1", "replace"),
                                             "iat_rva": hex(imp.address), "severity": sev,
                                             "technique": cat})
                pe.close()
            except Exception as exc:
                return fail("INTERNAL", f"PE parse failed: {exc}",
                            "non-PE target: run triage_file for format detection")
            data = Path(path).read_bytes()[:16_000_000]
            low = data.lower()
            for s in ANTI_VM_STRINGS:
                if s.encode() in low:
                    findings.append({"category": "anti-vm/anti-analysis", "string": s, "severity": "medium"})
            for d in ANTI_VM_DEVICES:
                if d.encode() in low:
                    findings.append({"category": "anti-vm", "device": d, "severity": "high"})
            for m in MAC_PREFIXES:
                if bytes.fromhex(m.replace(" ", "")) in data:
                    findings.append({"category": "anti-vm", "mac_prefix": m, "severity": "low"})
            sev_rank = {"high": 3, "medium": 2, "low": 1}
            findings.sort(key=lambda f: -sev_rank.get(f.get("severity", "low"), 0))
            anti_debug = [f for f in findings if f["category"] == "anti-debug"]
            return {
                "ok": True, "path": str(Path(path).resolve()),
                "findings": findings[:100], "total": len(findings),
                "anti_debug_count": len(anti_debug),
                "verdict": ("heavy anti-analysis" if len(anti_debug) >= 6 else
                            "anti-analysis present" if findings else "no indicators found"),
                "next_actions": [
                    {"tool": "anti_bypass", "args": {"path": path}} if anti_debug else
                    {"tool": "unpack_run", "args": {"path": path}},
                ],
            }
        except Exception as exc:
            return error("anti_scan_static", exc)

    @mcp.tool(name="dump_process",
              description="Dump any process with PE-sieve (mode=dump, imports rebuilt) or hollows_hunter "
                          "(mode=hunt, finds hidden/hollowed modules). Works without a debug session. "
                          "Example: dump_process(pid=4242, mode='dump')")
    def dump_process(pid: int, mode: str = "dump", out_dir: str | None = None,
                     imports: int = 3) -> dict[str, Any]:
        try:
            base = Path(out_dir) if out_dir else ctx.cfg.artifacts_path / f"dump_pid{pid}"
            if mode == "hunt":
                tool = p.hollows_hunter
                if not tool:
                    return fail("TOOL_MISSING", "hollows_hunter64.exe not found",
                                "set paths.hollows_hunter (see CAPABILITIES.md)")
                out_dir_p = base / "hunt"
                out_dir_p.mkdir(parents=True, exist_ok=True)
                rc, out = _run_tool([tool, "/pid", str(pid), "/dir", str(out_dir_p), "/quiet"],
                                    timeout=600)
                dumped = [str(x) for x in out_dir_p.rglob("*.exe")] + \
                         [str(x) for x in out_dir_p.rglob("*.dll")]
                res = {"rc": rc, "output": out[-4000:], "dumped": dumped}
            else:
                tool = p.pesieve
                if not tool:
                    return fail("TOOL_MISSING", "pe-sieve64.exe not found",
                                "set paths.pesieve (see CAPABILITIES.md)")
                res = _pesieve_dump(tool, pid, base, imports=imports)
            ctx.audit("dump_process", {"pid": pid, "mode": mode}, None, "OK", "mutate-target")
            res.update({"ok": res.get("rc", -1) == 0, "pid": pid, "mode": mode})
            res["next_actions"] = [{"tool": "unpack_scan", "args": {"path": res["dumped"][0]}}
                                   if res.get("dumped") else {"tool": "env_doctor", "args": {}}]
            return res
        except Exception as exc:
            return error("dump_process", exc)

    @mcp.tool(name="scyllahide_status",
              description="Report the ScyllaHide anti-anti-debug plugin status for x64dbg and list/switch "
                          "its hook profiles (e.g. 'VMProtect x86/x64', 'x86/x64 default').")
    def scyllahide_status(profile: str | None = None) -> dict[str, Any]:
        try:
            ini = p.scyllahide_ini
            if not ini or not Path(ini).exists():
                return fail("TOOL_MISSING", "scylla_hide.ini not found",
                            "install ScyllaHide into x64dbg (see references/scyllahide)")
            text = Path(ini).read_text(encoding="latin-1", errors="replace")
            profiles = re.findall(r"^\[([^\]]+)\]$", text, re.M)
            profiles = [x for x in profiles if x != "SETTINGS"]
            current = None
            m = re.search(r"^CurrentProfile=(.+)$", text, re.M)
            if m:
                current = m.group(1).strip()
            changed = False
            if profile:
                if profile not in profiles:
                    return fail("BAD_ARGS", f"profile {profile!r} not in ini",
                                f"choose one of {profiles}")
                text = re.sub(r"^CurrentProfile=.*$", f"CurrentProfile={profile}", text, flags=re.M)
                Path(ini).write_text(text, encoding="latin-1")
                current, changed = profile, True
            return {"ok": True, "ini": ini, "profiles": profiles, "current": current,
                    "changed": changed,
                    "note": "x64dbg must (re)start the debug session for ScyllaHide to apply"}
        except Exception as exc:
            return error("scyllahide_status", exc)


def register_dbg(mcp: FastMCP, ctx: AppContext) -> None:
    dm = ctx.dal
    p = ctx.cfg.paths

    @mcp.tool(name="anti_bypass",
              description="Install anti-anti-debug bypasses. On a frida session: full JS hook suite "
                          "(PEB hardening, NtQueryInformationProcess, IsDebuggerPresent, timing, NtClose, "
                          "FindWindow, ThreadHideFromDebugger...). On x64dbg: verify ScyllaHide. On gdb: "
                          "PEB patch + breakpoint-forced returns. Then run dbg_continue.")
    def anti_bypass(session_id: str | None = None, path: str | None = None) -> dict[str, Any]:
        try:
            # ---- spawn a suspended frida session directly from a path
            if session_id is None and path:
                sess = dm.start(path, backend="frida", backend_options={"resume": False})
                session_id = sess.id
            sess = dm.get(session_id)
            be = sess.backend
            report: dict[str, Any] = {"ok": True, "session_id": sess.id,
                                      "backend": sess.backend_name}
            if sess.backend_name == "frida":
                script_name = f"anti_bypass_{int(time.time())}"
                be.load_script(script_name, FRIDA_BYPASS_JS)
                time.sleep(0.5)
                spawned_suspended = False
                if path and be.target_state.value == "loaded":
                    # we spawned it suspended: resume, then harden the PEB
                    be.continue_()
                    spawned_suspended = True
                    time.sleep(0.6)
                peb = None
                if be.target_state.value == "running":
                    for _ in range(4):
                        try:
                            peb = be.call_script(script_name, "pebpatch")
                            if isinstance(peb, str) and peb.startswith("ok"):
                                break
                        except Exception as exc:
                            peb = f"peb patch failed: {exc}"
                        time.sleep(0.4)
                report["installed"] = [
                    "kernel32!IsDebuggerPresent -> 0",
                    "kernel32!CheckRemoteDebuggerPresent -> FALSE",
                    "ntdll!NtQueryInformationProcess hides DebugPort/DebugObjectHandle/DebugFlags",
                    "ntdll!NtSetInformationThread swallows ThreadHideFromDebugger",
                    "timing frozen: GetTickCount/64, QueryPerformanceCounter",
                    "OutputDebugString neutralized",
                    "NtClose invalid-handle trap defused",
                    "NtQuerySystemInformation kernel-debugger info zeroed",
                    "FindWindow hides debugger windows",
                ]
                report["peb_patch"] = peb if peb else (
                    "deferred: call frida_eval('globalThis.__pebPatch()') after dbg_continue"
                    if not spawned_suspended else "process exited before patch")
                report["resumed"] = spawned_suspended
                report["next_actions"] = [
                    {"tool": "dbg_wait_event", "args": {"session_id": sess.id}},
                    {"tool": "frida_hook", "args": {"session_id": sess.id, "target": "main"}},
                ]
            elif sess.backend_name == "x64dbg":
                ini = p.scyllahide_ini
                plugin = p.scyllahide_plugin
                report["scyllahide"] = {
                    "plugin": bool(plugin and Path(plugin).exists()),
                    "ini": ini,
                    "current_profile": (re.search(r"^CurrentProfile=(.+)$",
                                     Path(ini).read_text(encoding="latin-1", errors="replace"), re.M
                                     ).group(1).strip() if ini and Path(ini).exists() else None),
                }
                # PEB hardening right now via expressions
                patched = []
                try:
                    base, _ok = be._client.eval_sync("peb()")
                    if _ok and base:
                        be._client.write_memory(base + 2, b"\x00")            # BeingDebugged
                        try:
                            be._client.write_memory(base + 0xBC, b"\x00\x00\x00\x00")  # NtGlobalFlag
                        except Exception:
                            pass
                        patched = ["PEB.BeingDebugged=0", "PEB.NtGlobalFlag=0"]
                except Exception as exc:
                    report["peb_error"] = str(exc)
                report["installed"] = patched + (["ScyllaHide active (auto-hooks)"]
                                                 if report["scyllahide"]["plugin"] else [])
                report["next_actions"] = [{"tool": "scyllahide_status", "args": {}},
                                          {"tool": "dbg_continue", "args": {"session_id": sess.id}}]
            elif sess.backend_name in ("gdb", "gdbserver"):
                installed = []
                # PEB via $peb if the gdb build exposes it
                try:
                    res = be._command("-data-evaluate-expression $peb")
                    peb = res.get("value")
                    if peb and peb.startswith("0x"):
                        be.mem_write(hex(int(peb, 16) + 2), "00")
                        be.mem_write(hex(int(peb, 16) + 0xBC), "00000000")
                        installed += ["PEB.BeingDebugged=0", "PEB.NtGlobalFlag=0"]
                except Exception:
                    pass
                # breakpoint-forced returns for the classic two
                for api, retval in (("IsDebuggerPresent", "0"),
                                    ("CheckRemoteDebuggerPresent", "0")):
                    try:
                        r = be._command(f"-break-insert {api}")
                        n = (r.get("bkpt") or {}).get("number")
                        if n:
                            be._command(f'-break-commands {n} "silent" "return {retval}" "continue"')
                            installed.append(f"{api}() -> {retval}")
                    except Exception:
                        continue
                report["installed"] = installed or [
                    "no hooks could be installed; prefer backend=x64dbg (ScyllaHide) or backend=frida"]
                report["next_actions"] = [{"tool": "dbg_continue", "args": {"session_id": sess.id}}]
            else:
                report["installed"] = []
                report["note"] = f"{sess.backend_name}: use the IDA debugger's own hiding or frida"
            ctx.audit("anti_bypass", {"session_id": sess.id}, sess.id, "OK", "mutate-target")
            return report
        except Exception as exc:
            return error("anti_bypass", exc, session_id)

    @mcp.tool(name="unpack_run",
              description="Run a packed/protected binary to its OEP (original entry point) under a "
                          "hardened debugger. Heuristic: stop when EIP leaves the protector's EP "
                          "section (section hop). x64dbg uses native conditional tracing (fast); gdb "
                          "uses bounded stepping (slow, max_steps). Returns the dbg session_id + OEP "
                          "candidate; then call unpack_dump. Example: unpack_run(path='C:/t.exe')")
    def unpack_run(path: str, backend: str = "auto", max_steps: int = 4000,
                   wait_s: float = 60) -> dict[str, Any]:
        try:
            det = detect_protector(path)
            ep_sec = det.get("ep_section")
            secs = det.get("sections") or []
            if not secs:
                return fail("BAD_ARGS", "target has no PE sections (non-PE?)",
                            "run unpack_scan first; use format-specific tooling")
            target_sec = next((s for s in secs if s["name"] == ep_sec), None)
            if target_sec is None:
                return fail("INTERNAL", "cannot locate EP section")
            # x64dbg preferred for native tracing; gdb fallback
            if backend == "auto":
                backend = "x64dbg" if (p.x64dbg_exe and p.scyllahide_plugin) else "gdb"
            if backend == "x64dbg" and not (p.x64dbg_exe and p.scyllahide_plugin):
                backend = "x64dbg" if p.x64dbg_exe else "gdb"
            sess = dm.start(path, backend=backend)
            be = sess.backend
            base = None
            if backend == "x64dbg":
                try:
                    be._client.set_setting_int("Events", "TlsCallbacks", 0)
                except Exception:
                    pass
                base = be._main_module_base()
                # move from system breakpoint to entry
                try:
                    be._client.go()
                    be._await_stop(5)
                except Exception:
                    pass
                base = base or be._main_module_base()
            pack_start = (base or det["image_base"]) + target_sec["rva"]
            pack_end = pack_start + max(target_sec["vsize"], target_sec["raw_size"], 1)
            img_low = (base or det["image_base"])
            img_high = img_low + 0x40000000
            oep = None
            note = ""
            if backend == "x64dbg":
                expr = (f"(eip >= {hex(img_low)} && eip < {hex(img_high)} && "
                        f"(eip < {hex(pack_start)} || eip > {hex(pack_end)}))")
                try:
                    be._client.cmd_sync(f"TraceIntoConditional {expr}")
                except Exception as exc:
                    return fail("INTERNAL", f"trace command failed: {exc}")
                deadline = time.time() + wait_s
                while time.time() < deadline:
                    time.sleep(0.5)
                    try:
                        if not be._client.is_running():
                            break
                    except Exception:
                        break
                try:
                    rip = be.reg_read(names=["rip"]).get("registers", {}).get("rip")
                    if rip:
                        oep = int(rip, 16)
                except Exception:
                    pass
                note = "x64dbg conditional trace (fast)"
            else:
                # gdb: bounded instruction stepping; refresh the runtime section
                # map periodically (ASLR: info files reflects runtime once mapped)
                found = None
                steps = 0
                last_check = -999
                static_only = 0
                img_low = pack_start = pack_end = None
                for _ in range(max(100, min(max_steps, 200000))):
                    try:
                        be.step("into")
                    except Exception:
                        break
                    dm.wait_event(sess.id, timeout_s=1)
                    steps += 1
                    if steps - last_check < 25:
                        continue
                    last_check = steps
                    try:
                        regs = be.reg_read(names=["rip"]).get("registers", {})
                        pc = int(regs.get("rip", "0x0"), 16)
                    except Exception:
                        continue
                    try:
                        info = be._info_files()
                        base = info.get("image_base_guess")
                        sections = info.get("sections") or []
                        if base and sections:
                            img_low = base
                            sec = next((s for s in sections
                                        if s.get("name") == ep_sec), None)
                            if sec:
                                pack_start = sec["start_int"]
                                pack_end = sec["end_int"]
                            img_high = max((s["end_int"] for s in sections
                                            if s.get("end_int")), default=base + 0x10000000)
                            if pack_start is not None and pack_end is not None:
                                if pack_start <= pc <= pack_end:
                                    static_only = 0
                                    continue  # still inside the packer section
                                if img_low <= pc < img_high:
                                    found = pc
                                    break
                            # mingw gdb keeps STATIC section addresses for
                            # symbol-less images; detect that and stop early
                            static_only += 1
                            if static_only >= 60:
                                dm.close(sess.id)
                                return fail(
                                    "CAPABILITY_UNSUPPORTED",
                                    "gdb cannot see the ASLR-relocated image of this symbol-less "
                                    "packed binary, so the section-hop heuristic cannot run",
                                    "run unpack_run without backend (auto) to use x64dbg native "
                                    "conditional tracing, or install symbols in the target")
                    except Exception:
                        continue
                oep = found
                note = f"gdb bounded stepping ({steps} steps; prefer x64dbg for native tracing)"
            out = {
                "ok": True, "session_id": sess.id, "backend": sess.backend_name,
                "protector": det.get("protector"), "ep_section": ep_sec,
                "packer_section_range": [hex(pack_start), hex(pack_end)],
                "oep": hex(oep) if oep else None,
                "oep_rva": hex(oep - (base or det["image_base"])) if oep else None,
                "image_base": hex(base or det["image_base"]),
                "note": note,
            }
            if oep is None:
                out["hint"] = ("no section hop observed: fully-virtualized protector (VMProtect), "
                               "TLS-callback gate, or the stub waits for input — set breakpoints on "
                               "WriteProcessMemory/VirtualAlloc, or trace again with a longer wait_s")
            out["next_actions"] = [
                {"tool": "unpack_dump", "args": {"session_id": sess.id}},
                {"tool": "anti_bypass", "args": {"session_id": sess.id}},
            ]
            sess.artifacts.event("unpack_run", summary=f"OEP {out['oep']}", backend=backend)
            return out
        except Exception as exc:
            return error("unpack_run", exc)

    @mcp.tool(name="unpack_dump",
              description="Dump the debuggee from a debug session with PE-sieve: memory image + rebuilt "
                          "imports (/imp 3). Call at OEP (after unpack_run). Returns dumped file paths "
                          "ready for db_open. Example: unpack_dump(session_id=...)")
    def unpack_dump(session_id: str, imports: int = 3, out_dir: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            be = sess.backend
            pid = getattr(be, "pid", None) or (be._client.debugee_pid()
                                               if sess.backend_name == "x64dbg" else None)
            if not pid:
                return fail("ILLEGAL_STATE", "no debuggee pid on this session",
                            "use unpack_run/dbg_start first", session_id=session_id)
            tool = p.pesieve
            if not tool:
                return fail("TOOL_MISSING", "pe-sieve64.exe not found",
                            "set paths.pesieve (see CAPABILITIES.md)", session_id=session_id)
            out = Path(out_dir) if out_dir else sess.artifacts.dir / "unpacked"
            # 1) main-module virtual dump from the paused debuggee
            main_dump: dict[str, Any] = {}
            try:
                base = be._main_module_base() if sess.backend_name == "x64dbg" else None
                main_dump = _virtual_dump(be, be.program or "",
                                          out / f"{Path(be.program or 'module').stem}_dump.exe",
                                          base=base)
            except Exception as exc:
                main_dump = {"error": f"virtual dump failed: {exc}"}
            # 2) pe-sieve pass for suspicious/implanted modules + import rebuild
            res = _pesieve_dump(tool, pid, out, imports=imports) if tool else {"rc": -1,
                "output": "pe-sieve path not configured", "dumped": []}
            res.update({"ok": bool(main_dump.get("path")) or res.get("rc") == 0,
                        "session_id": session_id, "pid": pid,
                        "main_dump": main_dump})
            all_dumps = ([main_dump["path"]] if main_dump.get("path") else []) + res.get("dumped", [])
            res["dumped"] = all_dumps
            ctx.audit("unpack_dump", {"pid": pid, "out": str(out)}, session_id, "OK", "mutate-target")
            if res["dumped"]:
                res["next_actions"] = [
                    {"tool": "db_open", "args": {"path": res["dumped"][0]}},
                    {"tool": "unpack_scan", "args": {"path": res["dumped"][0]}},
                ]
            else:
                res["suggested_fix"] = ("pe-sieve produced no dump — ensure the process is paused at "
                                        "OEP (dbg_pause) and not protected against external handles; "
                                        "try dump_process(mode='hunt')")
            return res
        except Exception as exc:
            return error("unpack_dump", exc, session_id)
