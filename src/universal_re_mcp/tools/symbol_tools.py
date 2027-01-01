"""Symbol intelligence tools.

- sym_fetch: download the matching PDB from the Microsoft symbol server
  (inspired by references/DebugInfoWorkbench workflows).
- sym_generate: export session annotations (renames) as DebugInfo Workbench
  evidence metadata so DIW can reconstruct a real PDB/DWARF companion.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import error

SYMSRV = "https://msdl.symbol.microsoft.com/download/symbols/"


def _codeview(path: str) -> dict[str, Any] | None:
    """Extract RSDS (PDB) info from a PE's debug directory."""
    import pefile
    pe = pefile.PE(path, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
        for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []:
            data = d.entry
            if getattr(data, "struct", None) is None:
                continue
            raw = data.struct.__dict__
            off = int(raw.get("PointerToRawData", 0))
            size = int(raw.get("SizeOfData", 0))
            if not off or size < 24:
                continue
            with open(path, "rb") as fh:
                fh.seek(off)
                blob = fh.read(24)
            if blob[:4] == b"RSDS":
                guid = blob[4:20]
                g = struct.unpack("<IHH", guid[:8]) + struct.unpack(">QHH", guid[8:])[0:0] + \
                    (int.from_bytes(guid[8:10], "big"), int.from_bytes(guid[10:16], "big"),
                     int.from_bytes(guid[16:20], "big"))
                guid_str = (f"{g[0]:08X}{g[1]:04X}{g[2]:04X}{g[3]:04X}{g[4]:012X}")
                age = struct.unpack("<I", blob[20:24])[0]
                with open(path, "rb") as fh:
                    fh.seek(off + 24)
                    name = fh.read(size - 24).split(b"\x00")[0].decode("latin-1", "replace")
                return {"pdb_name": name, "guid": guid_str, "age": age}
    except Exception:
        return None
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return None


def register(mcp: FastMCP, ctx: AppContext) -> None:
    cache = ctx.cfg.artifacts_path.parent / "symbols"

    @mcp.tool(name="sym_fetch",
              description="Fetch the matching PDB from the Microsoft symbol server. "
                          "Pass path= of the PE (GUID/age read from its debug directory) or "
                          "module+guid+age explicitly. Saves into the symbols cache and returns "
                          "the file path for IDA/Ghidra/x64dbg. Example: sym_fetch(path='C:/ntdll.dll')")
    def sym_fetch(path: str | None = None, module: str | None = None,
                  guid: str | None = None, age: int | None = None) -> dict[str, Any]:
        try:
            if path:
                cv = _codeview(path)
                if not cv:
                    return fail("NOT_FOUND", "no RSDS debug directory in this PE",
                                "the binary was built without PDB info; reconstruct with sym_generate")
                module, guid, age = cv["pdb_name"], cv["guid"], cv["age"]
            if not (module and guid and age is not None):
                return fail("BAD_ARGS", "need path= or module+guid+age")
            rel = f"{module}/{guid}{age:X}/{module}"
            url = SYMSRV + rel
            dest = cache / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    data = r.read()
            except Exception as exc:
                return fail("NOT_FOUND", f"symbol server miss: {exc}",
                            "check guid/age, or the symbol may be private")
            dest.write_bytes(data)
            ctx.audit("sym_fetch", {"module": module}, None, "OK", "safe")
            return {"ok": True, "module": module, "guid": guid, "age": age,
                    "path": str(dest), "size": len(data),
                    "next_actions": [{"tool": "db_open", "args": {"path": path or module}}]}
        except Exception as exc:
            return error("sym_fetch", exc)

    @mcp.tool(name="sym_generate",
              description="Export a session's recovered knowledge (renamed functions) as "
                          "DebugInfo Workbench evidence metadata (references/DebugInfoWorkbench) "
                          "and print the exact DIW command to build a PDB companion the agent "
                          "can hand to IDA/Ghidra/x64dbg. Example: sym_generate(session_id=...)")
    def sym_generate(session_id: str) -> dict[str, Any]:
        try:
            sess = ctx.sessions.get(session_id)
            fns = sess.engine.functions(offset=0, limit=100000).get("functions", [])
            auto = ("sub_", "FUN_", "fcn.", "loc_", "j_")
            named = [{"name": f["name"], "address": f["ea"], "size": f.get("size")}
                     for f in fns if f.get("name") and not f["name"].startswith(auto)]
            meta = {
                "format": "diw-evidence-v1",
                "source": {"file": sess.path, "sha256": sess.info.sha256,
                           "image_base": sess.info.image_base, "engine": sess.engine_name},
                "functions": named,
            }
            out = sess.artifacts.dir / "diw_metadata.json"
            out.write_text(json.dumps(meta, indent=2), encoding="utf-8")
            diw = ctx.root / "references" / "DebugInfoWorkbench"
            cmd = (f'cd "{diw}" && {sys.executable} -m workbench.runner '
                   f'input.zip "{out.name}" task.py result.zip')
            return {"ok": True, "session_id": session_id,
                    "metadata_path": str(out), "named_functions": len(named),
                    "diw_dir": str(diw),
                    "diw_command": cmd,
                    "note": "DebugInfo Workbench builds the PDB/DWARF companion from this "
                            "evidence (see references/DebugInfoWorkbench/AGENTS.md)",
                    "next_actions": [{"tool": "sym_fetch", "args": {"path": sess.path}}]}
        except Exception as exc:
            return error("sym_generate", exc, session_id)
