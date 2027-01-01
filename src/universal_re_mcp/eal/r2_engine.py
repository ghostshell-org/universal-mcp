"""radare2 engine: persistent r2 pipe (R7).

On Windows radare2 6.x queries the terminal cursor with ESC[6n when it thinks
it is interactive, which deadlocks a plain pipe. `TERM=dumb` disables that.
"""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import AnalysisEngine, EngineCapability, EngineInfo, parse_target, sha256_file


class R2Engine(AnalysisEngine):
    name = "r2"
    capabilities = EngineCapability(
        decompiler=True,
        decompiler_note="pdc builtin pseudocode; pdg if r2ghidra installed",
        structs=False,
        types=False,
        signatures="none",
        patching=True,
        scripting=True,
        headless=True,
    )

    def __init__(
        self,
        path: str,
        analyze: bool = True,
        artifacts_dir: str | Path = ".",
        r2_bin: str | None = None,
        timeout: float = 300,
    ):
        self.path = str(Path(path).resolve())
        self._timeout = timeout
        self._lock = threading.Lock()
        self._cache: dict[int, dict] = {}
        self._artifacts = Path(artifacts_dir)
        self._artifacts.mkdir(parents=True, exist_ok=True)
        self._r2 = r2_bin or os.environ.get("URM_R2") or self._find_r2()
        self._proc: subprocess.Popen | None = None
        self._open(analyze)

    @staticmethod
    def _find_r2() -> str:
        import shutil
        p = shutil.which("radare2") or shutil.which("r2")
        if p:
            return p
        default_root = Path(__file__).resolve().parents[4]  # repo parent (tools/ sibling)
        re_root = os.environ.get("RE_ROOT") or str(default_root)
        cand = Path(re_root) / "tools" / "disassemblers" / "radare2" / "bin" / "radare2.exe"
        if cand.exists():
            return str(cand)
        raise UrmError("ENGINE_MISSING", "radare2 not found",
                       "install radare2 6.x or set URM_R2 to radare2(.exe)")

    # ------------------------------------------------------------------
    def _open(self, analyze: bool) -> None:
        env = os.environ.copy()
        env["TERM"] = "dumb"  # stop the ESC[6n cursor query deadlock
        log = self._artifacts / f"r2_{Path(self.path).stem}.log"
        self._stderr = log.open("ab")
        self._proc = subprocess.Popen(
            [self._r2, "-2", "-q0", "-e", "scr.color=false", "-e", "scr.utf8=false", self.path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        first = self._proc.stdout.read(1)  # init NUL
        if first != b"\x00":
            raise UrmError("ENGINE_CRASHED", "radare2 pipe handshake failed",
                           "check the r2 log under artifacts")
        # absorb the startup banner into this harmless command
        self._cmd_raw("?V")
        t0 = time.time()
        if analyze:
            self.cmd("aa")
            self.cmd("aaa")
        self._info_extra = {"open_seconds": round(time.time() - t0, 2)}

    def _cmd_raw(self, command: str, timeout: float | None = None) -> str:
        if not self._proc or self._proc.poll() is not None:
            raise UrmError("ENGINE_CRASHED", "radare2 process is not running", "re-open the database")
        timeout = timeout or self._timeout
        with self._lock:
            try:
                self._proc.stdin.write((command + "\n").encode("utf-8"))
                self._proc.stdin.flush()
            except Exception as exc:
                raise UrmError("ENGINE_CRASHED", f"r2 write failed: {exc}", "re-open the database")
            buf = bytearray()
            deadline = time.time() + timeout
            stdout = self._proc.stdout
            while time.time() < deadline:
                ch = stdout.read(1)
                if not ch:
                    raise UrmError("ENGINE_CRASHED", "radare2 exited", "check the r2 log")
                if ch == b"\x00":
                    return bytes(buf).decode("utf-8", "replace")
                buf.extend(ch)
            raise UrmError("TIMEOUT", f"radare2 command timed out: {command[:80]}", retryable=True)

    def cmd(self, command: str) -> str:
        return self._cmd_raw(command)

    def cmdj(self, command: str, default: Any = None) -> Any:
        out = self._cmd_raw(command).strip()
        if not out:
            return default
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            # r2 sometimes prefixes warnings; find the first JSON token
            for i, ch in enumerate(out):
                if ch in "[{":
                    try:
                        return json.loads(out[i:])
                    except Exception:
                        break
            return default

    # ------------------------------------------------------------------
    def open(self, path: str, analyze: bool = True) -> EngineInfo:
        return self.info()

    def close(self, save: bool = False) -> None:
        try:
            if self._proc and self._proc.poll() is None:
                try:
                    self._cmd_raw("q!", timeout=3)
                except Exception:
                    pass
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=5)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
        finally:
            try:
                self._stderr.close()
            except Exception:
                pass

    def info(self) -> EngineInfo:
        ij = self.cmdj("ij", {}) or {}
        bininfo = ij.get("bin", {}) if isinstance(ij, dict) else {}
        try:
            digest = sha256_file(self.path)
        except Exception:
            digest = ""
        return EngineInfo(
            engine="r2",
            path=self.path,
            image_base=int(bininfo.get("baddr") or 0),
            arch=bininfo.get("arch"),
            bits=bininfo.get("bits"),
            functions=int(self.cmd("aflc").strip() or 0) if self._proc else 0,
            sha256=digest,
            extra={"version": self.cmd("?V").strip().splitlines()[-1:] or [],
                   **getattr(self, "_info_extra", {})},
        )

    def _resolve(self, target: str | int) -> str:
        t = parse_target(target)
        if isinstance(t, int):
            return hex(t)
        return str(t)

    def _ea(self, target: str | int) -> int:
        expr = self._resolve(target)
        out = self.cmd(f"?v {expr}").strip()
        try:
            v = int(out.splitlines()[0], 0)
        except Exception:
            raise UrmError("ADDR_NOT_FOUND", f"cannot resolve {target!r}")
        if v == 0:
            raise UrmError("ADDR_NOT_FOUND", f"cannot resolve {target!r}",
                           "use static_functions to list names")
        return v

    def resolve_target(self, target: str | int) -> int:
        return self._ea(target)

    def functions(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        fns = self.cmdj("aflj", []) or []
        flt = (filter or "").lower()
        items = []
        for f in fns:
            name = f.get("name") or f"fcn_{f.get('addr', 0):x}"
            if flt and flt not in name.lower():
                continue
            addr = f.get("addr")
            items.append({"ea": addr, "end": (addr or 0) + (f.get("size") or 0),
                          "name": name, "size": f.get("size")})
        total = len(items)
        sliced = items[offset: offset + limit]
        return {"functions": sliced, "total": total, "returned": len(sliced),
                "offset": offset, "next_offset": offset + limit if offset + limit < total else None}

    def decompile(self, target: str | int) -> dict:
        ea = self._ea(target)
        if ea in self._cache:
            d = dict(self._cache[ea]); d["cache_hit"] = True; return d
        text = self.cmd(f"pdc @ {hex(ea)}")
        if not text.strip():
            text = self.cmd(f"pdf @ {hex(ea)}")
        res = {"ea": ea, "pseudocode": text, "engine": "r2", "cache_hit": False,
               "note": "pdc (r2 builtin); install r2ghidra for pdg"}
        self._cache[ea] = res
        return res

    def disasm(self, target: str | int, count: int = 20) -> dict:
        ea = self._ea(target)
        ops = self.cmdj(f"pdj {int(count)} @ {hex(ea)}", []) or []
        out = [{"ea": o.get("addr"), "bytes": o.get("bytes"), "text": o.get("disasm")} for o in ops]
        return {"start": ea, "instructions": out, "count": len(out)}

    def strings(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        strs = self.cmdj("izzj", []) or []
        flt = (filter or "").lower()
        items = []
        for s in strs:
            text = s.get("string")
            if text is None:
                continue
            if flt and flt not in text.lower():
                continue
            items.append({"ea": s.get("vaddr") or s.get("paddr"), "string": text,
                          "length": s.get("length"), "type": s.get("type")})
        total = len(items)
        sliced = items[offset: offset + limit]
        return {"strings": sliced, "total": total, "returned": len(sliced),
                "offset": offset, "next_offset": offset + limit if offset + limit < total else None}

    def imports(self, offset: int = 0, limit: int = 100, filter: str | None = None) -> dict:
        imports = self.cmdj("iij", []) or []
        flt = (filter or "").lower()
        items = []
        for i in imports:
            name = i.get("name") or ""
            if flt and flt not in name.lower() and flt not in (i.get("libname") or "").lower():
                continue
            items.append({"module": i.get("libname"), "ea": i.get("plt"), "name": name,
                          "ordinal": i.get("ordinal")})
        total = len(items)
        sliced = items[offset: offset + limit]
        return {"imports": sliced, "total": total, "returned": len(sliced),
                "offset": offset, "next_offset": offset + limit if offset + limit < total else None}

    def exports(self, offset: int = 0, limit: int = 100) -> dict:
        exps = self.cmdj("iEj", []) or []
        items = [{"ordinal": e.get("ordinal"), "name": e.get("name"), "ea": e.get("vaddr") or e.get("paddr")}
                 for e in exps]
        total = len(items)
        sliced = items[offset: offset + limit]
        return {"exports": sliced, "total": total, "returned": len(sliced),
                "offset": offset, "next_offset": offset + limit if offset + limit < total else None}

    def xrefs(self, target: str | int, direction: str = "to", limit: int = 50) -> dict:
        ea = self._ea(target)
        cmd = "axtj" if (direction or "to").lower() == "to" else "axfj"
        refs = self.cmdj(f"{cmd} @ {hex(ea)}", []) or []
        items = []
        for r in refs[:limit]:
            items.append({"from": r.get("from"), "to": ea, "type": r.get("type"),
                          "from_func": r.get("fcn_name") or r.get("refname"),
                          "to_func": r.get("realname")})
        return {"address": ea, "direction": direction, "xrefs": items, "returned": len(items)}

    def search_bytes(self, pattern: str, limit: int = 20) -> dict:
        # accepts IDA-style "48 8B ?? 89" or "488b??89"
        pat = pattern.replace(" ", "")
        res = self.cmdj(f"/xj {pat}", []) or []
        matches = []
        for r in res[:limit]:
            matches.append({"ea": r.get("addr"), "type": r.get("type"), "data": r.get("data")})
        return {"pattern": pattern, "matches": matches, "returned": len(matches)}

    def search_text(self, text: str, limit: int = 20) -> dict:
        return self.strings(offset=0, limit=limit, filter=text)

    def rename(self, target: str | int, new_name: str) -> dict:
        ea = self._ea(target)
        out = self.cmd(f"afn {new_name} @ {hex(ea)}")
        self._cache.clear()
        return {"ea": ea, "new_name": new_name, "output": out.strip(), "renamed": True}

    def comment(self, target: str | int, text: str, repeatable: bool = False) -> dict:
        ea = self._ea(target)
        out = self.cmd(f"CC {text} @ {hex(ea)}")
        return {"ea": ea, "comment": text, "ok": "error" not in out.lower()}

    def patch_bytes(self, target: str | int, hex_bytes: str) -> dict:
        ea = self._ea(target)
        data = hex_bytes.replace(" ", "")
        out = self.cmd(f"wx {data} @ {hex(ea)}")
        return {"ea": ea, "bytes": data, "output": out.strip()}

    def save(self) -> dict:
        self.cmd("w")
        return {"saved": True, "note": "r2 flushed in-memory changes with w"}

    def raw(self, command: str) -> str:
        return self.cmd(command)

    def segments(self) -> dict:
        segs = self.cmdj("iSj", []) or []
        return {"segments": [{"start": s.get("vaddr"), "end": (s.get("vaddr") or 0) + (s.get("vsize") or 0),
                              "name": s.get("name"), "perm": s.get("perm")} for s in segs]}

    def status(self) -> dict:
        return {"engine": self.name, "path": self.path,
                "alive": bool(self._proc and self._proc.poll() is None),
                "capabilities": self.capabilities.to_dict(), "info": self.info().to_dict()}
