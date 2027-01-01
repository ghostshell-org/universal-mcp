"""Ghidra engine: PyGhidra headless worker (R7), plus a GhidraMCP HTTP bridge
client for the GUI path (`engine=ghidra-gui`)."""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import (
    AnalysisEngine,
    EngineCapability,
    EngineInfo,
    WorkerClient,
    parse_target,
    sha256_file,
)


def _ghidra_cache_root() -> Path:
    """Ghidra projects reject path elements starting with '.' (e.g. the
    ~/.universal-re-mcp artifacts dir), so the analyzed-project cache gets a
    dot-free home."""
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "universal-re-mcp" / "ghidra_cache"
    return Path.home() / "universal-re-mcp" / "ghidra_cache"


class GhidraEngine(AnalysisEngine):
    name = "ghidra"
    capabilities = EngineCapability(
        decompiler=True,
        decompiler_note="Ghidra decompiler (headless)",
        structs=True,
        types=True,
        signatures="functionid",
        patching=True,
        scripting=True,
        headless=True,
    )

    def __init__(
        self,
        path: str,
        analyze: bool = True,
        artifacts_dir: str | Path = ".",
        ghidra_dir: str | None = None,
        java_home: str | None = None,
        src_root: str | Path | None = None,
        timeout: float = 900,
    ):
        self.path = str(Path(path).resolve())
        self._client: WorkerClient | None = None
        self._info: EngineInfo | None = None
        self._cache: dict[tuple[int, str], dict] = {}
        self._artifacts = Path(artifacts_dir)
        self._src_root = str(src_root) if src_root else str(Path(__file__).resolve().parents[2])
        self._ghidra_dir = ghidra_dir or os.environ.get("GHIDRA_INSTALL_DIR")
        self._java_home = java_home or os.environ.get("JAVA_HOME")
        self._timeout = timeout
        self._open(analyze)

    def _open(self, analyze: bool) -> None:
        if not self._ghidra_dir:
            raise UrmError("ENGINE_MISSING", "GHIDRA_INSTALL_DIR not set",
                           "set GHIDRA_INSTALL_DIR to your Ghidra install root")
        env = os.environ.copy()
        env["GHIDRA_INSTALL_DIR"] = self._ghidra_dir
        if self._java_home:
            env["JAVA_HOME"] = self._java_home
        env["PYTHONPATH"] = self._src_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        # persistent per-binary project cache: key on the content hash so an
        # analyzed program is re-opened as-is on later db_open calls instead
        # of paying full auto-analysis again (~40s -> a few seconds)
        try:
            digest = sha256_file(self.path)
        except Exception:
            digest = ""
        argv = [sys.executable, "-m", "universal_re_mcp.eal.ghidra_worker", "--db", self.path]
        if analyze:
            proj_dir = _ghidra_cache_root() / (digest[:16] or Path(self.path).stem)
            argv += ["--project-location", str(proj_dir),
                     "--project-name", Path(self.path).stem]
        else:
            argv.append("--no-analyze")
        log = self._artifacts / f"ghidra_worker_{Path(self.path).stem}.log"
        import time
        t0 = time.time()
        self._client = WorkerClient(argv, name="ghidra", stderr_path=log, env=env,
                                    startup_timeout=self._timeout)
        info = dict(self._client.wait_ready(timeout=self._timeout) or {})
        self._info = EngineInfo(
            engine="ghidra",
            path=self.path,
            image_base=int(info.get("image_base") or 0),
            arch=info.get("language"),
            bits=info.get("bits"),
            functions=info.get("functions"),
            sha256=digest,
            extra={"open_seconds": round(time.time() - t0, 2),
                   "ghidra_version": info.get("ghidra_version"),
                   "language": info.get("language")},
        )

    def _call(self, op: str, **args: Any) -> Any:
        assert self._client is not None
        return self._client.call(op, timeout=self._timeout, **args)

    def _ea(self, target: str | int) -> int:
        t = parse_target(target)
        if isinstance(t, int):
            return t
        return int(self._call("resolve", target=t)["ea"])

    # ------------------------------------------------------------------
    def open(self, path: str, analyze: bool = True) -> EngineInfo:
        return self.info()

    def close(self, save: bool = False) -> None:
        if self._client:
            try:
                if save:
                    if self._client.alive:
                        try:
                            self._client.call("save", timeout=60)
                        except Exception:
                            pass
                else:
                    self._client.notify("close")
            finally:
                self._client.close()

    def info(self) -> EngineInfo:
        assert self._info is not None
        return self._info

    def functions(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        return self._call("functions", offset=offset, limit=limit, filter=filter or "")

    def decompile(self, target: str | int) -> dict:
        ea = self._ea(target)
        key = (ea, self._info.sha256 if self._info else "")
        if key in self._cache:
            d = dict(self._cache[key]); d["cache_hit"] = True; return d
        res = dict(self._call("decompile", target=ea))
        res["cache_hit"] = False
        res["sha256"] = (self._info.sha256 if self._info else "")[:16]
        self._cache[key] = res
        return res

    def disasm(self, target: str | int, count: int = 20) -> dict:
        return self._call("disasm", target=self._ea(target), count=count)

    def strings(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        return self._call("strings", offset=offset, limit=limit, filter=filter or "")

    def imports(self, offset: int = 0, limit: int = 100, filter: str | None = None) -> dict:
        return self._call("imports", offset=offset, limit=limit, filter=filter or "")

    def exports(self, offset: int = 0, limit: int = 100) -> dict:
        return self._call("exports", offset=offset, limit=limit)

    def xrefs(self, target: str | int, direction: str = "to", limit: int = 50) -> dict:
        return self._call("xrefs", target=self._ea(target), direction=direction, limit=limit)

    def search_bytes(self, pattern: str, limit: int = 20) -> dict:
        return self._call("search_bytes", pattern=pattern, limit=limit)

    def search_text(self, text: str, limit: int = 20) -> dict:
        return self._call("search_text", text=text, limit=limit)

    def types(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        return self._call("types", offset=offset, limit=limit, filter=filter or "")

    def structs(self, offset: int = 0, limit: int = 50) -> dict:
        return self._call("structs", offset=offset, limit=limit)

    def rename(self, target: str | int, new_name: str) -> dict:
        res = self._call("rename", target=self._ea(target), new_name=new_name)
        self._cache.clear()
        return res

    def comment(self, target: str | int, text: str, repeatable: bool = False) -> dict:
        return self._call("comment", target=self._ea(target), text=text, repeatable=repeatable)

    def patch_bytes(self, target: str | int, hex_bytes: str) -> dict:
        res = self._call("patch_bytes", target=self._ea(target), hex_bytes=hex_bytes)
        self._cache.clear()
        return res

    def save(self) -> dict:
        return self._call("save")

    def raw(self, command: str) -> str:
        return self._call("py", code=command).get("output", "")

    def py(self, code: str) -> dict:
        return self._call("py", code=code)

    def segments(self) -> dict:
        return self._call("segments")

    def get_bytes(self, target: str | int, size: int = 64) -> dict:
        return self._call("get_bytes", target=self._ea(target), size=size)

    def resolve_target(self, target: str | int) -> int:
        return self._ea(target)

    def status(self) -> dict:
        return {"engine": self.name, "path": self.path,
                "alive": bool(self._client and self._client.alive),
                "capabilities": self.capabilities.to_dict(),
                "info": self._info.to_dict() if self._info else None}


# ---------------------------------------------------------------------------
# GhidraMCP GUI bridge (LaurieWired plugin inside a running Ghidra GUI)
# ---------------------------------------------------------------------------
class GhidraBridgeEngine(AnalysisEngine):
    name = "ghidra-gui"
    capabilities = EngineCapability(
        decompiler=True, decompiler_note="Ghidra GUI bridge (GhidraMCP :8080)",
        structs=False, types=False, signatures="functionid", patching=True,
        scripting=False, headless=False,
    )

    def __init__(self, path: str, base_url: str = "http://127.0.0.1:8080",
                 artifacts_dir: str | Path = ".", timeout: float = 120, **_kw):
        self.path = path
        self.base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._info: EngineInfo | None = None
        self._cache: dict[int, dict] = {}
        health = self._get("/health")
        if not health:
            raise UrmError("ENGINE_MISSING",
                           f"GhidraMCP bridge not answering at {self.base_url}",
                           "start Ghidra with the GhidraMCP plugin, then retry")
        try:
            digest = sha256_file(path)
        except Exception:
            digest = ""
        self._info = EngineInfo(engine=self.name, path=path, sha256=digest)

    def _get(self, path: str, **params: Any) -> Any:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        try:
            with urllib.request.urlopen(url, timeout=self._timeout) as r:
                body = r.read().decode("utf-8", "replace")
                try:
                    return json.loads(body)
                except Exception:
                    return body
        except Exception as exc:
            raise UrmError("INTERNAL", f"Ghidra bridge error: {exc}", retryable=True)

    def _post(self, path: str, **params: Any) -> Any:
        data = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:
                return json.loads(r.read().decode("utf-8", "replace") or "{}")
        except Exception as exc:
            raise UrmError("INTERNAL", f"Ghidra bridge error: {exc}", retryable=True)

    def open(self, path: str, analyze: bool = True) -> EngineInfo:
        return self.info()

    def close(self, save: bool = False) -> None:
        return None

    def info(self) -> EngineInfo:
        return self._info or EngineInfo(engine=self.name, path=self.path)

    def _addr(self, target: str | int) -> str:
        if isinstance(target, int):
            return hex(target)
        t = str(target)
        if t.lower().startswith("0x"):
            return t
        try:
            return hex(int(t))
        except ValueError:
            return t

    def functions(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        data = self._get("/functions", filter=filter, offset=offset, limit=limit)
        return {"functions": data if isinstance(data, list) else data.get("functions", []),
                "note": "GhidraMCP bridge; offsets are GUI-session addresses"}

    def decompile(self, target: str | int) -> dict:
        addr = self._addr(target)
        try:
            text = self._get("/decompile_function", address=addr)
        except UrmError:
            text = self._get("/decompile", name=str(target))
        if isinstance(text, dict):
            text = text.get("decompilation") or text.get("result") or json.dumps(text)
        return {"target": addr, "pseudocode": text, "engine": self.name, "cache_hit": False}

    def disasm(self, target: str | int, count: int = 20) -> dict:
        data = self._get("/disassemble_function", address=self._addr(target), limit=count)
        return {"target": self._addr(target), "instructions": data}

    def strings(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        data = self._get("/strings", filter=filter, offset=offset, limit=limit)
        return {"strings": data if isinstance(data, list) else data.get("strings", [])}

    def imports(self, offset: int = 0, limit: int = 100, filter: str | None = None) -> dict:
        return {"imports": self._get("/imports", offset=offset, limit=limit)}

    def exports(self, offset: int = 0, limit: int = 100) -> dict:
        return {"exports": self._get("/exports", offset=offset, limit=limit)}

    def xrefs(self, target: str | int, direction: str = "to", limit: int = 50) -> dict:
        ep = "/xrefs_to" if (direction or "to") == "to" else "/xrefs_from"
        return {"xrefs": self._get(ep, address=self._addr(target), limit=limit)}

    def search_bytes(self, pattern: str, limit: int = 20) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", "byte search not exposed by GhidraMCP",
                       "use engine=ghidra (headless) or engine=ida")

    def search_text(self, text: str, limit: int = 20) -> dict:
        return {"matches": self._get("/strings", filter=text, limit=limit)}

    def rename(self, target: str | int, new_name: str) -> dict:
        return self._post("/rename_function_by_address", function_address=self._addr(target), new_name=new_name)

    def comment(self, target: str | int, text: str, repeatable: bool = False) -> dict:
        return self._post("/set_decompiler_comment", address=self._addr(target), comment=text)

    def patch_bytes(self, target: str | int, hex_bytes: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", "patching not exposed by GhidraMCP",
                       "use engine=ghidra (headless)")

    def resolve_target(self, target: str | int) -> int:
        return int(self._addr(target), 0)

    def status(self) -> dict:
        return {"engine": self.name, "base_url": self.base_url,
                "capabilities": self.capabilities.to_dict()}
