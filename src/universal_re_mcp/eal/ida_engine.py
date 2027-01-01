"""IDA Pro engine backed by idalib worker processes (R7)."""

from __future__ import annotations

import os
import sys
import time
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


class IdaEngine(AnalysisEngine):
    name = "ida"
    capabilities = EngineCapability(
        decompiler=True,
        decompiler_note="Hex-Rays (licensed)",
        structs=True,
        types=True,
        signatures="flirt",
        patching=True,
        scripting=True,
        headless=True,
    )

    def __init__(
        self,
        path: str,
        analyze: bool = True,
        artifacts_dir: str | Path = ".",
        src_root: str | Path | None = None,
        timeout: float = 600,
    ):
        self.path = str(Path(path).resolve())
        self._client: WorkerClient | None = None
        self._info: EngineInfo | None = None
        self._cache: dict[tuple[int, str], dict] = {}
        self._artifacts = Path(artifacts_dir)
        self._src_root = str(src_root) if src_root else str(Path(__file__).resolve().parents[2])
        self._timeout = timeout
        self._open(analyze)

    # ------------------------------------------------------------------
    def _open(self, analyze: bool) -> None:
        env = os.environ.copy()
        if self._src_root:
            env["PYTHONPATH"] = self._src_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        argv = [sys.executable, "-m", "universal_re_mcp.eal.ida_worker", "--db", self.path]
        if not analyze:
            argv.append("--no-analyze")
        log = self._artifacts / "ida_worker.log"
        t0 = time.time()
        self._client = WorkerClient(argv, name="ida", stderr_path=log, env=env,
                                    startup_timeout=self._timeout)
        info = self._client.wait_ready(timeout=self._timeout)
        info = dict(info or {})
        iver = info.get("ida_version")
        if isinstance(iver, (list, tuple)):
            info["ida_version"] = ".".join(str(x) for x in iver)
        try:
            digest = sha256_file(self.path)
        except Exception:
            digest = ""
        self._info = EngineInfo(
            engine="ida",
            path=self.path,
            image_base=int(info.get("image_base") or 0),
            arch=info.get("arch"),
            bits=info.get("bits"),
            functions=info.get("functions"),
            sha256=digest,
            extra={"open_seconds": round(time.time() - t0, 2), "ida_version": info.get("ida_version")},
        )

    def _call(self, op: str, **args: Any) -> Any:
        assert self._client is not None
        return self._client.call(op, timeout=self._timeout, **args)

    def _ea(self, target: str | int) -> int:
        t = parse_target(target)
        if isinstance(t, int):
            return t
        res = self._call("resolve", target=t)
        return int(res["ea"])

    # ------------------------------------------------------------------
    def open(self, path: str, analyze: bool = True) -> EngineInfo:  # already opened in __init__
        return self.info()

    def close(self, save: bool = False) -> None:
        if self._client:
            try:
                self._client.call("close", timeout=30, save=save)
            except Exception:
                pass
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
            cached = dict(self._cache[key])
            cached["cache_hit"] = True
            return cached
        res = self._call("decompile", target=ea)
        res = dict(res)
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

    def set_type(self, target: str | int, type_text: str) -> dict:
        return self._call("set_type", target=self._ea(target), type_text=type_text)

    def patch_bytes(self, target: str | int, hex_bytes: str) -> dict:
        res = self._call("patch_bytes", target=self._ea(target), hex_bytes=hex_bytes)
        self._cache.clear()
        return res

    def save(self, path: str | None = None) -> dict:
        return self._call("save", path=path or "")

    def raw(self, command: str) -> str:
        res = self._call("py", code=command)
        return res.get("output", "")

    def py(self, code: str) -> dict:
        return self._call("py", code=code)

    def segments(self) -> dict:
        return self._call("segments")

    def get_bytes(self, target: str | int, size: int = 64) -> dict:
        return self._call("get_bytes", target=self._ea(target), size=size)

    def resolve_target(self, target: str | int) -> int:
        return self._ea(target)

    def status(self) -> dict:
        return {
            "engine": self.name,
            "path": self.path,
            "alive": bool(self._client and self._client.alive),
            "capabilities": self.capabilities.to_dict(),
            "info": self._info.to_dict() if self._info else None,
        }
