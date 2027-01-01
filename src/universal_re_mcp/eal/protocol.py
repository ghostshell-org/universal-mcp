"""Engine Abstraction Layer protocol (R5/R7/R9).

A canonical function identity makes results comparable across engines:
    (sha256 prefix of file, image_base, function start EA or name)

Every static tool routes through an AnalysisEngine implementation; no tool
talks to an engine directly.
"""

from __future__ import annotations

import abc
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import UrmError


# ---------------------------------------------------------------------------
# Canonical identity
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FunctionIdentity:
    file_sha256: str
    image_base: int
    ea: int
    name: str | None = None

    def key(self) -> str:
        return f"{self.file_sha256[:16]}:{self.image_base:x}:{self.ea:x}"


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Worker RPC (line-delimited JSON over a subprocess)
# ---------------------------------------------------------------------------
class WorkerClient:
    """A JSON-line RPC client around a persistent worker process.

    The worker owns one engine database (idalib and PyGhidra can only host a
    single primary program per process). The server keeps one worker per open
    database, which is the Nexus-style lease unit.
    """

    def __init__(
        self,
        argv: list[str],
        name: str,
        stderr_path: str | Path,
        cwd: str | Path | None = None,
        env: dict[str, str] | None = None,
        startup_timeout: float = 300.0,
    ):
        self.name = name
        self.argv = argv
        self._next_id = 1
        self._lock = threading.Lock()
        self._stderr_path = Path(stderr_path)
        self._stderr_path.parent.mkdir(parents=True, exist_ok=True)
        self._stderr_fh = self._stderr_path.open("ab")
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_fh,
            cwd=str(cwd) if cwd else None,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self._responses: "queue.Queue[dict[str, Any]]" = queue.Queue()
        self._alive = True
        self._startup_timeout = startup_timeout
        self._reader = threading.Thread(target=self._read_loop, name=f"{name}-reader", daemon=True)
        self._reader.start()

    # -- io --------------------------------------------------------------
    def wait_ready(self, timeout: float | None = None) -> Any:
        """Read the worker's startup handshake (id=0)."""
        deadline = time.time() + (timeout or self._startup_timeout)
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                raise UrmError("TIMEOUT", f"{self.name} worker did not become ready",
                               "check the worker stderr log", retryable=True,
                               detail=self.stderr_tail())
            try:
                msg = self._responses.get(timeout=min(remain, 5.0))
            except queue.Empty:
                if self._proc.poll() is not None:
                    raise UrmError("ENGINE_CRASHED", f"{self.name} worker exited during startup",
                                   "check the worker stderr log", detail=self.stderr_tail())
                continue
            if msg.get("__eof__"):
                raise UrmError("ENGINE_CRASHED", f"{self.name} worker exited during startup",
                               "check the worker stderr log", detail=self.stderr_tail())
            if msg.get("id") != 0:
                continue
            if not msg.get("ok", False):
                err = msg.get("error") or {}
                raise UrmError(err.get("code", "DB_NOT_OPEN"),
                               err.get("message", "worker failed to open database"),
                               err.get("suggested_fix"),
                               bool(err.get("retryable", False)),
                               err.get("detail"))
            return msg.get("result")

    def _read_loop(self) -> None:
        assert self._proc.stdout is not None
        for line in self._proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            self._responses.put(msg)
        self._alive = False
        self._responses.put({"__eof__": True})

    def call(self, op: str, timeout: float | None = None, **args: Any) -> Any:
        with self._lock:
            if not self._alive:
                raise UrmError("ENGINE_CRASHED", f"{self.name} worker is not running",
                               "re-open the database with db_open", retryable=False,
                               detail=self.stderr_tail())
            req_id = self._next_id
            self._next_id += 1
            payload = json.dumps({"id": req_id, "op": op, "args": args}, ensure_ascii=False)
            try:
                assert self._proc.stdin is not None
                self._proc.stdin.write(payload + "\n")
                self._proc.stdin.flush()
            except Exception as exc:
                raise UrmError("ENGINE_CRASHED", f"failed to send to {self.name}: {exc}",
                               "re-open the database", detail=self.stderr_tail())
            deadline = time.time() + (timeout or 600)
            while True:
                remain = deadline - time.time()
                if remain <= 0:
                    raise UrmError("TIMEOUT", f"{self.name} did not answer {op!r} within {timeout or 600}s",
                                   "retry with a larger timeout or simplify the request", retryable=True)
                try:
                    msg = self._responses.get(timeout=min(remain, 5.0))
                except queue.Empty:
                    continue
                if msg.get("__eof__"):
                    self._alive = False
                    raise UrmError("ENGINE_CRASHED", f"{self.name} worker exited",
                                   "check the worker stderr log and re-open the database",
                                   detail=self.stderr_tail())
                if msg.get("id") != req_id:
                    continue
                if not msg.get("ok", False):
                    err = msg.get("error") or {}
                    raise UrmError(
                        err.get("code", "INTERNAL"),
                        err.get("message", "worker error"),
                        err.get("suggested_fix"),
                        bool(err.get("retryable", False)),
                        err.get("detail"),
                    )
                return msg.get("result")

    def notify(self, op: str, **args: Any) -> None:
        with self._lock:
            if not self._alive:
                return
            try:
                assert self._proc.stdin is not None
                self._proc.stdin.write(json.dumps({"id": 0, "op": op, "args": args}) + "\n")
                self._proc.stdin.flush()
            except Exception:
                pass

    def stderr_tail(self, lines: int = 15) -> str:
        try:
            text = self._stderr_path.read_text(encoding="utf-8", errors="replace")
            return "\n".join(text.splitlines()[-lines:])
        except Exception:
            return ""

    @property
    def alive(self) -> bool:
        return self._alive and self._proc.poll() is None

    def close(self, timeout: float = 10.0) -> None:
        try:
            if self.alive:
                try:
                    self.call("close", timeout=timeout)
                except Exception:
                    pass
        finally:
            try:
                self._proc.terminate()
            except Exception:
                pass
            try:
                self._proc.wait(timeout=timeout)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            try:
                self._stderr_fh.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Engine protocol
# ---------------------------------------------------------------------------
@dataclass
class EngineCapability:
    redesign: str | None = None
    decompiler: bool = False
    decompiler_note: str = ""
    structs: bool = False
    types: bool = False
    signatures: str = "none"  # flirt | functionid | none
    xrefs: bool = True
    search: bool = True
    patching: bool = True
    scripting: bool = True
    headless: bool = True

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class EngineInfo:
    engine: str
    path: str
    image_base: int = 0
    arch: str | None = None
    bits: int | None = None
    functions: int | None = None
    sha256: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = self.__dict__.copy()
        d["sha256_short"] = (self.sha256 or "")[:16]
        return d


class AnalysisEngine(abc.ABC):
    """One engine instance bound to one open database."""

    name: str = "abstract"
    capabilities: EngineCapability = EngineCapability()

    @abc.abstractmethod
    def open(self, path: str, analyze: bool = True) -> EngineInfo: ...

    @abc.abstractmethod
    def close(self, save: bool = False) -> None: ...

    @abc.abstractmethod
    def info(self) -> EngineInfo: ...

    @abc.abstractmethod
    def functions(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict: ...

    @abc.abstractmethod
    def decompile(self, target: str | int) -> dict: ...

    @abc.abstractmethod
    def disasm(self, target: str | int, count: int = 20) -> dict: ...

    @abc.abstractmethod
    def strings(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict: ...

    @abc.abstractmethod
    def imports(self, offset: int = 0, limit: int = 100) -> dict: ...

    @abc.abstractmethod
    def exports(self, offset: int = 0, limit: int = 100) -> dict: ...

    @abc.abstractmethod
    def xrefs(self, target: str | int, direction: str = "to", limit: int = 50) -> dict: ...

    @abc.abstractmethod
    def search_bytes(self, pattern: str, limit: int = 20) -> dict: ...

    @abc.abstractmethod
    def search_text(self, text: str, limit: int = 20) -> dict: ...

    def types(self, offset: int = 0, limit: int = 50, filter: str | None = None) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} does not expose types",
                       "use engine=ida or engine=ghidra")

    def structs(self, offset: int = 0, limit: int = 50) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} does not expose structs",
                       "use engine=ida or engine=ghidra")

    def rename(self, target: str | int, new_name: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot rename",
                       "use engine=ida or engine=ghidra")

    def comment(self, target: str | int, text: str, repeatable: bool = False) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot comment",
                       "use engine=ida or engine=ghidra")

    def set_type(self, target: str | int, type_text: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot set types",
                       "use engine=ida or engine=ghidra")

    def patch_bytes(self, target: str | int, hex_bytes: str) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot patch")

    def save(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} cannot save")

    def raw(self, command: str) -> str:
        raise UrmError("CAPABILITY_UNSUPPORTED", f"{self.name} has no script escape hatch")

    def resolve_target(self, target: str | int) -> int:
        """Engines that support name resolution implement this."""
        raise UrmError("CAPABILITY_UNSUPPORTED", "target resolution not implemented")

    def status(self) -> dict:
        return {"engine": self.name, "capabilities": self.capabilities.to_dict()}


def parse_target(target: str | int) -> int | str:
    """Return an int address for hex strings/ints, else keep a symbol string."""
    if isinstance(target, int):
        return target
    t = str(target).strip()
    try:
        if t.lower().startswith("0x"):
            return int(t, 16)
        return int(t, 10)
    except ValueError:
        return t
