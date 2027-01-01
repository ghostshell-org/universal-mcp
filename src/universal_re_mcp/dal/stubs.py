"""Backend placeholders that report exactly what is missing (R14/R18 honesty).

These are real classes implementing the DAL protocol; they raise structured
BACKEND_MISSING errors instead of pretending to work. Wire them up fully when
the plugin/tool is present on the host.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebuggerBackend


class _Unavailable(DebuggerBackend):
    name = "unavailable"
    hint = "install the backend dependencies"
    capabilities = BackendCapability()

    def __init__(self, artifacts_dir: str | Path, **kw: Any):
        super().__init__(artifacts_dir)
        self.extra = kw

    def _raise(self):
        raise UrmError("BACKEND_MISSING", f"{self.name} backend is not available on this host",
                       self.hint)

    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        self._raise()

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        self._raise()

    def detach(self) -> dict:
        self._raise()

    def kill(self) -> dict:
        self._raise()

    def continue_(self) -> dict:
        self._raise()

    def pause(self) -> dict:
        self._raise()

    def close(self) -> None:
        return None


class X64dbgBackend(_Unavailable):
    name = "x64dbg"
    hint = ("build/install the x64dbg-automate plugin into "
            "x64dbg/release/x64/plugins and `pip install x64dbg-automate pyzmq msgpack`; "
            "see https://github.com/dariushoule/x64dbg-automate")
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, appcall=True,
        snapshots=True, tracing=False, remote=False, kernel=False,
    )


class WindbgBackend(_Unavailable):
    name = "windbg"
    hint = ("install CDB via `winget install Microsoft.WinDbg` or the Windows SDK "
            "'Debugging Tools for Windows', then set URM_CDB to cdb.exe")
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=True, snapshots=True, tracing=False, remote=True, kernel=True,
    )


class IdaNativeBackend(_Unavailable):
    name = "ida-native"
    hint = ("launch IDA Pro with plugin/ida_universal_bridge.py installed "
            "(RPC on 127.0.0.1:13370), then attach")
    capabilities = BackendCapability(
        step=True, step_out=True, hw_breakpoints=True, conditional_bp=True,
        watchpoints=True, mem_read=True, mem_write=True, registers_read=True,
        registers_write=True, threads=True, backtrace=True, locals=True,
        appcall=True, snapshots=False, tracing=True, remote=True, kernel=False,
    )

    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None) -> dict:
        # The GUI bridge cannot spawn; it can only attach to a session IDA owns.
        raise UrmError("BACKEND_MISSING", "ida-native cannot spawn processes from headless mode",
                       "open the target in IDA and use the GUI bridge (attach)")
