"""Frida dynamic-instrumentation backend (R13).

Frida is not a classic stepper: it supports attach/spawn, JS scripting, native
hooks, memory access and Stalker tracing. The DAL capability matrix says so.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path
from typing import Any

from ..errors import UrmError
from .protocol import BackendCapability, DebuggerBackend, SessionState, TargetState


BASE_JS = r"""
function urmExp(mod, name) {
  // Frida 17 removed the static Module.getExportByName
  try { if (Module.getExportByName) return Module.getExportByName(mod, name); } catch (e) {}
  try { return Process.getModuleByName(mod).getExportByName(name); } catch (e) {}
  return Module.getGlobalExportByName(name);
}
rpc.exports = {
  readmem: function (addr, size) {
    try {
      var p = ptr(addr);
      var buf = p.readByteArray(size);
      return Array.from(new Uint8Array(buf));
    } catch (e) { return null; }
  },
  writemem: function (addr, hexstr) {
    try {
      var p = ptr(addr);
      var bytes = [];
      for (var i = 0; i < hexstr.length; i += 2) bytes.push(parseInt(hexstr.substr(i,2),16));
      Memory.protect(p, bytes.length, 'rwx');
      p.writeByteArray(bytes);
      return true;
    } catch (e) { return false; }
  },
  modules: function () {
    return Process.enumerateModules().map(function (m) {
      return {name: m.name, base: m.base.toString(), size: m.size, path: m.path};
    });
  },
  ranges: function () {
    return Process.enumerateRanges('---').map(function (r) {
      return {base: r.base.toString(), size: r.size, protection: r.protection};
    });
  },
  threads: function () {
    return Process.enumerateThreads().map(function (t) {
      return {id: t.id, state: t.state, name: t.name || null};
    });
  },
  resolve: function (mod, name) {
    try {
      if (mod) return urmExp(mod, name).toString();
      var m = Process.getModuleByName(name);
      return m.base.toString();
    } catch (e) { return null; }
  },
  evaljs: function (code) {
    try { return {ok: true, result: String(eval(code))}; }
    catch (e) { return {ok: false, error: String(e)}; }
  }
};
"""


class FridaBackend(DebuggerBackend):
    name = "frida"
    capabilities = BackendCapability(
        step=False, step_out=False, hw_breakpoints=False, conditional_bp=False,
        watchpoints=False, mem_read=True, mem_write=True, registers_read=False,
        registers_write=False, threads=True, backtrace=True, locals=False,
        appcall=True, snapshots=False, tracing=True, remote=True, kernel=False,
        attach=True, spawn=True,
    )

    def __init__(self, artifacts_dir: str | Path, timeout: float = 30):
        super().__init__(artifacts_dir)
        self.timeout = timeout
        self.engine_name = "frida"
        self._frida = None
        self._device = None
        self._session = None
        self._script = None
        self._scripts: dict[str, Any] = {}
        self._spawned_pid: int | None = None

    def _fr(self):
        if self._frida is None:
            try:
                from .instr import load_instrumentation
                mod, engine = load_instrumentation()
            except Exception as exc:
                raise UrmError("BACKEND_MISSING",
                               f"frida/kestrel python bindings missing: {exc}",
                               "python scripts/fetch_tools.py --tools kestrel "
                               "(or pip install frida frida-tools)")
            self._frida = mod
            self.engine_name = engine
            self._device = mod.get_local_device()
        return self._frida

    def _load_base(self) -> None:
        self._script = self._session.create_script(BASE_JS)
        self._script.on("message", self._on_message)
        self._script.load()

    def _on_message(self, message, data) -> None:
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            if payload.get("event") == "hook":
                self.emit("hook", data=payload)
            else:
                self.emit("message", data=payload)
        elif message.get("type") == "error":
            self.emit("error", data={"description": message.get("description"),
                                     "stack": message.get("stack")})

    def _on_output(self, pid: int, fd: int, data: bytes) -> None:
        try:
            text = data.decode("utf-8", "replace")
        except Exception:
            text = repr(data)
        self.emit("output", data={"pid": pid, "fd": fd, "text": text[:4000]})

    def _rpc(self, name: str, *args: Any) -> Any:
        if not self._script:
            raise UrmError("ILLEGAL_STATE", "frida session is not ready")
        return self._script.exports_sync.__getattr__(name)(*args)

    # ------------------------------------------------------------------
    def start(self, program: str, args: list[str] | None = None, cwd: str | None = None,
              resume: bool = True) -> dict:
        fr = self._fr()
        argv = [str(Path(program).resolve())] + list(args or [])
        kwargs = {"cwd": cwd} if cwd else {}
        try:
            # stdio="pipe" is critical: the debuggee must never inherit the MCP
            # server's stdout, or its output corrupts the JSON-RPC stream.
            pid = self._device.spawn(argv, stdio="pipe", **kwargs)
        except Exception as exc:
            raise UrmError("INTERNAL", f"frida spawn failed: {exc}",
                           "on Windows, spawn requires the target executable and same bitness")
        try:
            self._device.on("output", self._on_output)
        except Exception:
            pass
        self._spawned_pid = pid
        self._session = self._device.attach(pid)
        self._load_base()
        self.program = str(Path(program).resolve())
        self.pid = pid
        if resume:
            self._device.resume(pid)
            self.session_state = SessionState.RUNNING
            self.target_state = TargetState.RUNNING
        else:
            self.session_state = SessionState.LOADED
            self.target_state = TargetState.LOADED
        self.emit("started", data={"pid": pid, "resumed": resume})
        return {"program": self.program, "pid": pid, "backend": self.name,
                "resumed": resume, "state": self.status()}

    def attach(self, pid: int | None = None, name: str | None = None) -> dict:
        self._fr()
        try:
            target = pid if pid is not None else name
            self._session = self._device.attach(target)
        except Exception as exc:
            raise UrmError("NOT_FOUND", f"frida attach failed: {exc}", "check the pid/name")
        self._load_base()
        self.pid = pid
        self.program = name
        self.session_state = SessionState.PAUSED
        self.target_state = TargetState.PAUSED
        self.emit("attached", data={"pid": pid, "name": name})
        return {"pid": pid, "name": name, "backend": self.name, "state": self.status()}

    def detach(self) -> dict:
        try:
            if self._session:
                self._session.detach()
        finally:
            self.session_state = SessionState.TERMINATED
            self.emit("detached")
        return {"detached": True, "state": self.status()}

    def kill(self) -> dict:
        try:
            if self._spawned_pid is not None:
                self._device.kill(self._spawned_pid)
            elif self.pid is not None:
                self._device.kill(self.pid)
        except Exception:
            pass
        self.session_state = SessionState.TERMINATED
        self.target_state = TargetState.EXITED
        self.emit("killed")
        return {"killed": True, "state": self.status()}

    def continue_(self) -> dict:
        if self._spawned_pid is not None:
            self._device.resume(self._spawned_pid)
        self.session_state = SessionState.RUNNING
        self.target_state = TargetState.RUNNING
        return {"continued": True, "state": self.status()}

    def pause(self) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", "frida cannot pause a process",
                       "use your hooks/stalker to intercept; or use gdb/x64dbg for stepping")

    # -- memory ---------------------------------------------------------
    def mem_read(self, address: str | int, size: int = 64, fmt: str = "both") -> dict:
        addr = int(address, 0) if isinstance(address, str) else int(address)
        data = self._rpc("readmem", addr, int(size))
        if data is None:
            raise UrmError("ADDR_NOT_IN_MODULE", f"frida cannot read {hex(addr)}")
        raw = bytes(data)
        out = {"address": hex(addr), "size": len(raw), "hex": raw.hex()}
        if fmt in ("ascii", "both"):
            out["ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
        if fmt == "raw":
            out["bytes"] = list(raw)
        return out

    def mem_write(self, address: str | int, hex_bytes: str) -> dict:
        addr = int(address, 0) if isinstance(address, str) else int(address)
        ok = self._rpc("writemem", addr, hex_bytes.replace(" ", ""))
        return {"address": hex(addr), "written": bool(ok)}

    def mem_modules(self) -> dict:
        mods = self._rpc("modules") or []
        return {"modules": [{"name": m["name"], "addr": m["base"], "addr_int": int(m["base"], 16),
                             "size": m["size"], "path": m["path"]} for m in mods],
                "total": len(mods)}

    def mem_map(self) -> dict:
        ranges = self._rpc("ranges") or []
        return {"ranges": ranges, "total": len(ranges)}

    def thread_list(self) -> dict:
        th = self._rpc("threads") or []
        return {"threads": th, "total": len(th)}

    def thread_switch(self, thread_id: int) -> dict:
        raise UrmError("CAPABILITY_UNSUPPORTED", "frida has no per-thread select",
                       "use Stalker/thread ids from thread_list")

    def backtrace(self, depth: int = 20) -> dict:
        out = self._rpc("evaljs", "Thread.backtrace().map(String).join('\\n')")
        if not out or not out.get("ok"):
            return {"frames": [], "note": "frida Thread.backtrace needs a JS thread context"}
        frames = [ln for ln in (out.get("result") or "").splitlines() if ln]
        return {"frames": frames[:depth], "total": len(frames)}

    def evaluate(self, expression: str) -> dict:
        return self._rpc("evaljs", expression) or {}

    # -- frida-specific -------------------------------------------------
    def load_script(self, name: str, source: str) -> dict:
        script = self._session.create_script(source)
        script.on("message", self._on_message)
        script.load()
        self._scripts[name] = script
        return {"script": name, "loaded": True}

    def unload_script(self, name: str) -> dict:
        s = self._scripts.pop(name, None)
        if s:
            try:
                s.unload()
            except Exception:
                pass
        return {"script": name, "unloaded": s is not None}

    def call_script(self, name: str, export: str, *args: Any) -> Any:
        """Call an rpc export on a NAMED script (scripts are isolated realms)."""
        s = self._scripts.get(name)
        if not s:
            raise UrmError("NOT_FOUND", f"no frida script {name!r}",
                           "load it first (frida_hook / anti_bypass)")
        try:
            return getattr(s.exports_sync, export)(*args)
        except Exception as exc:
            raise UrmError("INTERNAL", f"script rpc {name}.{export} failed: {exc}")

    def eval_js(self, code: str) -> dict:
        return self._rpc("evaljs", code) or {}

    def status(self) -> dict[str, Any]:
        st = super().status()
        st["alive"] = self._session is not None
        st["scripts"] = list(self._scripts.keys())
        st["spawned_pid"] = self._spawned_pid
        return st

    def close(self) -> None:
        # Replace message handlers with no-ops BEFORE detaching so the engine
        # never invokes a dead callback during/after teardown (seen on
        # kestrel at interpreter shutdown). Do NOT call script.unload() — it
        # can deadlock the runtime; detach alone tears the scripts down.
        for sc in [self._script, *self._scripts.values()]:
            try:
                if sc is not None:
                    sc.on("message", lambda message, data: None)
            except Exception:
                pass
        try:
            if self._session:
                self._session.detach()
        except Exception:
            pass
        self._script = None
        self._scripts.clear()
        self._session = None
