"""IDA GUI bridge plugin for universal-re-mcp (M5).

Install:
    copy this file into %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
    restart IDA; the bridge starts automatically when a database is open.
    RPC endpoint: http://127.0.0.1:13370/rpc (JSON POST)

The plugin runs an HTTP server on a daemon thread; every IDA API call is
marshalled to the main thread with ida_kernwin.execute_sync, which is required
by IDA's threading model.
"""

from __future__ import annotations

import json
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import idaapi
import ida_kernwin

PORT = 13370


def _sync(fn, write: bool = False):
    """Run fn on the IDA main thread and return its result."""
    result: dict = {}

    def wrapper():
        try:
            result["value"] = fn()
        except Exception as exc:  # noqa: BLE001
            result["error"] = f"{type(exc).__name__}: {exc}"
        return 0

    flags = ida_kernwin.MFF_WRITE if write else ida_kernwin.MFF_READ
    ida_kernwin.execute_sync(wrapper, flags)
    if "error" in result:
        raise RuntimeError(result["error"])
    return result.get("value")


# ---------------------------------------------------------------------------
# Operations (run on the IDA main thread)
# ---------------------------------------------------------------------------
def op_ping():
    return {"ok": True, "ida": idaapi.get_kernel_version(), "input": idaapi.get_input_file_path()}


def op_state():
    import ida_auto
    import ida_funcs
    import ida_kernwin
    return {
        "input": idaapi.get_input_file_path(),
        "imagebase": idaapi.get_imagebase(),
        "screen_ea": ida_kernwin.get_screen_ea(),
        "functions": ida_funcs.get_func_qty(),
        "auto_ok": ida_auto.auto_wait(),
    }


def op_cmd(command: str):
    return {"result": idaapi.execute_command(command)}


def op_eval(expression: str):
    import idc
    return {"value": idc.eval_idc(expression)}


def op_py(code: str):
    import contextlib
    import io
    buf = io.StringIO()
    ns = {"__name__": "__bridge__", "result": None}
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        exec(compile(code, "<bridge>", "exec"), ns)  # noqa: S102
    return {"output": buf.getvalue(), "result": ns.get("result")}


def op_decompile(ea: int):
    import ida_hexrays
    import ida_funcs
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays not available")
    f = ida_funcs.get_func(ea)
    if not f:
        raise RuntimeError(f"no function at {ea:#x}")
    cf = ida_hexrays.decompile(f.start_ea)
    return {"ea": f.start_ea, "name": ida_funcs.get_func_name(f.start_ea), "text": str(cf)}


def op_disasm(ea: int, count: int = 20):
    import ida_bytes
    import ida_lines
    import idc
    out = []
    cur = ea
    for _ in range(count):
        out.append({"ea": cur, "text": ida_lines.tag_remove(idc.generate_disasm_line(cur, 0))})
        cur += ida_bytes.get_item_size(cur) or 1
    return {"instructions": out}


def op_resolve(name: str):
    import ida_name
    import idaapi as api
    ea = ida_name.get_name_ea(api.BADADDR, name)
    if ea == api.BADADDR:
        raise RuntimeError(f"cannot resolve {name}")
    return {"ea": ea}


def op_rename(ea: int, new_name: str):
    import ida_name
    ok = ida_name.set_name(ea, new_name, ida_name.SN_CHECK | ida_name.SN_NOWARN)
    if not ok:
        raise RuntimeError("rename failed")
    return {"ea": ea, "new_name": new_name}


def op_comment(ea: int, text: str):
    import ida_bytes
    return {"ok": bool(ida_bytes.set_cmt(ea, text, 0))}


def op_breakpoints():
    import ida_dbg
    bps = []
    for i in range(ida_dbg.get_bpt_qty()):
        bpt = ida_dbg.bpt_t()
        if ida_dbg.get_bpt(i, bpt):
            bps.append({"ea": bpt.ea, "enabled": bool(bpt.enabled), "type": bpt.type})
    return {"breakpoints": bps}


def op_bp_add(ea: int):
    import ida_dbg
    ok = ida_dbg.add_bpt(ea, 0, ida_dbg.BPT_SOFT)
    return {"added": bool(ok), "ea": ea}


def op_bp_del(ea: int):
    import ida_dbg
    ok = ida_dbg.del_bpt(ea)
    return {"deleted": bool(ok), "ea": ea}


def op_run_to(ea: int):
    import ida_dbg
    return {"ok": bool(ida_dbg.run_to(ea))}


def op_continue():
    import ida_dbg
    return {"ok": bool(ida_dbg.continue_process())}


def op_step(mode: str = "into"):
    import ida_dbg
    if mode == "into":
        ida_dbg.step_into()
    elif mode == "over":
        ida_dbg.step_over()
    elif mode == "out":
        ida_dbg.step_until_ret()
    return {"step": mode}


def op_regs():
    import ida_dbg
    import ida_idd
    out = {}
    # generic: use dbg registers via ida_idd
    for i in range(16):
        pass
    return {"note": "use op_py with ida_dbg.get_reg_val for custom registers"}


def op_mem_read(ea: int, size: int):
    import ida_bytes
    data = ida_bytes.get_bytes(ea, size) or b""
    return {"ea": ea, "size": len(data), "hex": data.hex()}


def op_appcall(ea: int, args: list | None = None, timeout_ms: int = 5000):
    import ida_idd
    import ida_dbg
    # ida_idd.appcall is available when the debugger is active
    try:
        fn = ida_idd.appcall.proto(ea)
        if fn is None:
            raise RuntimeError("cannot build appcall proto")
        val = fn(*(args or []))
        return {"retval": int(val) if val is not None else None}
    except Exception as exc:
        raise RuntimeError(f"appcall failed: {exc}")


OPS = {
    "ping": lambda a: op_ping(),
    "state": lambda a: op_state(),
    "cmd": lambda a: op_cmd(a["command"]),
    "eval": lambda a: op_eval(a["expression"]),
    "py": lambda a: op_py(a["code"]),
    "decompile": lambda a: op_decompile(int(a["ea"])),
    "disasm": lambda a: op_disasm(int(a["ea"]), int(a.get("count", 20))),
    "resolve": lambda a: op_resolve(a["name"]),
    "rename": lambda a: op_rename(int(a["ea"]), a["new_name"]),
    "comment": lambda a: op_comment(int(a["ea"]), a.get("text", "")),
    "breakpoints": lambda a: op_breakpoints(),
    "bp_add": lambda a: op_bp_add(int(a["ea"])),
    "bp_del": lambda a: op_bp_del(int(a["ea"])),
    "run_to": lambda a: op_run_to(int(a["ea"])),
    "continue": lambda a: op_continue(),
    "step": lambda a: op_step(a.get("mode", "into")),
    "mem_read": lambda a: op_mem_read(int(a["ea"]), int(a.get("size", 64))),
    "appcall": lambda a: op_appcall(int(a["ea"]), a.get("args"), int(a.get("timeout_ms", 5000))),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/health"):
            try:
                self._send(200, _sync(op_ping))
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})
            return
        self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        if not self.path.startswith("/rpc"):
            self._send(404, {"ok": False, "error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length) or b"{}")
            op = req.get("op")
            args = req.get("args") or {}
            fn = OPS.get(op)
            if not fn:
                self._send(400, {"ok": False, "error": f"unknown op {op!r}"})
                return
            write_ops = {"rename", "comment", "bp_add", "bp_del", "run_to", "continue", "step", "py", "cmd", "appcall"}
            value = _sync(lambda: fn(args), write=op in write_ops)
            self._send(200, {"ok": True, "result": value})
        except Exception as exc:
            self._send(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                             "trace": traceback.format_exc()[-1500:]})


class UniversalBridgePlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_PROC | idaapi.PLUGIN_FIX
    comment = "universal-re-mcp GUI bridge"
    help = "agent RPC bridge on 127.0.0.1:13370"
    wanted_name = "Universal RE Bridge"
    wanted_hotkey = ""

    def __init__(self):
        super().__init__()
        self.thread = None
        self.server = None

    def init(self):
        self.start_server()
        return idaapi.PLUGIN_KEEP

    def start_server(self):
        if self.server:
            return
        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
        except OSError:
            return
        self.thread = threading.Thread(target=self.server.serve_forever, name="urm-bridge", daemon=True)
        self.thread.start()
        print(f"[universal-re-mcp] GUI bridge listening on 127.0.0.1:{PORT}")

    def run(self, arg):
        self.start_server()

    def term(self):
        if self.server:
            self.server.shutdown()
            self.server = None


def PLUGIN_ENTRY():
    return UniversalBridgePlugin()
