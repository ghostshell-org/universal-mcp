"""Frida tools (M7): spawn/attach/hook/intercept/stalker plus bounded tracing."""

from __future__ import annotations

import json
import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..errors import fail
from .common import error


HOOK_JS = r"""
var target = %(target_expr)s;
var meta = %(meta)s;
var hook = Interceptor.attach(target, {
  onEnter: function (args) {
    var rec = {event: "hook", phase: "enter", target: meta.label, args: []};
    for (var i = 0; i < %(nargs)d; i++) {
      try { rec.args.push(args[i].toString()); } catch (e) { rec.args.push("?"); }
    }
    rec.thread = Process.getCurrentThreadId();
    send(rec);
  },
  onLeave: function (retval) {
    send({event: "hook", phase: "leave", target: meta.label,
          ret: retval.toString(), thread: Process.getCurrentThreadId()});
  }
});
"""

RET_JS = r"""
var target = %(target_expr)s;
Interceptor.attach(target, {
  onLeave: function (retval) {
    send({event: "hook", phase: "leave", target: %(meta)s,
          ret: retval.toString(), thread: Process.getCurrentThreadId()});
  }
});
"""

STALKER_START_JS = r"""
if (globalThis.__urm_stalker) { send({event: "message", note: "stalker already running"}); }
else {
  globalThis.__urm_stalker_calls = [];
  Stalker.follow(Process.getCurrentThreadId(), {
    events: { call: true, ret: false, exec: false, block: false, compile: false },
    onReceive: function (events) {
      var calls = Stalker.parse(events, {annotate: false, stringify: false});
      calls.forEach(function (c) {
        if (c[0] === 'call') globalThis.__urm_stalker_calls.push(c[1].toString() + '->' + c[2].toString());
      });
    }
  });
  send({event: "message", note: "stalker started"});
}
"""

STALKER_STOP_JS = r"""
try { Stalker.unfollow(); Stalker.flush(); } catch (e) {}
send({event: "message", note: "stalker stopped",
      calls: (globalThis.__urm_stalker_calls || []).length});
globalThis.__urm_stalker = null;
"""

STALKER_DUMP_JS = r"""
send({event: "message", calls: (globalThis.__urm_stalker_calls || []).slice(0, 2000)});
"""


def register(mcp: FastMCP, ctx: AppContext) -> None:
    dm = ctx.dal

    def _frida_session(session_id: str):
        sess = dm.get(session_id)
        if sess.backend_name != "frida":
            raise RuntimeError("this tool needs a frida session: dbg_start/dbg_attach with backend='frida'")
        return sess

    @mcp.tool(name="frida_spawn",
              description="Spawn a process under Frida (dynamic instrumentation, no stepping). "
                          "Example: frida_spawn(path='C:/fixtures/app.exe')")
    def frida_spawn(path: str, args: list[str] | None = None,
                    cwd: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.start(path, backend="frida", args=args, cwd=cwd,
                            backend_options={"resume": False})
            return {"ok": True, "session_id": sess.id, "backend": "frida",
                    "pid": sess.backend.pid,
                    "note": "spawned suspended: set hooks now, then call dbg_continue to resume",
                    "next_actions": [{"tool": "frida_hook",
                                      "args": {"session_id": sess.id, "target": "main"}},
                                     {"tool": "dbg_continue", "args": {"session_id": sess.id}}]}
        except Exception as exc:
            return error("frida_spawn", exc)

    @mcp.tool(name="frida_attach",
              description="Attach Frida to a running process by pid or name.")
    def frida_attach(pid: int | None = None, name: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.attach(pid=pid, name=name, backend="frida")
            return {"ok": True, "session_id": sess.id, "backend": "frida", "pid": pid, "name": name}
        except Exception as exc:
            return error("frida_attach", exc)

    @mcp.tool(name="frida_hook",
              description="Hook a native function and stream args/return values as events. "
                          "Give module+symbol ('kernel32.dll','CreateFileW') or an absolute address. "
                          "Example: frida_hook(session_id=..., module='crackme.exe', target='check_pw', nargs=1)")
    def frida_hook(session_id: str, target: str, module: str | None = None,
                   nargs: int = 3, name: str | None = None, ret_only: bool = False) -> dict[str, Any]:
        try:
            sess = _frida_session(session_id)
            if module and str(target).lower().startswith("0x"):
                target_expr = f"Process.getModuleByName({json.dumps(module)}).base.add({target})"
                addr = f"{module}+{target}"
            elif module:
                addr = sess.backend._rpc("resolve", module, target)
                if not addr:
                    return fail("ADDR_NOT_FOUND", f"cannot resolve {module}!{target}",
                                "pass module + hex offset instead, or check mem_map")
                target_expr = f"ptr({json.dumps(str(addr))})"
            else:
                addr = target
                target_expr = f"ptr({json.dumps(str(target))})"
            label = f"{module}!{target}" if module else target
            tmpl = RET_JS if ret_only else HOOK_JS
            js = tmpl % {"target_expr": target_expr,
                         "meta": json.dumps({"label": label}),
                         "nargs": int(nargs)}
            script_name = name or f"hook_{label}_{int(time.time())}"
            sess.backend.load_script(script_name, js)
            return {"ok": True, "session_id": session_id, "script": script_name,
                    "address": addr, "hook": label,
                    "next_actions": [{"tool": "dbg_wait_event",
                                      "args": {"session_id": session_id, "timeout_s": 10}}]}
        except Exception as exc:
            return error("frida_hook", exc, session_id)

    @mcp.tool(name="frida_stalker",
              description="Stalker control: action=start|stop|dump. Records call edges on the current thread. "
                          "Use trace_report for coverage/timeline/export afterwards.")
    def frida_stalker(session_id: str, action: str = "start") -> dict[str, Any]:
        try:
            sess = _frida_session(session_id)
            js = {"start": STALKER_START_JS, "stop": STALKER_STOP_JS,
                  "dump": STALKER_DUMP_JS}.get(action)
            if not js:
                return fail("BAD_ARGS", f"unknown action {action!r}", "start|stop|dump")
            res = sess.backend._rpc("evaljs", js)
            ev = dm.wait_event(session_id, timeout_s=3)
            return {"ok": True, "session_id": session_id, "action": action,
                    "result": res, "event": ev.to_dict() if ev else None}
        except Exception as exc:
            return error("frida_stalker", exc, session_id)

    @mcp.tool(name="frida_eval",
              description="[ext=dbg] Evaluate JavaScript in the Frida target (escape hatch for anything "
                          "the hooks do not cover). Example: frida_eval(session_id=..., code='Process.arch')")
    def frida_eval(session_id: str, code: str) -> dict[str, Any]:
        try:
            sess = _frida_session(session_id)
            return {"ok": True, "session_id": session_id, **sess.backend.eval_js(code)}
        except Exception as exc:
            return error("frida_eval", exc, session_id)

    # ------------------------------------------------------------------
    # bounded tracing for non-Frida backends + report views
    # ------------------------------------------------------------------
    @mcp.tool(name="trace_control",
              description="Bounded instruction tracing. action=start|stop. mode=coverage records addresses "
                          "by stepping (gdb: slow, cap max_steps) or via Frida Stalker. "
                          "Example: trace_control(session_id=..., action='start', max_steps=300)")
    def trace_control(session_id: str, action: str = "start",
                      max_steps: int = 300) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            be = sess.backend
            if sess.backend_name == "frida":
                js = STALKER_START_JS if action == "start" else STALKER_STOP_JS
                res = be._rpc("evaljs", js)
                return {"ok": True, "session_id": session_id, "backend": "frida",
                        "action": action, "result": res}
            if action == "stop":
                return {"ok": True, "session_id": session_id, "action": "stop",
                        "note": "bounded stepping trace has no async stop; it completes synchronously"}
            if not be.capabilities.step:
                return fail("CAPABILITY_UNSUPPORTED", f"{sess.backend_name} cannot step",
                            "use a frida session with trace_control")
            trace = []
            steps = max(1, min(int(max_steps), 5000))
            for _ in range(steps):
                be.step("into")
                ev = dm.wait_event(session_id, timeout_s=2)
                pc = None
                try:
                    regs = be.reg_read(names=["rip", "eip"])
                    pc = (regs.get("registers") or {}).get("rip") or (regs.get("registers") or {}).get("eip")
                except Exception:
                    pass
                trace.append({"n": len(trace), "pc": pc,
                              "symbol": getattr(ev, "symbol", None) if ev else None,
                              "kind": getattr(ev, "kind", None) if ev else None})
                if ev is None or ev.kind in ("exit", "signal", "exception"):
                    break
            be._trace = trace
            return {"ok": True, "session_id": session_id, "backend": sess.backend_name,
                    "steps": len(trace), "trace": trace[:50],
                    "note": "bounded step trace; use trace_report(view='coverage'|'timeline')"}
        except Exception as exc:
            return error("trace_control", exc, session_id)

    @mcp.tool(name="trace_report",
              description="Report a trace: view=coverage (unique addresses + hit counts), timeline (ordered "
                          "events), or export (write JSON to the session artifact dir).")
    def trace_report(session_id: str, view: str = "coverage", limit: int = 100,
                     out_path: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            be = sess.backend
            trace = getattr(be, "_trace", None)
            if trace is None:
                events = [e.to_dict() for e in be.history]
                return {"ok": True, "session_id": session_id, "view": "events",
                        "events": events[-limit:], "total": len(events),
                        "note": "no _trace recorded; showing event history"}
            if view == "coverage":
                counts: dict[str, int] = {}
                for t in trace:
                    key = t.get("symbol") or t.get("pc") or "?"
                    counts[key] = counts.get(key, 0) + 1
                top = sorted(counts.items(), key=lambda kv: -kv[1])[:limit]
                return {"ok": True, "session_id": session_id, "view": "coverage",
                        "unique": len(counts), "top": [{"symbol": k, "hits": v} for k, v in top]}
            if view == "timeline":
                return {"ok": True, "session_id": session_id, "view": "timeline",
                        "timeline": trace[:limit], "total": len(trace)}
            if view == "export":
                path = sess.artifacts.dir / (out_path or "trace.json")
                path.write_text(json.dumps(trace, indent=2), encoding="utf-8")
                return {"ok": True, "session_id": session_id, "view": "export", "path": str(path)}
            return fail("BAD_ARGS", f"unknown view {view!r}", "coverage|timeline|export")
        except Exception as exc:
            return error("trace_report", exc, session_id)
