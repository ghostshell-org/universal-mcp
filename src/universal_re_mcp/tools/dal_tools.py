"""Debugger tools (ext=dbg): dbg_*, bp_*, reg_*, mem_*, thread_*, stack_*, evt_*.

Every response carries session_state and target_state (R17). Event-driven by
design: use dbg_wait_event instead of polling (R16).
"""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from ..dal.capabilities import check as cap_check
from ..dal.capabilities import get_matrix
from ..errors import fail
from .common import error


def _resp(sess, **payload) -> dict[str, Any]:
    st = sess.backend.status()
    out = {"ok": True, "session_id": sess.id, "backend": sess.backend_name,
           "session_state": st["session_state"], "target_state": st["target_state"]}
    out.update(payload)
    return out


def _event(ev) -> dict | None:
    return ev.to_dict() if ev else None


def register(mcp: FastMCP, ctx: AppContext) -> None:
    dm = ctx.dal

    # ------------------------------------------------------------------
    @mcp.tool(name="dbg_capabilities",
              description="Debugger capability matrix: which backend supports step, watchpoints, "
                          "memory writes, appcall, tracing, kernel... Use before relying on a feature.")
    def dbg_capabilities(backend: str | None = None, feature: str | None = None) -> dict[str, Any]:
        if backend and feature:
            return {"ok": True, **cap_check(backend, feature)}
        return {"ok": True, "matrix": get_matrix(dm.availability()), "backends": dm.availability()}

    @mcp.tool(name="dbg_use_backend",
              description="Recommend a debugger backend for a target (or an attach-by-name), with rationale.")
    def dbg_use_backend(path: str | None = None, attach_name: str | None = None,
                        backend: str = "auto") -> dict[str, Any]:
        try:
            chosen, why = dm.choose_backend(path, backend, attach_name=attach_name)
            return {"ok": True, "recommended": chosen, "rationale": why,
                    "available": dm.availability()}
        except Exception as exc:
            return error("dbg_use_backend", exc)

    @mcp.tool(name="dbg_start",
              description="Spawn and debug a program. backend=auto picks the best available "
                          "(x64dbg > windbg > gdb > frida). Returns session_id; the target stops at main. "
                          "Example: dbg_start(path='C:/fixtures/crackme.exe')")
    def dbg_start(path: str, backend: str = "auto", args: list[str] | None = None,
                  cwd: str | None = None) -> dict[str, Any]:
        try:
            from pathlib import Path as _P
            for pattern in ctx.cfg.allow_exec_globs:
                if _P(path).match(pattern):
                    break
            else:
                return fail("SAFETY_BLOCKED", f"{path} is not allowed by --allow-exec-glob",
                            f"allowed patterns: {ctx.cfg.allow_exec_globs}")
            sess = dm.start(path, backend=backend, args=args, cwd=cwd)
            ctx.audit("dbg_start", {"path": path, "backend": backend}, sess.id, "OK", "mutate-target")
            return _resp(sess, next_actions=[
                {"tool": "bp_add", "args": {"session_id": sess.id, "addresses": ["main"]}},
                {"tool": "dbg_continue", "args": {"session_id": sess.id}},
                {"tool": "dbg_wait_event", "args": {"session_id": sess.id}},
            ])
        except Exception as exc:
            return error("dbg_start", exc)

    @mcp.tool(name="dbg_attach", description="Attach to a running process by pid or name.")
    def dbg_attach(pid: int | None = None, name: str | None = None,
                   backend: str = "auto") -> dict[str, Any]:
        try:
            sess = dm.attach(pid=pid, name=name, backend=backend)
            ctx.audit("dbg_attach", {"pid": pid, "name": name, "backend": backend},
                      sess.id, "OK", "mutate-target")
            return _resp(sess, next_actions=[{"tool": "dbg_wait_event", "args": {"session_id": sess.id}}])
        except Exception as exc:
            return error("dbg_attach", exc)

    @mcp.tool(name="dbg_list",
              description="List debug sessions, or pass session_id for full state of one session.")
    def dbg_list(session_id: str | None = None) -> dict[str, Any]:
        if session_id:
            try:
                sess = dm.get(session_id)
                return _resp(sess, status=sess.backend.status(),
                             artifacts=str(sess.artifacts.dir))
            except Exception as exc:
                return error("dbg_list", exc, session_id)
        return {"ok": True, "sessions": dm.list(), "total": len(dm.list())}

    @mcp.tool(name="dbg_continue",
              description="Continue execution. wait_s>0 blocks until the next STOP event (breakpoint-hit, "
                          "exit, signal, exception) and returns it; other events stay queued. "
                          "Example: dbg_continue(session_id=..., wait_s=10)")
    def dbg_continue(session_id: str, wait_s: float = 0,
                     filter: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            sess.backend.continue_()
            kinds = [k.strip() for k in filter.split(",")] if filter else \
                ["breakpoint-hit", "exit", "signal", "exception", "paused"]
            ev = dm.wait_event(session_id, timeout_s=wait_s, kinds=kinds) if wait_s > 0 else None
            return _resp(sess, event=_event(ev), timed_out=(wait_s > 0 and ev is None),
                         next_actions=[{"tool": "dbg_wait_event", "args": {"session_id": session_id}},
                                       {"tool": "reg_read", "args": {"session_id": session_id}}])
        except Exception as exc:
            return error("dbg_continue", exc, session_id)

    @mcp.tool(name="dbg_pause", description="Interrupt a running target.")
    def dbg_pause(session_id: str) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            sess.backend.pause()
            return _resp(sess)
        except Exception as exc:
            return error("dbg_pause", exc, session_id)

    @mcp.tool(name="dbg_step",
              description="Step the target: mode=into|over|out, count=N. Waits for the stop after each step. "
                          "Example: dbg_step(session_id=..., mode='over', count=3)")
    def dbg_step(session_id: str, mode: str = "into", count: int = 1) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            events = []
            stop_kinds = ["breakpoint-hit", "exit", "signal", "exception", "paused"]
            for _ in range(max(1, min(count, 100))):
                sess.backend.step(mode)
                ev = dm.wait_event(session_id, timeout_s=10, kinds=stop_kinds)
                events.append(_event(ev))
                if ev is None or ev.kind in ("exit", "signal"):
                    break
            return _resp(sess, events=events,
                         next_actions=[{"tool": "reg_read", "args": {"session_id": session_id}},
                                       {"tool": "stack_backtrace", "args": {"session_id": session_id}}])
        except Exception as exc:
            return error("dbg_step", exc, session_id)

    @mcp.tool(name="dbg_run_to", description="Run until an address/symbol (temporary breakpoint).")
    def dbg_run_to(session_id: str, address: str) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            res = sess.backend.run_to(address)
            ev = dm.wait_event(session_id, timeout_s=15)
            return _resp(sess, run_to=res, event=_event(ev))
        except Exception as exc:
            return error("dbg_run_to", exc, session_id)

    @mcp.tool(name="dbg_wait_event",
              description="Wait for the next structured debug event: breakpoint-hit, module-load, "
                          "thread-create, exit, signal, exception. filter is a comma list of kinds. "
                          "Never poll dbg_continue in a loop; wait here instead. "
                          "Example: dbg_wait_event(session_id=..., timeout_s=15, filter='breakpoint-hit')")
    def dbg_wait_event(session_id: str, timeout_s: float = 10,
                       filter: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            kinds = [k.strip() for k in filter.split(",")] if filter else None
            ev = dm.wait_event(session_id, timeout_s=timeout_s, kinds=kinds)
            return _resp(sess, event=_event(ev), timed_out=ev is None,
                         next_actions=([{"tool": "reg_read", "args": {"session_id": session_id}},
                                        {"tool": "mem_read", "args": {"session_id": session_id,
                                                                      "address": hex(ev.addr) if ev and ev.addr else "rip"}}]
                                       if ev else [{"tool": "dbg_continue", "args": {"session_id": session_id}}]))
        except Exception as exc:
            return error("dbg_wait_event", exc, session_id)

    @mcp.tool(name="dbg_exit",
              description="End a debug session: mode=detach (leave target running) or kill (terminate it). "
                          "kill requires --unsafe and confirm=true.")
    def dbg_exit(session_id: str, mode: str = "detach", confirm: bool = False) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            if mode == "kill":
                ctx.require_unsafe("killing the debuggee")
                if not confirm:
                    return fail("SAFETY_BLOCKED", "kill requires confirm=true", "pass confirm=true")
                res = sess.backend.kill()
            else:
                res = sess.backend.detach()
            ctx.audit("dbg_exit", {"mode": mode}, session_id, "OK", "dangerous" if mode == "kill" else "safe")
            out = _resp(sess, result=res)
            dm.close(session_id)
            return out
        except Exception as exc:
            return error("dbg_exit", exc, session_id)

    # ------------------------------------------------------------------
    # breakpoints
    # ------------------------------------------------------------------
    @mcp.tool(name="bp_add",
              description="Set one or many breakpoints. addresses is a list of hex/symbols. "
                          "kind=sw|hw, condition is a GDB expression. "
                          "Example: bp_add(session_id=..., addresses=['check_pw'], kind='sw')")
    def bp_add(session_id: str, addresses: list[str], kind: str = "sw",
               condition: str | None = None, hit_count: int | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            out = []
            for a in addresses:
                out.append(sess.backend.bp_add(a, kind=kind, condition=condition,
                                               hit_count=hit_count))
            ctx.audit("bp_add", {"addresses": addresses, "kind": kind, "condition": condition},
                      session_id, "OK", "mutate-target")
            sess.artifacts.event("bp_add", summary=f"{len(out)} breakpoints", addresses=addresses)
            return _resp(sess, breakpoints=out, count=len(out),
                         next_actions=[{"tool": "dbg_continue", "args": {"session_id": session_id}},
                                       {"tool": "dbg_wait_event", "args": {"session_id": session_id}}])
        except Exception as exc:
            return error("bp_add", exc, session_id)

    @mcp.tool(name="bp_list", description="List breakpoints with addresses, hit counts, conditions and enabled state.")
    def bp_list(session_id: str) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            return _resp(sess, **sess.backend.bp_list())
        except Exception as exc:
            return error("bp_list", exc, session_id)

    @mcp.tool(name="bp_control",
              description="Delete/enable/disable/toggle breakpoints. action=delete|enable|disable|toggle. "
                          "Example: bp_control(session_id=..., action='delete', bp_ids=[1,2])")
    def bp_control(session_id: str, action: str, bp_ids: list[int]) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            results = []
            for bid in bp_ids:
                if action == "delete":
                    results.append(sess.backend.bp_delete(bid))
                elif action == "enable":
                    results.append(sess.backend.bp_toggle(bid, True))
                elif action == "disable":
                    results.append(sess.backend.bp_toggle(bid, False))
                elif action == "toggle":
                    results.append(sess.backend.bp_toggle(bid, None))
                else:
                    return fail("BAD_ARGS", f"unknown action {action!r}", "delete|enable|disable|toggle")
            ctx.audit("bp_control", {"action": action, "bp_ids": bp_ids}, session_id, "OK", "mutate-target")
            return _resp(sess, results=results)
        except Exception as exc:
            return error("bp_control", exc, session_id)

    @mcp.tool(name="bp_on_module_load",
              description="Set a pending breakpoint that resolves when a module loads (ASLR/rebase-safe). "
                          "module may be a DLL name; symbol is the export/function. "
                          "Example: bp_on_module_load(session_id=..., module='target.dll', symbol='decrypt')")
    def bp_on_module_load(session_id: str, module: str, symbol: str | None = None,
                          offset: int = 0) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            expr = f"{module}!{symbol}" if symbol else f"{module}+{hex(offset)}"
            res = sess.backend.bp_add(expr, kind="sw")
            return _resp(sess, breakpoint=res, pending=True,
                         note="gdb resolves module!symbol when the module is loaded; "
                              "module-load events are surfaced by dbg_wait_event",
                         next_actions=[{"tool": "dbg_wait_event",
                                        "args": {"session_id": session_id, "filter": "module-load"}}])
        except Exception as exc:
            return error("bp_on_module_load", exc, session_id)

    # ------------------------------------------------------------------
    # registers
    # ------------------------------------------------------------------
    @mcp.tool(name="reg_read",
              description="Read registers. which=gp (general purpose), all, or names=['rip','rcx']. "
                          "Example: reg_read(session_id=..., names=['rip','rcx','rsp'])")
    def reg_read(session_id: str, names: list[str] | None = None,
                 which: str = "gp") -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            res = sess.backend.reg_read(names=names, which=which)
            return _resp(sess, **res)
        except Exception as exc:
            return error("reg_read", exc, session_id)

    @mcp.tool(name="reg_write",
              description="Write a register (mutate-target; requires --unsafe). Example: reg_write(..., name='rip', value='0x401000')")
    def reg_write(session_id: str, name: str, value: str) -> dict[str, Any]:
        try:
            ctx.require_unsafe("writing registers")
            sess = dm.get(session_id)
            res = sess.backend.reg_write(name, value)
            ctx.audit("reg_write", {"name": name, "value": value}, session_id, "OK", "mutate-target")
            return _resp(sess, **res)
        except Exception as exc:
            return error("reg_write", exc, session_id)

    @mcp.tool(name="reg_context_diff",
              description="Diff current registers against the snapshot captured at an event "
                          "(since_event_id from dbg_wait_event). Shows what changed during the step/continue.")
    def reg_context_diff(session_id: str, since_event_id: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            if not sess.reg_snapshots:
                return fail("NOT_FOUND", "no register snapshots captured yet",
                            "call dbg_wait_event first; snapshots are stored per event")
            eid = since_event_id or list(sess.reg_snapshots.keys())[-1]
            snap = sess.reg_snapshots.get(eid)
            if not snap:
                return fail("NOT_FOUND", f"no snapshot for event {eid}",
                            "use an event_id returned by dbg_wait_event")
            cur = sess.backend.reg_read(which="gp").get("registers", {})
            diff = {k: {"before": snap.get(k), "after": cur.get(k)}
                    for k in set(snap) | set(cur) if snap.get(k) != cur.get(k)}
            return _resp(sess, since_event_id=eid, changed=diff, changed_count=len(diff))
        except Exception as exc:
            return error("reg_context_diff", exc, session_id)

    # ------------------------------------------------------------------
    # memory
    # ------------------------------------------------------------------
    @mcp.tool(name="mem_read",
              description="Read process memory. format=hex|ascii|both|raw. "
                          "Use mem_map/mem_modules to find a rebased address (ASLR). "
                          "Example: mem_read(session_id=..., address='0x7ff776ae4000', size=32)")
    def mem_read(session_id: str, address: str, size: int = 64,
                 format: str = "both") -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            return _resp(sess, **sess.backend.mem_read(address, size=min(size, 1 << 20), fmt=format))
        except Exception as exc:
            return fail("ADDR_NOT_IN_MODULE", f"cannot read {address}: {exc}",
                        "call mem_modules/mem_map to get rebased addresses (ASLR)", session_id=session_id)

    @mcp.tool(name="mem_write",
              description="Write process memory (mutate-target; requires --unsafe + confirm). dry_run=true by default.")
    def mem_write(session_id: str, address: str, hex_bytes: str,
                  dry_run: bool = True, confirm: bool = False) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            if dry_run:
                return _resp(sess, dry_run=True, address=address, hex_bytes=hex_bytes,
                             next_actions=[{"tool": "mem_write",
                                            "args": {"session_id": session_id, "address": address,
                                                     "hex_bytes": hex_bytes, "dry_run": False,
                                                     "confirm": True}}])
            ctx.require_unsafe("writing process memory")
            if not confirm:
                return fail("SAFETY_BLOCKED", "mem_write requires confirm=true", "pass confirm=true")
            res = sess.backend.mem_write(address, hex_bytes)
            ctx.audit("mem_write", {"address": address, "hex": hex_bytes}, session_id, "OK", "mutate-target")
            return _resp(sess, **res)
        except Exception as exc:
            return error("mem_write", exc, session_id)

    @mcp.tool(name="mem_search",
              description="Search process memory for bytes/string. Omit address/size to scan module sections. "
                          "Example: mem_search(session_id=..., pattern='flag{', kind='text')")
    def mem_search(session_id: str, pattern: str, kind: str = "bytes",
                   address: str | None = None, size: int | None = None,
                   limit: int = 20) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            res = sess.backend.mem_search(pattern, kind=kind, limit=limit,
                                          address=address, size=size)
            return _resp(sess, **res)
        except Exception as exc:
            return error("mem_search", exc, session_id)

    @mcp.tool(name="mem_dump_to_file",
              description="Dump a memory range to a file under the artifacts directory. "
                          "out_path is relative to the session artifact dir unless absolute.")
    def mem_dump_to_file(session_id: str, address: str, size: int,
                         out_path: str | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            data = sess.backend.mem_read(address, size=size, fmt="raw")
            name = out_path or f"dump_{address}_{size}.bin"
            path = sess.artifacts.dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bytes(data.get("bytes", [])))
            ctx.audit("mem_dump_to_file", {"address": address, "size": size}, session_id, "OK", "safe")
            return _resp(sess, path=str(path), size=path.stat().st_size)
        except Exception as exc:
            return error("mem_dump_to_file", exc, session_id)

    @mcp.tool(name="mem_map",
              description="List memory map/sections and (by default) loaded modules with rebased bases.")
    def mem_map(session_id: str, include_modules: bool = True) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            out = {"map": sess.backend.mem_map()}
            if include_modules:
                try:
                    out["modules"] = sess.backend.mem_modules()
                except Exception as exc:
                    out["modules_note"] = str(exc)
            return _resp(sess, **out)
        except Exception as exc:
            return error("mem_map", exc, session_id)

    @mcp.tool(name="mem_watch",
              description="Set a watchpoint on a memory range: on=rd|wr|rw. Backend support varies; "
                          "check dbg_capabilities(backend, 'watchpoints').")
    def mem_watch(session_id: str, address: str, size: int = 1,
                  on: str = "wr") -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            res = sess.backend.mem_watch(address, size=size, on=on)
            return _resp(sess, **res)
        except Exception as exc:
            return error("mem_watch", exc, session_id)

    # ------------------------------------------------------------------
    # threads / stack
    # ------------------------------------------------------------------
    @mcp.tool(name="thread_list", description="List threads with ids, states, and current frame.")
    def thread_list(session_id: str) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            return _resp(sess, **sess.backend.thread_list())
        except Exception as exc:
            return error("thread_list", exc, session_id)

    @mcp.tool(name="thread_control",
              description="Switch to a thread (action=switch), or freeze/unfreeze it if the backend supports it.")
    def thread_control(session_id: str, thread_id: int, action: str = "switch") -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            if action == "switch":
                res = sess.backend.thread_switch(thread_id)
            elif action in ("freeze", "unfreeze"):
                res = sess.backend.thread_freeze(thread_id, action == "freeze")
            else:
                return fail("BAD_ARGS", f"unknown action {action!r}", "switch|freeze|unfreeze")
            return _resp(sess, **res)
        except Exception as exc:
            return fail("CAPABILITY_UNSUPPORTED", str(exc),
                        "check dbg_capabilities; gdb cannot freeze threads", session_id=session_id)

    @mcp.tool(name="stack_backtrace",
              description="Backtrace with frames (level, address, function, source line). "
                          "Pass frame=N to return just that frame's details.")
    def stack_backtrace(session_id: str, depth: int = 20,
                        frame: int | None = None) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            if frame is not None:
                return _resp(sess, **sess.backend.frame_info(frame))
            return _resp(sess, **sess.backend.backtrace(depth=depth))
        except Exception as exc:
            return error("stack_backtrace", exc, session_id)

    @mcp.tool(name="stack_locals",
              description="List locals and (by default) arguments in the current frame.")
    def stack_locals(session_id: str, include_args: bool = True) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            out = {"locals": sess.backend.locals_()}
            if include_args:
                try:
                    out["args"] = sess.backend.args_()
                except Exception as exc:
                    out["args_note"] = str(exc)
            return _resp(sess, **out)
        except Exception as exc:
            return error("stack_locals", exc, session_id)

    # ------------------------------------------------------------------
    # events
    # ------------------------------------------------------------------
    @mcp.tool(name="evt_history",
              description="Query the session event history (breakpoint hits, module loads, thread creates...). "
                          "clear=true wipes the in-memory queue after returning.")
    def evt_history(session_id: str, limit: int = 50, offset: int = 0,
                    kind: str | None = None, clear: bool = False) -> dict[str, Any]:
        try:
            sess = dm.get(session_id)
            hist = list(sess.backend.history)
            if kind:
                hist = [e for e in hist if e.kind == kind]
            total = len(hist)
            sliced = hist[max(0, total - offset - limit): total - offset if offset else total]
            if clear:
                try:
                    while True:
                        sess.backend.events.get_nowait()
                except Exception:
                    pass
            return _resp(sess, events=[e.to_dict() for e in sliced], total=total,
                         returned=len(sliced))
        except Exception as exc:
            return error("evt_history", exc, session_id)
