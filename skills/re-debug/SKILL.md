---
name: re-debug
description: Event-driven dynamic analysis with universal-re debuggers (gdb/x64dbg/CDB/Frida) — breakpoints, registers, memory, verify hypotheses live. Use for "run/debug/trace/break on" requests.
---

# Dynamic verification loop

1. `dbg_start(path, backend=auto)` → stops at entry; auto picks gdb (headless-stable),
   x64dbg (native+ScyllaHide) or use `backend=frida` for hooks.
2. `bp_add(addresses=[sym or 0x...])` — numeric static EAs are ASLR-rebased automatically.
3. `dbg_continue(wait_s=10)` or `dbg_wait_event(filter='breakpoint-hit')` — NEVER poll.
4. Inspect: `reg_read`, `mem_read(address=rcx)` (args live in rcx/rdx), `stack_locals`,
   `backtrace`, `reg_context_diff(since_event_id=...)`.
5. Frida path: `frida_spawn` → `frida_hook(module, target|offset, nargs)` →
   `dbg_continue` → events carry args + return values.
6. End: `dbg_exit(mode=detach)` (kill needs --unsafe + confirm).
Artifacts/events: `evt_history`, `.universal-re-mcp/artifacts/<session>/`.
