# AGENTS.md — how to drive universal-re-mcp

You are an AI agent operating ONE MCP server that fronts every RE tool on this
host: IDA Pro (Hex-Rays/idalib), Ghidra (PyGhidra + GUI bridge), radare2,
GDB/MI, x64dbg (automate + ScyllaHide), WinDbg/CDB, Frida, capa, FLOSS,
YARA-X, DIE, UPX, PE-sieve, hollows_hunter, jadx, dnSpy, strings.

## Ground rules

1. **env_doctor() first** on a fresh machine; read `CAPABILITIES.md`.
2. **Every tool returns JSON.** `ok:false` carries
   `{code, message, suggested_fix, retryable}` — follow `suggested_fix`
   instead of guessing.
3. **Token discipline**: pass `offset/limit`, `filter`, small `size`. Use
   `detail=summary` where offered. Decompilation is cached — repeated calls
   are cheap.
4. **Never poll.** Debugging is event-driven: `dbg_continue(wait_s=10)` or
   `dbg_wait_event(timeout_s=15, filter='breakpoint-hit')`.
5. **ASLR**: static EAs from IDA/Ghidra must be rebased at runtime.
   x64dbg/gdb backends auto-rebase numeric breakpoints; for memory reads get
   the runtime base from `mem_map`/`mem_modules`.
6. **Sessions**: `db_open` → `session_id` for static work; `dbg_start`/
   `dbg_attach`/`frida_spawn` → `session_id` for dynamic work. Close what you
   open (`db_close`, `dbg_exit`).

## Recipe 1 — unknown binary triage (always start here)

```
triage_file(path)                  # hashes, format, packer hints, .NET check
unpack_scan(path)                  # protector id + strategy + difficulty
anti_scan_static(path)             # anti-debug/anti-VM indicators
engine_pick(path)                  # recommended static engine + why
db_open(path, engine="auto")       # → session_id
static_functions / static_imports / static_strings
```

## Recipe 2 — crackme / keygen workflow

1. `db_open` → `static_strings(filter="flag"/"wrong")` → `static_xrefs_to`.
2. `static_decompile(address=...)` on the check function; read the algorithm.
3. Verify dynamically: `dbg_start(path)` → `bp_add(["check"])` →
   `dbg_continue(wait_s=10)` → `reg_read` (arguments land in rcx/rdx on x64) →
   `mem_read(address=rcx)` to see the live input.
4. Annotate: `sym_rename`, `sym_comment`, `db_save`.
5. If a patch is needed: `patch_bytes(dry_run=true)` first, review, then apply
   with `--unsafe` + `confirm=true`.

## Recipe 3 — packed / protected binaries (UPX → VMProtect/Themida)

```
unpack_scan(path)            # identifies protector + difficulty + strategy
anti_bypass(path=<path>)     # spawns a hardened frida session with the
                             # anti-anti-debug suite pre-installed
unpack_run(path)             # auto backend: x64dbg conditional trace to OEP
                             # (ScyllaHide active) — returns oep + session_id
unpack_dump(session_id)      # virtual main-module dump + pe-sieve pass
db_open(path=<dump>)         # analyze the unpacked image
```

Protector notes:
- **UPX/MPRESS**: trivial; `upx_unpack` alone may suffice.
- **ASPack/PELock/EXECryptor/Enigma**: unpack_run usually reaches OEP; the
  dump's imports may need Scylla (references/Scylla) or
  `dump_process(mode='hunt')`.
- **VMProtect/Themida/CodeVirtualizer**: ScyllaHide (VMProtect profile) +
  section-hop gets you the unpacked stub; *virtualized* functions stay
  virtualized — study the VM handlers in IDA (bytecode dispatcher at the
  vCond branch), or try NoVmp (references/NoVmp) for VMP 2.x.
- If `unpack_run` reports no hop: TLS-callback gate (break on TLS first),
  input-waiting stub (feed stdin via target args), or fully virtualized EP.

## Recipe 4 — anti-debug / anti-VM bypass

1. `anti_scan_static(path)` → list of `IsDebuggerPresent`,
   `NtQueryInformationProcess`, timing, FindWindow, VM strings...
2. Prefer **x64dbg** (ScyllaHide auto-hooks PEB/NtQuery*):
   `dbg_start(path, backend="x64dbg")` then `anti_bypass(session_id)`.
3. Or **frida**: `anti_bypass(path=path)` spawns suspended + installs:
   PEB hardening (BeingDebugged/NtGlobalFlag/HeapFlags),
   IsDebuggerPresent→0, CheckRemoteDebuggerPresent→FALSE,
   NtQueryInformationProcess (DebugPort/Object/Flags),
   NtSetInformationThread (ThreadHideFromDebugger), frozen timing APIs,
   OutputDebugString, NtClose trap, NtQuerySystemInformation, FindWindow
   hiding. Then `dbg_continue`.
4. gdb fallback: PEB patch (when `$peb` is exposed) + forced-return
   breakpoints on IsDebuggerPresent/CheckRemoteDebuggerPresent.

## Recipe 5 — malware triage (defensive)

```
triage_file → yara_scan(rules_path=...) → capa_analyze → floss_strings
strings_extract(min_length=8)
db_open → static_imports (creators→ droppers) → static_decompile suspects
```
Dump a live sample's process with `dump_process(pid, mode='hunt')`
(hollows_hunter finds hidden/hollowed modules). Keep the server read-only
(no `--unsafe`) during triage.

## Recipe 6 — protocol / network RE

1. `static_imports(filter="socket"/"send"/"WSA")` → `static_xrefs_to`.
2. `frida_hook(module="ws2_32.dll", target="send", nargs=4)` +
   `frida_hook(..., target="recv")` → read buffers from the args.
3. Correlate with `static_decompile` of the framing function.

## Recipe 7 — patch diff / binary diff

`db_open` both files; `static_functions` each; compare by
`sym_normalize` canonical keys; `static_decompile` the differing functions;
`diff` via `compare_decompilation(target, engine_a="ida", engine_b="ghidra")`.

## Recipe 8 — cross-engine decompiler diffing

```
db_open(path, engine="ida")            # session A
compare_decompilation(session_id=A, address="func", engine_b="ghidra")
sync_symbols(src_session=A, dst_engine="ghidra", dry_run=true)
sync_symbols(..., dry_run=false)       # push renames into the Ghidra DB
```

## Recipe 9 — event-driven debugging loop (canonical)

```
dbg_start(path)                       # stopped at entry
bp_add(addresses=["check","main"])    # symbols or rebased hex
dbg_continue(wait_s=10)               # → event {kind: breakpoint-hit, ...}
reg_read(names=["rip","rcx","rsp"])
stack_locals / stack_backtrace
reg_context_diff(since_event_id=...)  # what changed during the last step
dbg_step(mode="over", count=3)
dbg_exit(mode="detach")
```

## Recipe 10 — long-tail tools

- .NET: `triage_file` flags it → use dnSpy (path in CAPABILITIES.md).
- Android: `android_decompile` (jadx) → read sources on disk.
- Firmware/raw: `engine_pick` steers you to ghidra/r2; use
  `script_ghidra_python` for loader tweaks.

## Artifacts & audit

Every session writes events/timeline/audit JSONL under
`.universal-re-mcp/artifacts/<session_id>/`. Query later with `evt_history`,
`trace_report(view='timeline')`. Mutating calls are always audited.

## Recipe 11 — devirtualization

1. `unpack_scan` → confirm protector + read `DEVIRTUALIZATION.md`.
2. Get a clean unpacked image first (`anti_bypass` → `unpack_run` → `unpack_dump`).
3. In IDA find the VM entry (VMP: `push imm32` + vm_entry; check .vmp sections).
4. Pick the tool by matrix in DEVIRTUALIZATION.md (NoVmp / vmpdump /
   themida-unmutate / OldRod for .NET). Doctor lists unicorn/miasm/angr/triton
   availability for custom lifter scripts via `script_ida_python`.
