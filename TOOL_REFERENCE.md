# TOOL_REFERENCE — generated from the live server

Total tools: **98** (extensions: all)

> Regenerate: `python scripts/gen_tool_reference.py`


## `android_*` (1)

- ### `android_decompile`
  Decompile an APK/AAB/DEX to Java sources with jadx. Requires --unsafe (writes an output directory). Example: android_decompile(path='app.apk', out_dir='app_src')
  - params: **path***:string, **out_dir**:?, **timeout_s**:integer
  - risk tier: safe


## `anti_*` (2)

- ### `anti_bypass`
  Install anti-anti-debug bypasses. On a frida session: full JS hook suite (PEB hardening, NtQueryInformationProcess, IsDebuggerPresent, timing, NtClose, FindWindow, ThreadHideFromDebugger...). On x64dbg: verify ScyllaHide. On gdb: PEB patch + breakpoint-forced returns. Then run dbg_continue.
  - params: **session_id**:?, **path**:?
  - risk tier: mutate-target

- ### `anti_scan_static`
  Scan a file (no debug session) for anti-debug / anti-VM / anti-analysis indicators: imports, strings, MAC prefixes, device names. For live targets use anti_scan on a debug session.
  - params: **path***:string
  - risk tier: mutate-target


## `bp_*` (4)

- ### `bp_add`
  Set one or many breakpoints. addresses is a list of hex/symbols. kind=sw|hw, condition is a GDB expression. Example: bp_add(session_id=..., addresses=['check_pw'], kind='sw')
  - params: **session_id***:string, **addresses***:array, **kind**:string, **condition**:?, **hit_count**:?
  - risk tier: mutate-target

- ### `bp_control`
  Delete/enable/disable/toggle breakpoints. action=delete|enable|disable|toggle. Example: bp_control(session_id=..., action='delete', bp_ids=[1,2])
  - params: **session_id***:string, **action***:string, **bp_ids***:array
  - risk tier: mutate-target

- ### `bp_list`
  List breakpoints with addresses, hit counts, conditions and enabled state.
  - params: **session_id***:string
  - risk tier: mutate-target

- ### `bp_on_module_load`
  Set a pending breakpoint that resolves when a module loads (ASLR/rebase-safe). module may be a DLL name; symbol is the export/function. Example: bp_on_module_load(session_id=..., module='target.dll', symbol='decrypt')
  - params: **session_id***:string, **module***:string, **symbol**:?, **offset**:integer
  - risk tier: mutate-target


## `capa_*` (1)

- ### `capa_analyze`
  Run Mandiant capa to identify capabilities (ATT&CK/MBC mapped) of a PE/ELF. Slow on big binaries; returns rule names + counts. Example: capa_analyze(path=...)
  - params: **path***:string, **timeout_s**:integer, **verbose**:boolean
  - risk tier: safe


## `compare_*` (1)

- ### `compare_decompilation`
  Decompile the same function with two engines and show similarity + unified diff. Great for validating AI-generated pseudocode. Example: compare_decompilation(session_id=..., address='check_pw', engine_b='ghidra')
  - params: **session_id***:string, **address***:string, **engine_b**:string, **context_lines**:integer
  - risk tier: safe


## `crash_*` (2)

- ### `crash_analyze`
  One-shot crash triage: runs !analyze -v on a dump session (or opens the dump for you) and returns a STRUCTURED report — exception code, faulting module+RVA, symbol, failure bucket, stack frames. No wall-of-text parsing. Example: crash_analyze(path='C:/dumps/crash.dmp')
  - params: **path**:?, **session_id**:?, **timeout_s**:number, **symbols**:boolean
  - risk tier: safe

- ### `crash_to_source`
  Full crash->source pipeline in ONE call: opens the dump, runs !analyze -v, locates the faulting module, opens it in a static engine (IDA/Ghidra/r2), rebases the faulting RVA, decompiles the crashing function and lists its callers. Returns pseudocode + crash facts together. Example: crash_to_source(path='C:/dumps/crash.dmp') (or session_id from dbg_open_dump; module_path overrides auto-detection)
  - params: **path**:?, **session_id**:?, **module_path**:?, **engine**:string, **keep_dump_session**:boolean, **symbols**:boolean
  - risk tier: safe


## `db_*` (5)

- ### `db_close`
  Close a database session. save=false discards analysis edits; save=true requires confirm=true. Example: db_close(session_id='db_...', save=true, confirm=true)
  - params: **session_id***:string, **save**:boolean, **confirm**:boolean
  - risk tier: mixed

- ### `db_info`
  Show engine info, capabilities, and open sessions for one session_id.
  - params: **session_id***:string
  - risk tier: mixed

- ### `db_list`
  List all open database sessions with engine, path and function counts.
  - params: —
  - risk tier: mixed

- ### `db_open`
  Open a binary for static analysis and return a session_id. engine=auto ranks IDA > Ghidra > r2 using env_doctor. Use this before any static_*/sym_*/type_* call. Example: db_open(path='C:/samples/a.exe')
  - params: **path***:string, **engine**:string, **analyze**:boolean, **lease_owner**:?, **recall_symbols**:boolean
  - risk tier: mixed

- ### `db_save`
  Save analysis edits (renames, comments, patches) into the engine database. Mutates the database; does not touch the original binary.
  - params: **session_id***:string
  - risk tier: mixed


## `dbg_*` (12)

- ### `dbg_attach`
  Attach to a running process by pid or name.
  - params: **pid**:?, **name**:?, **backend**:string
  - risk tier: mutate-target

- ### `dbg_capabilities`
  Debugger capability matrix: which backend supports step, watchpoints, memory writes, appcall, tracing, kernel... Use before relying on a feature.
  - params: **backend**:?, **feature**:?
  - risk tier: mutate-target

- ### `dbg_continue`
  Continue execution. wait_s>0 blocks until the next STOP event (breakpoint-hit, exit, signal, exception) and returns it; other events stay queued. Example: dbg_continue(session_id=..., wait_s=10)
  - params: **session_id***:string, **wait_s**:number, **filter**:?
  - risk tier: mutate-target

- ### `dbg_exit`
  End a debug session: mode=detach (leave target running) or kill (terminate it). kill requires --unsafe and confirm=true.
  - params: **session_id***:string, **mode**:string, **confirm**:boolean
  - risk tier: mutate-target

- ### `dbg_list`
  List debug sessions, or pass session_id for full state of one session.
  - params: **session_id**:?
  - risk tier: mutate-target

- ### `dbg_open_dump`
  Open a crash dump (.dmp/.mdmp) in a CDB session (windbg backend). Returns a normal debug session_id: bp/reg/mem/stack tools work on the frozen memory image. Pair with crash_analyze or crash_to_source. Example: dbg_open_dump(path='C:/dumps/crash.dmp')
  - params: **path***:string, **symbols**:boolean
  - risk tier: mutate-target

- ### `dbg_pause`
  Interrupt a running target.
  - params: **session_id***:string
  - risk tier: mutate-target

- ### `dbg_run_to`
  Run until an address/symbol (temporary breakpoint).
  - params: **session_id***:string, **address***:string
  - risk tier: mutate-target

- ### `dbg_start`
  Spawn and debug a program. backend=auto picks the best available (x64dbg > windbg > gdb > frida). Returns session_id; the target stops at main. Example: dbg_start(path='C:/fixtures/crackme.exe')
  - params: **path***:string, **backend**:string, **args**:?, **cwd**:?
  - risk tier: mutate-target

- ### `dbg_step`
  Step the target: mode=into|over|out, count=N. Waits for the stop after each step. Example: dbg_step(session_id=..., mode='over', count=3)
  - params: **session_id***:string, **mode**:string, **count**:integer
  - risk tier: mutate-target

- ### `dbg_use_backend`
  Recommend a debugger backend for a target (or an attach-by-name), with rationale.
  - params: **path**:?, **attach_name**:?, **backend**:string
  - risk tier: mutate-target

- ### `dbg_wait_event`
  Wait for the next structured debug event: breakpoint-hit, module-load, thread-create, exit, signal, exception. filter is a comma list of kinds. Never poll dbg_continue in a loop; wait here instead. Example: dbg_wait_event(session_id=..., timeout_s=15, filter='breakpoint-hit')
  - params: **session_id***:string, **timeout_s**:number, **filter**:?
  - risk tier: mutate-target


## `devirt_*` (1)

- ### `devirt_auto`
  Identify the protector, pick the right devirtualization tool from the curated set (NoVmp/vmpdump for VMProtect, themida-unmutate for Themida/CV, OldRod/unlicense for .NET VMs), check its readiness, run it if possible, and always return the exact command + full playbook. Agent-friendly: every outcome includes next_actions. Example: devirt_auto(path='C:/t.exe')
  - params: **path***:string, **tool**:string, **run**:boolean
  - risk tier: safe


## `dump_*` (1)

- ### `dump_process`
  Dump any process with PE-sieve (mode=dump, imports rebuilt) or hollows_hunter (mode=hunt, finds hidden/hollowed modules). Works without a debug session. Example: dump_process(pid=4242, mode='dump')
  - params: **pid***:integer, **mode**:string, **out_dir**:?, **imports**:integer
  - risk tier: mutate-target


## `engine_*` (3)

- ### `engine_capabilities`
  Return the static engine capability matrix, or check one feature (decompiler, structs, types, signatures, patching...).
  - params: **engine**:?, **feature**:?
  - risk tier: safe

- ### `engine_list`
  List static engines with availability, rank, and the full capability matrix.
  - params: —
  - risk tier: safe

- ### `engine_pick`
  Recommend the best static engine for a file, with rationale and alternatives. Example: engine_pick(path='C:/samples/a.exe')
  - params: **path***:string
  - risk tier: safe


## `env_*` (1)

- ### `env_doctor`
  Scan the host for IDA/Ghidra/r2/debuggers/Frida and the local RE toolchain, return versions as JSON and regenerate CAPABILITIES.md. Never blocks: returns the cached report instantly; a rescan runs in the background (first call right after startup may return scanning=true — just call it again). force=true triggers a fresh scan, still non-blocking. Run this first on a new machine, or when a tool reports ENGINE_MISSING.
  - params: **write_capabilities**:boolean, **force**:boolean
  - risk tier: safe


## `evt_*` (1)

- ### `evt_history`
  Query the session event history (breakpoint hits, module loads, thread creates...). clear=true wipes the in-memory queue after returning.
  - params: **session_id***:string, **limit**:integer, **offset**:integer, **kind**:?, **clear**:boolean
  - risk tier: safe


## `floss_*` (1)

- ### `floss_strings`
  Run FLOSS to extract obfuscated/stack/decoded strings from a PE. Use after triage_file when static_strings looks empty. Example: floss_strings(path=...)
  - params: **path***:string, **timeout_s**:integer, **limit**:integer
  - risk tier: safe


## `frida_*` (5)

- ### `frida_attach`
  Attach Frida to a running process by pid or name.
  - params: **pid**:?, **name**:?
  - risk tier: mutate-target

- ### `frida_eval`
  [ext=dbg] Evaluate JavaScript in the Frida target (escape hatch for anything the hooks do not cover). Example: frida_eval(session_id=..., code='Process.arch')
  - params: **session_id***:string, **code***:string
  - risk tier: mutate-target

- ### `frida_hook`
  Hook a native function and stream args/return values as events. Give module+symbol ('kernel32.dll','CreateFileW') or an absolute address. Example: frida_hook(session_id=..., module='crackme.exe', target='check_pw', nargs=1)
  - params: **session_id***:string, **target***:string, **module**:?, **nargs**:integer, **name**:?, **ret_only**:boolean
  - risk tier: mutate-target

- ### `frida_spawn`
  Spawn a process under Frida (dynamic instrumentation, no stepping). Example: frida_spawn(path='C:/fixtures/app.exe')
  - params: **path***:string, **args**:?, **cwd**:?
  - risk tier: mutate-target

- ### `frida_stalker`
  Stalker control: action=start|stop|dump. Records call edges on the current thread. Use trace_report for coverage/timeline/export afterwards.
  - params: **session_id***:string, **action**:string
  - risk tier: mutate-target


## `mem_*` (6)

- ### `mem_dump_to_file`
  Dump a memory range to a file under the artifacts directory. out_path is relative to the session artifact dir unless absolute.
  - params: **session_id***:string, **address***:string, **size***:integer, **out_path**:?
  - risk tier: mixed (write=mutate-target)

- ### `mem_map`
  List memory map/sections and (by default) loaded modules with rebased bases.
  - params: **session_id***:string, **include_modules**:boolean
  - risk tier: mixed (write=mutate-target)

- ### `mem_read`
  Read process memory. format=hex|ascii|both|raw. Use mem_map/mem_modules to find a rebased address (ASLR). Example: mem_read(session_id=..., address='0x7ff776ae4000', size=32)
  - params: **session_id***:string, **address***:string, **size**:integer, **format**:string
  - risk tier: mixed (write=mutate-target)

- ### `mem_search`
  Search process memory for bytes/string. Omit address/size to scan module sections. Example: mem_search(session_id=..., pattern='flag{', kind='text')
  - params: **session_id***:string, **pattern***:string, **kind**:string, **address**:?, **size**:?, **limit**:integer
  - risk tier: mixed (write=mutate-target)

- ### `mem_watch`
  Set a watchpoint on a memory range: on=rd|wr|rw. Backend support varies; check dbg_capabilities(backend, 'watchpoints').
  - params: **session_id***:string, **address***:string, **size**:integer, **on**:string
  - risk tier: mixed (write=mutate-target)

- ### `mem_write`
  Write process memory (mutate-target; requires --unsafe + confirm). dry_run=true by default.
  - params: **session_id***:string, **address***:string, **hex_bytes***:string, **dry_run**:boolean, **confirm**:boolean
  - risk tier: mixed (write=mutate-target)


## `patch_*` (1)

- ### `patch_bytes`
  Patch bytes in the analysis database (NOT on disk). dry_run=true by default. Actual patching requires --unsafe. Example: patch_bytes(session_id=..., address='0x140001490', hex_bytes='90 90')
  - params: **session_id***:string, **address***:string, **hex_bytes***:string, **dry_run**:boolean, **confirm**:boolean, **engine**:?
  - risk tier: mutate-db


## `pivot_*` (1)

- ### `pivot_to_static`
  Cross-debugger pivot: take a RUNTIME address from a live debug session (any backend), map it to the main module's static image, open/reuse a static engine session on the same binary, decompile the containing function and list callers. The dynamic->static bridge. Example: pivot_to_static(session_id='dbg_1', address='0x7ff6abc123')
  - params: **session_id***:string, **address***:?, **engine**:string
  - risk tier: safe


## `proxy_*` (5)

- ### `proxy_call`
  Call a tool on a proxied MCP server. arguments is a JSON object matching that server's schema (see proxy_spawn output). Example: proxy_call(name='x', tool='y', arguments={})
  - params: **name***:string, **tool***:string, **arguments**:?, **timeout_s**:integer
  - risk tier: safe

- ### `proxy_health`
  Ping a proxied MCP server and report its health.
  - params: **name***:string
  - risk tier: safe

- ### `proxy_list`
  List spawned third-party MCP servers, their tool counts and health.
  - params: —
  - risk tier: safe

- ### `proxy_spawn`
  Spawn any third-party MCP server over stdio and re-expose its tools as proxy_<name>_<tool>. Example: proxy_spawn(name='peview', command='python', args=['-m','peview_mcp'])
  - params: **name***:string, **command***:string, **args**:?, **env**:?
  - risk tier: safe

- ### `proxy_stop`
  Stop and dispose a proxied MCP server.
  - params: **name***:string
  - risk tier: safe


## `recording_*` (4)

- ### `recording_export`
  Export recorded tool calls as a Markdown report (default: whole history; filter by session_id). Writes to the artifacts dir unless out_path given.
  - params: **session_id**:?, **out_path**:?
  - risk tier: safe

- ### `recording_search`
  Full-text search over RECORDED tool calls (every call this server has served: tool name, args, outcome, timing). Find how a past session solved something. Example: recording_search(query='unpack oep')
  - params: **query***:string, **tool**:?, **session_id**:?, **limit**:integer
  - risk tier: safe

- ### `recording_stats`
  Recording statistics: total calls, failures, most-used tools, slowest tools. Useful for tuning an agent's workflow.
  - params: —
  - risk tier: safe

- ### `recording_timeline`
  Chronological timeline of recorded tool calls (optionally filtered to one session_id; page with after_id). Replay what an agent did.
  - params: **session_id**:?, **limit**:integer, **after_id**:integer
  - risk tier: safe


## `reg_*` (3)

- ### `reg_context_diff`
  Diff current registers against the snapshot captured at an event (since_event_id from dbg_wait_event). Shows what changed during the step/continue.
  - params: **session_id***:string, **since_event_id**:?
  - risk tier: mixed (write=mutate-target)

- ### `reg_read`
  Read registers. which=gp (general purpose), all, or names=['rip','rcx']. Example: reg_read(session_id=..., names=['rip','rcx','rsp'])
  - params: **session_id***:string, **names**:?, **which**:string
  - risk tier: mixed (write=mutate-target)

- ### `reg_write`
  Write a register (mutate-target; requires --unsafe). Example: reg_write(..., name='rip', value='0x401000')
  - params: **session_id***:string, **name***:string, **value***:string
  - risk tier: mixed (write=mutate-target)


## `script_*` (3)

- ### `script_ghidra_python`
  [ext=script] Execute a PyGhidra/FlatProgramAPI snippet against an open Ghidra session. Globals: currentProgram, program, api. Set `result` to return a value.
  - params: **session_id***:string, **code***:string
  - risk tier: safe

- ### `script_ida_python`
  [ext=script] Execute IDAPython against an open IDA session. Set `result` to return a value; stdout is captured and truncated. Use only when a dedicated tool does not exist.
  - params: **session_id***:string, **code***:string, **timeout_s**:integer
  - risk tier: safe

- ### `script_r2_cmd`
  [ext=script] Run a raw radare2 command against an engine=r2 session. Example: script_r2_cmd(session_id=..., command='afl~main')
  - params: **session_id***:string, **command***:string
  - risk tier: safe


## `scyllahide_*` (1)

- ### `scyllahide_status`
  Report the ScyllaHide anti-anti-debug plugin status for x64dbg and list/switch its hook profiles (e.g. 'VMProtect x86/x64', 'x86/x64 default').
  - params: **profile**:?
  - risk tier: safe


## `stack_*` (2)

- ### `stack_backtrace`
  Backtrace with frames (level, address, function, source line). Pass frame=N to return just that frame's details.
  - params: **session_id***:string, **depth**:integer, **frame**:?
  - risk tier: safe

- ### `stack_locals`
  List locals and (by default) arguments in the current frame.
  - params: **session_id***:string, **include_args**:boolean
  - risk tier: safe


## `static_*` (12)

- ### `static_bytes`
  Read raw bytes at an address. Example: static_bytes(session_id=..., address='0x140004000', size=32)
  - params: **session_id***:string, **address***:string, **size**:integer, **engine**:?
  - risk tier: safe

- ### `static_decompile`
  Decompile a function to pseudocode. address accepts hex (0x140001490) or a symbol name. Results are cached per function; pass refresh=true to force. Use engine=... to decompile with a different engine temporarily. Example: static_decompile(session_id=..., address='main')
  - params: **session_id***:string, **address***:string, **engine**:?, **refresh**:boolean
  - risk tier: safe

- ### `static_disasm`
  Disassemble COUNT instructions starting at address. Use static_functions first if you need a function entry. Example: static_disasm(session_id=..., address='0x140001490', count=15)
  - params: **session_id***:string, **address***:string, **count**:integer, **engine**:?
  - risk tier: safe

- ### `static_exports`
  List exported symbols/entry points of the binary.
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **engine**:?
  - risk tier: safe

- ### `static_functions`
  List analyzed functions with pagination (offset/limit) and optional name filter. Start here after db_open. Example: static_functions(session_id=..., filter='check')
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **filter**:?, **engine**:?
  - risk tier: safe

- ### `static_imports`
  List imported functions (DLL/module + name). Useful for capability triage. Example: static_imports(session_id=..., filter='socket')
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **filter**:?, **engine**:?
  - risk tier: safe

- ### `static_search`
  Search the binary: kind='bytes' uses IDA-style hex with wildcards (48 8B ?? 89), kind='text' searches strings. Example: static_search(session_id=..., pattern='flag{', kind='text')
  - params: **session_id***:string, **pattern***:string, **kind**:string, **limit**:integer, **engine**:?
  - risk tier: safe

- ### `static_segments`
  List memory segments/sections with address ranges and permissions.
  - params: **session_id***:string, **engine**:?
  - risk tier: safe

- ### `static_strings`
  List strings with pagination and optional substring filter. Great for finding flags/URLs/error messages. Example: static_strings(session_id=..., filter='flag')
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **filter**:?, **min_length**:integer, **engine**:?
  - risk tier: safe

- ### `static_structs`
  List struct/UDT types with size and declaration.
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **engine**:?
  - risk tier: safe

- ### `static_types`
  List local types (structs/enums/typedefs) with filter and pagination.
  - params: **session_id***:string, **offset**:integer, **limit**:integer, **filter**:?, **engine**:?
  - risk tier: safe

- ### `static_xrefs`
  Cross-references to/from an address or symbol. direction='to' finds callers, 'from' finds callees/data used. Example: static_xrefs(session_id=..., address='check_pw', direction='to')
  - params: **session_id***:string, **address***:string, **direction**:string, **limit**:integer, **engine**:?
  - risk tier: safe


## `strings_*` (1)

- ### `strings_extract`
  Extract printable strings with Sysinternals strings64 (fallback: pure Python). Example: strings_extract(path=..., min_length=6, limit=300)
  - params: **path***:string, **min_length**:integer, **limit**:integer, **unicode**:boolean
  - risk tier: safe


## `sym_*` (6)

- ### `sym_comment`
  Set a comment at an address (mutates the DB). repeatable=true makes it a repeatable comment. Example: sym_comment(session_id=..., address='0x140001490', text='checks the password')
  - params: **session_id***:string, **address***:string, **text***:string, **repeatable**:boolean, **engine**:?
  - risk tier: mutate-db

- ### `sym_fetch`
  Fetch the matching PDB from the Microsoft symbol server. Pass path= of the PE (GUID/age read from its debug directory) or module+guid+age explicitly. Saves into the symbols cache and returns the file path for IDA/Ghidra/x64dbg. Example: sym_fetch(path='C:/ntdll.dll')
  - params: **path**:?, **module**:?, **guid**:?, **age**:?
  - risk tier: mutate-db

- ### `sym_generate`
  Export a session's recovered knowledge (renamed functions) as DebugInfo Workbench evidence metadata (references/DebugInfoWorkbench) and print the exact DIW command to build a PDB companion the agent can hand to IDA/Ghidra/x64dbg. Example: sym_generate(session_id=...)
  - params: **session_id***:string
  - risk tier: mutate-db

- ### `sym_normalize`
  Return the canonical cross-engine function identity: (file sha256, image base, ea) so results compare across engines.
  - params: **session_id***:string, **address***:string
  - risk tier: mutate-db

- ### `sym_rename`
  Rename a function/symbol in the analysis database (mutates the DB, not the binary). Example: sym_rename(session_id=..., address='sub_140001000', new_name='decrypt_payload')
  - params: **session_id***:string, **address***:string, **new_name***:string, **engine**:?
  - risk tier: mutate-db

- ### `sym_resolve`
  Resolve a symbol name to an address (and its containing function). Use when ADDR_NOT_IN_MODULE/ADDR_NOT_FOUND suggests it.
  - params: **session_id***:string, **name***:string, **engine**:?
  - risk tier: mutate-db


## `sync_*` (1)

- ### `sync_symbols`
  Push renames from one engine's database into another (cross-engine symbol sync). dry_run=true by default; set dry_run=false to apply. Example: sync_symbols(src_session=..., dst_engine='ghidra', dry_run=false)
  - params: **src_session***:string, **dst_engine**:?, **dst_session**:?, **limit**:integer, **dry_run**:boolean
  - risk tier: safe


## `thread_*` (2)

- ### `thread_control`
  Switch to a thread (action=switch), or freeze/unfreeze it if the backend supports it.
  - params: **session_id***:string, **thread_id***:integer, **action**:string
  - risk tier: safe

- ### `thread_list`
  List threads with ids, states, and current frame.
  - params: **session_id***:string
  - risk tier: safe


## `trace_*` (2)

- ### `trace_control`
  Bounded instruction tracing. action=start|stop. mode=coverage records addresses by stepping (gdb: slow, cap max_steps) or via Frida Stalker. Example: trace_control(session_id=..., action='start', max_steps=300)
  - params: **session_id***:string, **action**:string, **max_steps**:integer
  - risk tier: safe

- ### `trace_report`
  Report a trace: view=coverage (unique addresses + hit counts), timeline (ordered events), or export (write JSON to the session artifact dir).
  - params: **session_id***:string, **view**:string, **limit**:integer, **out_path**:?
  - risk tier: safe


## `triage_*` (1)

- ### `triage_file`
  First call for any unknown binary: hashes, format sniff, PE/ELF facts, section entropy, packer hints (DIE), .NET detection, and a recommended next step. Example: triage_file(path='C:/samples/unknown.exe')
  - params: **path***:string, **run_die**:boolean
  - risk tier: safe


## `type_*` (1)

- ### `type_set`
  Apply a C type declaration to an address (mutates the DB). Example: type_set(session_id=..., address='0x140004000', type_text='char[32]')
  - params: **session_id***:string, **address***:string, **type_text***:string, **engine**:?
  - risk tier: mutate-db


## `unpack_*` (3)

- ### `unpack_dump`
  Dump the debuggee from a debug session with PE-sieve: memory image + rebuilt imports (/imp 3). Call at OEP (after unpack_run). Returns dumped file paths ready for db_open. Example: unpack_dump(session_id=...)
  - params: **session_id***:string, **imports**:integer, **out_dir**:?
  - risk tier: mutate-target

- ### `unpack_run`
  Run a packed/protected binary to its OEP (original entry point) under a hardened debugger. Heuristic: stop when EIP leaves the protector's EP section (section hop). x64dbg uses native conditional tracing (fast); gdb uses bounded stepping (slow, max_steps). Returns the dbg session_id + OEP candidate; then call unpack_dump. Example: unpack_run(path='C:/t.exe')
  - params: **path***:string, **backend**:string, **max_steps**:integer, **wait_s**:number
  - risk tier: mutate-target

- ### `unpack_scan`
  Identify packers/protectors statically (VMProtect, Themida, CodeVirtualizer, Enigma, PELock, EXECryptor, ASProtect, UPX, MPRESS, .NET) with section entropy, EP section, import-collapse and TLS analysis, and a per-protector unpacking strategy. Example: unpack_scan(path='C:/samples/target.exe')
  - params: **path***:string
  - risk tier: mutate-target


## `upx_*` (1)

- ### `upx_unpack`
  Unpack a UPX-packed binary. dry_run=true by default. Writing the unpacked file requires --unsafe and confirm=true. Example: upx_unpack(path=..., dry_run=false, confirm=true)
  - params: **path***:string, **out_path**:?, **dry_run**:boolean, **confirm**:boolean
  - risk tier: safe


## `yara_*` (1)

- ### `yara_scan`
  Scan a file with YARA-X rules. rules_path is a .yar/.yara file or directory. Example: yara_scan(path=..., rules_path='C:/rules/malware.yar')
  - params: **path***:string, **rules_path***:string, **timeout_s**:integer
  - risk tier: safe
