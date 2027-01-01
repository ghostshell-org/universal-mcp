# SECURITY.md

universal-re-mcp is a **defensive / authorized-research** toolchain facade.
It is meant for binaries you own or are explicitly authorized to analyze.

## Risk tiers (R33)

| tier | examples | gating |
|---|---|---|
| safe (read-only) | static_*, reg_read, mem_read, triage, env_doctor | default |
| mutate-db | sym_rename, sym_comment, type_set, db_save, patch_bytes (DB) | default, audited |
| mutate-target | dbg_start/attach, mem_write, reg_write, upx_unpack, dumps | `--unsafe` (+ `confirm=true` for the destructive ones) |
| dangerous | dbg_exit(mode=kill), on-disk patching | `--unsafe` + `confirm=true` |

## Extension gating (R3)

Default server = static + triage (read-only). Enable more with `--ext` /
`URM_EXT` / `?ext=`:
`static`, `triage` (default) · `script` (engine escape hatches) · `dbg`
(debuggers + frida + unpacking) · `proxy` (spawn third-party MCP servers).
`--unsafe` unlocks mutate-target/dangerous tools.

## Execution allowlist (R34)

`--allow-exec-glob` (config `allow_exec_globs`, default `["*"]`) restricts
which targets `dbg_start` may launch. Escape hatches (`script_ida_python`,
`script_ghidra_python`, `script_r2_cmd`, `frida_eval`) are meant for project
files; treat any code you pass through them as running with your privileges.

## Audit log (R35)

Every mutating call appends a JSONL line to
`.universal-re-mcp/artifacts/audit.jsonl`: timestamp, tool, args digest,
session id, result code, risk tier.

## Operational hygiene

- Run the server as a normal user; never elevated unless a kernel-debugging
  workflow (windbg `kd`) demands it.
- The HTTP transport binds 127.0.0.1 by default; do not expose it without
  an auth proxy — anyone on the network could drive your debuggers.
- Debuggee processes and Frida hooks execute arbitrary target code: use your
  own fixtures or authorized samples, keep AV/EDR informed per your policy.
- Dumped/unpacked artifacts land under `.universal-re-mcp/artifacts/` and are
  untrusted data — do not execute them.
