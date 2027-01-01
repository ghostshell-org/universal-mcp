---
name: re-triage
description: Triage any unknown binary with the universal-re MCP — identify format, packer/protector, anti-analysis defenses, and pick the best engine. Use when the user drops an unknown exe/dll/so/apk or asks "what is this".
---

# Binary triage via universal-re-mcp

1. Call `env_doctor` once per session; confirm engines (ida/ghidra/r2) are YES.
2. `triage_file(path=<abs path>)` — hashes, PE/ELF facts, entropy, .NET check.
3. `unpack_scan(path=...)` — protector ID + difficulty + strategy.
4. `anti_scan_static(path=...)` — anti-debug/anti-VM indicators.
5. `engine_pick(path=...)` then `db_open(path=..., engine=auto)` (recall_symbols=true).
6. `static_functions` / `static_imports` / `static_strings` for the surface.
Report: format, protector+confidence, defenses, entry-point section, and the
recommended next step. Follow every `suggested_fix` in error responses.
Full recipes: <repo-root>\AGENTS.md
