<div align="center">

# universal-mcp

**One agent-first MCP server for all reverse engineering.**

IDA Pro · Ghidra · radare2 · GDB · x64dbg · WinDbg/CDB · Kestrel/Frida — plus
unpacking, devirtualization, crash triage and the whole local RE toolchain,
behind one non-blocking tool namespace built for AI agents.

[![CI](https://github.com/ghostshell-org/universal-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/ghostshell-org/universal-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-windows-0078D6.svg)](INSTALL.md)
[![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-black.svg)](https://modelcontextprotocol.io)

*Windows-first · 90 tools · no external MCP servers needed*

</div>

---

## Why

Point an AI agent at a binary and it should be able to **triage, unpack,
decompile, debug, pivot and report** — without you copying addresses between
four tools. Existing MCP servers expose one tool each; stacking them means
N configs, N handshakes and no shared session/symbol state. This project is
**one server** that orchestrates everything, with the ergonomics agents need:

- **Structured everything** — every response carries `ok`, actionable
  `error{code, suggested_fix}`, and `next_actions`. No wall-of-text parsing.
- **Never blocks the IDE** — tool bodies run in worker threads; environment
  scans are cached background jobs. Concurrent calls stay sub-second even
  during a 40-second Ghidra analysis.
- **Cross-tier workflows** — `crash_to_source` goes from a `.dmp` to
  decompiled pseudocode of the faulting function in one call (~6s).
  `pivot_to_static` maps any live debugger address into an IDA/Ghidra
  session.
- **Memory across sessions** — renames persist in a symbol DB; every tool
  call is recorded (FTS-searchable) so past analyses are replayable.
- **Detects, never reinstalls** — the doctor finds your existing IDA,
  Ghidra, x64dbg, … and the fetchers only download what's missing, from
  official release pages.

## What's inside

| Area | Highlights |
|---|---|
| **Static engines (EAL)** | IDA Pro 9 (idalib workers, Hex-Rays), Ghidra (PyGhidra + persistent analyzed-project cache), radare2 — one neutral surface, capability matrix, cross-engine `compare_decompilation` / `sync_symbols` |
| **Debuggers (DAL)** | GDB/MI, x64dbg (automate ZMQ + ScyllaHide anti-anti-debug), WinDbg/CDB incl. crash dumps, **Kestrel** (hardened rebranded Frida fork — auto-preferred, stealth IAT hooks) with stock-frida fallback, IDA GUI bridge plugin |
| **Crash triage** | `dbg_open_dump`, `crash_analyze` (structured `!analyze -v`), `crash_to_source` (dump → decompiled faulting function + callers) |
| **Anti-analysis & unpacking** | protector YARA detection (VMProtect/Themida/CV/Enigma/PELock/EXECryptor/ASProtect/UPX/MPRESS), `anti_bypass` (PEB hardening, NtQueryInformationProcess, timing freeze), `unpack_run` OEP trace, `unpack_dump`, PE-sieve / hollows_hunter |
| **Devirtualization** | `devirt_auto` picks & runs the right tool per protector (NoVmp/VTIL, vmpdump, themida-unmutate, OldRod, unlicense) — cloned on demand |
| **Symbols** | cross-engine SQLite symbol memory, Microsoft symbol server fetch, DebugInfo Workbench evidence export |
| **Recording** | every tool call → SQLite+FTS5: `recording_search` / `_timeline` / `_export` / `_stats` |
| **Long tail** | capa, FLOSS, YARA-X, DIE, UPX, jadx, apktool, dnSpy, Cutter, kuna, ImHex, PE-bear, CyberChef, VMPStatic, pe-sieve, hollows_hunter, strings64 + proxy for any third-party MCP server |

Full tool catalog: [TOOL_REFERENCE.md](TOOL_REFERENCE.md) · workflow recipes:
[AGENTS.md](AGENTS.md) · design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Install (Windows)

Humans follow [INSTALL.md](INSTALL.md); **AI agents execute it directly —
it's written as your playbook** (preflight → venv → tool fetch → verify →
IDE registration → skills → smoke test):

```powershell
git clone https://github.com/ghostshell-org/universal-mcp
cd universal-mcp
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[all]"
.venv\Scripts\python scripts\fetch_tools.py      # detect + fetch official releases
.venv\Scripts\python scripts\fetch_skills.py     # latest REA skills from morluto/rea
.venv\Scripts\python -m universal_re_mcp.server --doctor
```

**IDA Pro included**: `fetch_tools.py` handles IDA Pro 9.5 end-to-end — if no
install is detected it silent-installs the org's one-click package (patched
libs + license included, ONE UAC prompt), then wires `idalib` into the venv
(`idapro` wheel + activation) so the doctor reports `engine ida YES`. Existing
installs are detected and reused. Private-release auth is optional
(`URM_GH_TOKEN`); a public mirror works without any token. Skip it with
`--tools r2,upx,...` (any list without `ida`); sources via `URM_IDA_URL`.

Then one MCP entry in any client (opencode / Claude Desktop / Cursor /
Windsurf / anything stdio- or HTTP-MCP-capable — snippets in
[INSTALL.md](INSTALL.md#step-4--register-the-mcp-server-in-the-users-ide) and
`configs/*.json.example`):

```json
{
  "mcpServers": {
    "universal-re": {
      "command": "<repo>\\.venv\\Scripts\\python.exe",
      "args": ["-m", "universal_re_mcp.server", "--ext", "static,triage,dbg,script"],
      "env": { "GHIDRA_INSTALL_DIR": "<your ghidra>", "JAVA_HOME": "<jdk21+>" }
    }
  }
}
```

Guided agent skills ship in `skills/` (`re-triage`, `re-unpack`, `re-debug`,
`re-devirt`, `re-symbols`); `fetch_skills.py` adds the latest
[REA](https://github.com/morluto/rea) skills on top.

## Example session

```
agent: triage D:/samples/suspect.exe
  → triage_file      : PE x64, entropy 7.8 in . UPX0/. UPX1 → packed
  → unpack_scan      : UPX, difficulty low, strategy: trace-to-OEP
  → unpack_run       : OEP at RVA 0x143c9 (section hop confirmed)
  → unpack_dump      : dumped + imports rebuilt (pe-sieve /imp 3)
agent: what validates the license?
  → db_open(ud)      : engine=ida, session db_1
  → static_strings   : "license key must be 16 chars"
  → static_decompile : check_pw() at 0x1400012a0 — xor loop vs table
  → pivot_to_static  : live x64dbg hit @0x7ff6…123 → same function confirmed
  → sym_rename       : check_pw → validate_license_key   (persisted to symdb)
```

Crash triage in one call:

```json
{"tool": "crash_to_source", "arguments": {"path": "C:/dumps/crash.dmp"}}
→ exception c0000005 · faulting crasher+0x14b8 · decompiled `vuln()` (7 lines) · 1 caller
```

## Performance contract

| Operation | Latency |
|---|---|
| MCP initialize | ~2s (once per client session) |
| `env_doctor` | 0.01s cached / ≤0.5s stub while background scan runs |
| concurrent calls during a long analysis | worst 0.55s |
| `crash_analyze` (offline symbols) | ~1s |
| `crash_to_source` (dump → pseudocode) | ~6s |
| Ghidra repeat `db_open` | ~14s JVM boot (analysis cached by content hash) |
| static ops after open | ~0.01s |

Proof harness: `scripts/test_concurrency.py` · crash pipeline:
`scripts/dev/test_crash_pipeline.py`.

## Safety

Read-only by default. `--unsafe` gates target mutation (memory writes, disk
patches, process kill); every mutating call lands in a JSONL audit log.
Authorized-analysis scope only — see [SECURITY.md](SECURITY.md).

## Repo layout

```
src/universal_re_mcp/   server · EAL · DAL · tools · orchestrator · recorder
plugin/                 IDA GUI bridge plugin
skills/                 agent workflow skills        scripts/  fetchers + harnesses
signatures/             protector YARA rules         evals/ tests/ fixtures/
INSTALL.md              agent setup playbook         docs/ARCHITECTURE.md
```

## Contributing & license

[CONTRIBUTING.md](CONTRIBUTING.md) has the ground rules (agent-first JSON
contract, no client blocking, detect-don't-duplicate). MIT — [LICENSE](LICENSE).

Built on the shoulders of IDA Pro, Ghidra, radare2, x64dbg-automate,
ScyllaHide, pe-sieve, capa, FLOSS, Frida, NoVmp, themida-unmutate, OldRod,
unlicense, DebugInfo Workbench, and inspired by the wider RE-MCP community
(ctxdebug, GhidraMCP, ida-pro-mcp). All trademarks belong to their owners.
