# universal-mcp

**One agent-first MCP server for all reverse-engineering tools.** IDA Pro
(Hex-Rays via idalib), Ghidra (PyGhidra headless + GUI bridge), radare2,
GDB/MI, x64dbg, WinDbg/CDB, Frida — plus the local toolchain (capa, FLOSS,
YARA-X, Detect It Easy, UPX, pe-sieve, hollows_hunter, ScyllaHide, jadx,
strings) and curated devirtualization integrations (NoVmp/VTIL,
themida-unmutate, OldRod, unlicense, …).

One server. One config. One tool namespace (~85 tools). Built for AI agents,
tuned to never block an IDE: cached background environment scans and
thread-offloaded tool calls keep every client responsive even while a
42-second Ghidra analysis is running.

> **Windows-first.** The bootstrap, tool fetcher and debugger backends target
> Windows 10/11 x64. Most static tooling also works on Linux/macOS, but the
> supported path is Windows.

## Install (Windows)

Humans: follow [INSTALL.md](INSTALL.md) top to bottom.
**AI agents: execute [INSTALL.md](INSTALL.md) directly — it is written as
your playbook** (preflight → venv → tool fetch → verify → IDE registration →
skills → smoke test). Highlights:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[all]"
.venv\Scripts\python scripts\fetch_tools.py        # detect + fetch official releases
.venv\Scripts\python -m universal_re_mcp.server --doctor
```

Then add ONE MCP entry to any client (opencode, Claude Desktop, Cursor,
Windsurf, … — full snippets in [INSTALL.md](INSTALL.md#step-4--register-the-mcp-server-in-the-users-ide)):

```json
{
  "mcpServers": {
    "universal-re": {
      "command": "<REPO>\\.venv\\Scripts\\python.exe",
      "args": ["-m", "universal_re_mcp.server", "--ext", "static,triage,dbg,script"],
      "env": { "GHIDRA_INSTALL_DIR": "<your ghidra>", "JAVA_HOME": "<jdk21+>" }
    }
  }
}
```

Streamable HTTP for multi-client use:
`python -m universal_re_mcp.server --transport streamable-http --port 8765 --ext all`

## First calls

1. `env_doctor()` — instant cached host scan (full scan runs in background)
2. `triage_file(path=...)` — hashes, format, packer hints, PE/ELF facts
3. `db_open(path=..., engine='auto')` → `session_id`
4. `static_functions` → `static_strings` → `static_decompile`
5. `sym_rename` / `sym_comment` / `db_save`

Guided workflows ship as skills (`skills/re-*`): triage, unpack, debug,
devirtualize, symbols — copy them into your client's skills directory
(Step 5 of INSTALL.md).

## What's inside

- **Static engines**: IDA Pro 9.5 (idalib workers, Hex-Rays), Ghidra
  (PyGhidra headless with persistent analyzed-project cache — repeat opens
  skip auto-analysis — + GhidraMCP GUI bridge), radare2 — one neutral tool
  surface, capability matrix, cross-engine `compare_decompilation`/`sync_symbols`.
- **Debuggers (DAL)**: GDB/MI (+gdbserver), x64dbg (automate ZMQ plugin +
  ScyllaHide anti-anti-debug), WinDbg/CDB, Frida 17, IDA GUI bridge plugin
  (`plugin/ida_universal_bridge.py`).
- **Anti-analysis & unpacking**: `unpack_scan` (VMProtect/Themida/
  CodeVirtualizer/Enigma/PELock/EXECryptor/ASProtect/UPX/MPRESS detection +
  strategy), `anti_scan_static`, `anti_bypass` (Frida hook suite + PEB
  hardening + timing freeze), `unpack_run` (x64dbg conditional trace to OEP,
  gdb fallback), `unpack_dump` (virtual main-module dump + PE-sieve),
  `dump_process` (pe-sieve / hollows_hunter).
- **Devirtualization orchestration**: `devirt_auto` picks and runs the right
  curated tool per protector (NoVmp/vmpdump for VMProtect, themida-unmutate
  for Themida/CV mutation, OldRod/unlicense for .NET VMs); clones them on
  demand via `scripts/fetch_references.py`. See
  [DEVIRTUALIZATION.md](DEVIRTUALIZATION.md).
- **Symbol intelligence**: cross-engine SQLite symbol memory (renames survive
  sessions/engines), `sym_fetch` (Microsoft symbol server), `sym_generate`
  (DebugInfo Workbench evidence export).
- **Long-tail toolchain**: capa, FLOSS, YARA-X, DIE, UPX, Sysinternals
  strings, jadx, dnSpy, peview — all auto-detected, never re-installed.
- **Proxy**: spawn any third-party MCP server, re-exposed as
  `proxy_<name>_<tool>`.

## Performance contract

| Operation | Latency |
|---|---|
| MCP initialize | ~2s (SDK import floor, once per client session) |
| `env_doctor` | 0.01s cached / ≤0.5s stub while first scan runs in background |
| concurrent calls during a long analysis | worst 0.55s (event loop never blocked) |
| Ghidra repeat `db_open` | ~14s JVM boot (analyzed project cached in `%LOCALAPPDATA%`) |
| static ops after open | ~0.01s |

Proof harness: `scripts/test_concurrency.py`.

## Safety

Read-only by default. `--unsafe` gates target mutation (mem_write, patches on
disk, process kill). Every mutating call is written to a JSONL audit log.
See [SECURITY.md](SECURITY.md).

## Repo layout

```
src/universal_re_mcp/   server, EAL (engines), DAL (debuggers), tools, proxy
plugin/                 IDA GUI bridge plugin (install into IDA plugins dir)
skills/                 agent workflow skills (re-triage, re-unpack, ...)
signatures/             YARA rules (protector detection)
scripts/                fetch_tools.py, fetch_references.py, test_concurrency.py
evals/ tests/ fixtures/ eval harness, pytest suite, sample targets
INSTALL.md              the agent playbook — full Windows setup
AGENTS.md               11 workflow recipes        TOOL_REFERENCE.md  ~90 tools
DEVIRTUALIZATION.md     protector playbook          SECURITY.md
```

## License

MIT — see [LICENSE](LICENSE).
