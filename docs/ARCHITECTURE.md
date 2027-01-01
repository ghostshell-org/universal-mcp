# Architecture

One process, one MCP namespace, many engines. The server never blocks, the
agent never gets walls of text.

```mermaid
flowchart TB
    subgraph CLIENT["MCP client (opencode / Claude / Cursor / …)"]
        AGENT[IDE agent]
    end

    subgraph SERVER["universal-re-mcp (one process)"]
        TRANSPORT[stdio or streamable-http]
        WRAPPER[tool wrapper: thread offload + session recording]
        TOOLS["tools/*: static_ dbg_ sym_ unpack_ crash_ pivot_ recording_ …"]

        subgraph EAL["EAL — Engine Abstraction Layer"]
            IDA[IDA Pro\nidalib worker subprocess]
            GHIDRA[Ghidra\nPyGhidra worker + project cache]
            R2[radare2\nraw pipe]
        end

        subgraph DAL["DAL — Debugger Abstraction Layer"]
            GDB[GDB/MI]
            X64[x64dbg automate\nZMQ + ScyllaHide]
            CDB[WinDbg/CDB\ncrash dumps]
            FRIDA[Frida]
            IDAGUI[IDA GUI bridge]
        end

        ORCH[orchestrator\ncrash_to_source · pivot_to_static]
        SYMDB[(symbol memory\nSQLite)]
        REC[(recordings\nSQLite FTS5)]
        DOCTOR[env_doctor\nbackground, cached]
    end

    TOOLS2["long-tail: capa · FLOSS · YARA-X · DIE · UPX · pe-sieve ·
hollows_hunter · jadx · strings · devirt tools"]
    REFS["references/ (cloned on demand):
NoVmp · themida-unmutate · OldRod · unlicense · …"]

    AGENT <--> TRANSPORT <--> WRAPPER <--> TOOLS
    TOOLS --> EAL & DAL & ORCH & TOOLS2
    ORCH --> DAL & EAL
    ORCH -.clones.-> REFS
    TOOLS --> SYMDB & REC & DOCTOR
```

## Layers

| Layer | Job | Key invariant |
|---|---|---|
| **server.py** | FastMCP assembly, extension gating (`static,triage,dbg,script,proxy`), `--unsafe` | handshake < ~2s; every tool body runs in a worker thread; every call recorded |
| **tools/** | neutral JSON tool surface (prefixes `static_` `dbg_` `sym_` …) | responses carry `ok` / `error{code,suggested_fix}` / `next_actions` |
| **EAL** | `AnalysisEngine` protocol → engine worker subprocesses (JSON-line RPC) | engines isolated; one worker per session; IDA/Ghidra work never touches the MCP event loop |
| **DAL** | `DebuggerBackend` protocol, normalized `DebugEvent`s, session/target state machines | backend-agnostic tools; capability matrix answers "can it do watchpoints?" |
| **orchestrator** | compound cross-tier workflows | deterministic pipelines over EAL+DAL (no embedded LLM — the IDE agent IS the reasoning loop) |
| **doctor** | host environment scan | single-flight background thread + cache; `env_doctor` never blocks |
| **recorder** | SQLite(+FTS5) log of every call | written centrally by the tool wrapper, zero per-tool code |

## Design decisions worth knowing

- **No embedded LLM.** Agent-first means the client's model does the
  reasoning; the server provides deterministic compound tools
  (`crash_to_source`) instead of a ReAct loop with API keys.
- **Workers over in-process.** idalib and PyGhidra run in subprocess
  workers (stdout protocol) so engine crashes, licenses and JVMs can never
  corrupt the MCP stream.
- **Persistent caches keyed by content hash.** Ghidra analyzed projects
  (`%LOCALAPPDATA%\universal-re-mcp\ghidra_cache\<sha16>`) and symbol
  memory make repeat work fast without staleness risk.
- **cdb prompt reader is character-level.** The `N:MMM>` prompt has no
  newline; a line-based reader makes every command look hung on dumps.
- **Fast defaults, expensive options opt-in.** Dump analysis defaults to
  offline symbols (≈1s); `symbols=true` enables cached msdl downloads.

## Extension gating

`--ext static,triage,dbg,script,proxy` (+ `all`). `dbg` builds the DAL,
`triage` the anti-analysis/unpacking/devirt tools, `script` raw escape
hatches (also requires `--unsafe`), `proxy` third-party MCP spawning.
