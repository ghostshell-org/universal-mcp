# INSTALL — agent playbook (Windows)

This file is written as **instructions for an AI agent** (opencode, Claude
Code, Cursor, Copilot Workspace, ZCode, …). A human can follow it too. Execute
the steps in order on the target Windows machine. Every step is idempotent —
if it is already satisfied, skip forward. Never delete or overwrite an
existing tool; this framework **detects and reuses** whatever is installed.

Goal: `universal-re-mcp` running as an MCP server in the user's IDE with the
full local RE toolchain available to it.

---

## Step 0 — Preflight (fast, read-only)

```powershell
python --version          # need >= 3.11 (py -3.11 / py -3.12 / py -3.13 fine)
git --version
```

- If Python is missing or older: `winget install -e --id Python.Python.3.12`
  (accept the default PATH install), then reopen the shell and re-check.
- Note the repo location (`$REPO` below = path containing this file, e.g.
  `D:\tools\universal-mcp`).

## Step 1 — Python environment + package

```powershell
cd $REPO
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -e ".[all]"
```

`[all]` = pyghidra + frida + pyzmq/msgpack (x64dbg) + capstone/pefile/pyelftools.
Base (just `mcp` + pyyaml) is enough for r2-only operation if the user wants
a minimal install.

## Step 2 — Local toolchain (detect-first, download what's missing)

The server never bundles third-party binaries. `scripts/fetch_tools.py`
downloads the **standard set** from official GitHub release pages into the
sibling `tools\` directory (the exact layout the server auto-detects), and
skips anything already on PATH:

```powershell
.venv\Scripts\python scripts\fetch_tools.py
```

- Opt-in extras: `--tools ghidra,jadx,yara` (Ghidra is ~400 MB, needs JDK 21+).
- Catalog: `.venv\Scripts\python scripts\fetch_tools.py --list`
- Custom location: `--tools-root D:\RE\tools` and set `RE_ROOT=D:\RE` for the
  server (all `URM_*` env overrides are documented in `src/universal_re_mcp/config.py`).

Commercial / license-required tools — detect first; IDA is now automated:

| Tool | How the agent should check | If missing |
|---|---|---|
| IDA Pro 9.x | `Test-Path 'C:\Program Files\IDA Professional*'` | **automated**: `fetch_tools.py --tools ida` — reuses an existing install; if absent, silent-installs our one-click package (patch + license included; ONE UAC prompt), wires idalib into the venv (`idapro-*.whl` + `py-activate-idalib.py` + `idapyswitch --force-path`) and verifies `--doctor` reports engine ida YES. Sources: `URM_GH_TOKEN` (private release learner-hacker/ida-oneclick@v1.0) → public pixeldrain mirror → `URM_IDA_URL` custom. Manual fallback: extract the package, run `1-click-setup.cmd`, re-run `--tools ida`. |
| Ghidra | `GHIDRA_INSTALL_DIR` env or `tools\disassemblers\ghidra` | `fetch_tools.py --tools ghidra` + JDK 21 (`fetch_tools.py --tools jdk21`) |
| x64dbg | fetched by the script above | plugin + ScyllaHide are wired automatically |

Tools that are **not on GitHub but still fully automatable** — all routed
through `fetch_tools.py` (winget / official direct links):

```powershell
.venv\Scripts\python scripts\fetch_tools.py --tools windbg,jdk21,msys2-gdb     # winget
.venv\Scripts\python scripts\fetch_tools.py --tools pestudio,resource-hacker   # direct zips
.venv\Scripts\python scripts\fetch_tools.py --tools kestrel                    # hardened frida fork
```

**Kestrel** (github.com/ghostshell-org/kestrel) is the PREFERRED dynamic-
instrumentation engine: a hardened, fully rebranded Frida fork (no
frida-identifiable names/symbols/strings, stealth IAT hooks) that is
API-identical to frida. The fetcher installs the python package + agent
binaries into the venv and the server uses it automatically (falls back to
stock frida only if kestrel is absent).

- **WinDbg** (winget `Microsoft.WinDbg`): after install set `URM_CDB` to the
  `cdbX64.exe` under `%LOCALAPPDATA%\Microsoft\WindowsApps\Microsoft.WinDbg_*\`
- **JDK 21** (winget `EclipseAdoptium.Temurin.21.JDK`): set `JAVA_HOME` to the
  install dir (needed by Ghidra/jadx/apktool)
- **GDB** (winget `MSYS2.MSYS2` + auto `pacman -S mingw-w64-ucrt-x86_64-gdb`):
  add `C:\msys64\ucrt64\bin` to PATH
- **pestudio** (direct from winitor.com "current" link) and
  **Resource Hacker** (direct from angusj.com) — optional GUI helpers, not
  required by any MCP tool

Only IDA Pro remains a true manual step (commercial license — ask the user).

Reference repos (devirtualization, anti-analysis, devirt_auto targets) are
cloned on demand — never bundle them:

```powershell
.venv\Scripts\python scripts\fetch_references.py            # core set
.venv\Scripts\python scripts\fetch_references.py --all      # everything
```

Latest REA skills (github.com/morluto/rea — reverse-engineer-anything and
friends) install the same way, straight from the repo's main branch:

```powershell
.venv\Scripts\python scripts\fetch_skills.py                # core REA skill
.venv\Scripts\python scripts\fetch_skills.py --all          # all REA skills
.venv\Scripts\python scripts\fetch_skills.py --dest C:/Users/<you>/.claude/skills
```

Re-run any time to refresh to the newest version (idempotent).

Audit the full bootstrap matrix any time (every tool the MCP uses → its
fetch/pip/manual route):

```powershell
.venv\Scripts\python scripts\check_coverage.py
```

## Step 3 — Verify the environment

```powershell
.venv\Scripts\python -m universal_re_mcp.server --doctor
```

Expect engines `ida`/`ghidra`/`r2` YES as available. Missing entries print
install hints — fix the cheap ones, report the licensed ones to the user.

## Step 4 — Register the MCP server in the user's IDE

The server command is always:

```
<REPO>\.venv\Scripts\python.exe -m universal_re_mcp.server --ext static,triage,dbg,script
```

Extensions: `static,triage,dbg,script,proxy` (+ `--unsafe` for
mutate-target ops — only with explicit user consent).
Recommended env: `GHIDRA_INSTALL_DIR`, `JAVA_HOME`, `URM_CDB`, `PYTHONPATH=<REPO>\src`
(the last one only needed if not installed with `pip install -e`).

Pick the client the user actually uses:

**opencode** — `C:\Users\<user>\.config\opencode\opencode.json` → `mcp.servers`:
```json
"universal-re": {
  "type": "local",
  "command": ["<REPO>\\.venv\\Scripts\\python.exe", "-m", "universal_re_mcp.server",
              "--ext", "static,triage,dbg,script"],
  "environment": { "GHIDRA_INSTALL_DIR": "<GHIDRA_DIR>", "JAVA_HOME": "<JDK21>" },
  "timeout": { "startup": 20000, "execution": 600000 },
  "enabled": true
}
```

**Claude Desktop** — `%APPDATA%\Claude\claude_desktop_config.json` → `mcpServers`:
```json
"universal-re": {
  "command": "<REPO>\\.venv\\Scripts\\python.exe",
  "args": ["-m", "universal_re_mcp.server", "--ext", "static,triage,dbg,script"],
  "env": { "GHIDRA_INSTALL_DIR": "<GHIDRA_DIR>", "JAVA_HOME": "<JDK21>" }
}
```

**Cursor / Windsurf / generic MCP client** — same command/args/env in the
client's MCP config (`~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`,
or the client's settings UI). `streamable-http` transport is also supported:
run with `--transport streamable-http --port 8765` and point the client at
`http://127.0.0.1:8765/mcp`.

**Any other IDE**: if it speaks stdio MCP, the command block above works
verbatim. If it has no MCP support, run the HTTP transport and bridge.

## Step 5 — Install the skills (agent workflows)

Copy `skills/re-*` into the client's skill directory so agents get guided
workflows:

- opencode: `C:\Users\<user>\.config\opencode\skills\`
- Claude Code: `C:\Users\<user>\.claude\skills\`
- Cursor: `.cursor\skills\` in the workspace
- generic: any folder the client documents for skills (each skill is a
  self-contained `SKILL.md` with YAML frontmatter — `name`, `description`)

```powershell
Copy-Item -Recurse $REPO\skills\re-* $HOME\.config\opencode\skills\
```

Optionally add the latest REA skills (reverse-engineer-anything) from
github.com/morluto/rea — Step 2's `fetch_skills.py` installs them into any
destination directory.

## Step 6 — Smoke test (proves the IDE will never hang)

```powershell
.venv\Scripts\python scripts\test_concurrency.py
```

Must print `PASS` — server answers concurrent requests while a long analysis
runs. Then in the IDE, ask the agent to call `env_doctor` (returns instantly;
first full scan completes in the background) and `triage_file` on any binary.

## Troubleshooting

| Symptom | Fix |
|---|---|
| IDE "MCP not responding" at startup | doctor runs in background; handshake is ~2s. If still slow, check antivirus isn't blocking the venv python |
| `ENGINE_MISSING ida` | idalib wheel not installed in the venv (Step 2 table) |
| `ENGINE_MISSING ghidra` | set `GHIDRA_INSTALL_DIR` + `JAVA_HOME` (JDK 21+) and `pip install pyghidra` |
| x64dbg backend "plugin MISSING" | re-run `fetch_tools.py` (it copies the automate + ScyllaHide plugins), restart x64dbg once |
| tool call interrupted by the IDE | raise the client's MCP execution timeout (opencode: `timeout.execution`) |
| Ghidra open slow (first time only) | one-time full analysis; cached afterwards in `%LOCALAPPDATA%\universal-re-mcp\ghidra_cache` |
