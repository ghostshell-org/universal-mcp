# Contributing to universal-mcp

Thanks for helping build the one MCP server for reverse engineering.

## Ground rules

1. **Authorized analysis only.** This project is for defensive security,
   malware triage, crash analysis, CTFs, and research on software you own or
   are licensed to test. Contributions that add offensive capability aimed at
   third parties (DRM circumvention for piracy, targeting other users'
   machines, evasion for malicious purposes) will be rejected.
2. **Agent-first.** Every tool returns structured JSON with actionable
   fields (`ok`, `error.code`, `suggested_fix`, `next_actions`). If an LLM
   can't act on the response unaided, keep designing.
3. **Never block the client.** Tool bodies run in worker threads; any new
   wait must be bounded and caller-controlled. No unbounded reads, polls or
   network calls.
4. **Detect, don't duplicate.** We orchestrate existing tools (IDA, Ghidra,
   r2, debuggers, …). Don't vendor binaries or reimplement engines; wire them
   behind the EAL/DAL abstractions.

## Development setup

```powershell
git clone https://github.com/ghostshell-org/universal-mcp
cd universal-mcp
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[all]" pytest
.venv\Scripts\python -m pytest tests/ -q          # must pass
.venv\Scripts\python -m universal_re_mcp.server --doctor
```

Architecture orientation: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) —
EAL (engines), DAL (debuggers), tools tiers, extension gating, the
non-blocking server contract.

## Making changes

- Match the existing style (type hints, small functions, module docstrings
  that cite requirements like R6/M4).
- New engine → implement `AnalysisEngine` in `src/universal_re_mcp/eal/`.
  New debugger → `DebuggerBackend` in `src/universal_re_mcp/dal/`.
- New tools → the right `tools/*_tools.py` module + register in
  `server.py`; keep names under the established prefixes
  (`static_`, `dbg_`, `sym_`, `unpack_`, …).
- Tool surface changed? Regenerate the reference:
  `.venv\Scripts\python scripts/gen_tool_reference.py`.
- Add/extend a test in `tests/` for anything non-trivial.

## Pull requests

- Small, focused PRs. Fill in the PR template.
- `pytest` green and `compileall` clean is the entry bar; CI runs both.
- For long-running verification (unpacking a real sample, dump triage),
  include timings — performance is a feature here.

## Reporting security issues

Use GitHub's private vulnerability reporting on this repo, or see
[SECURITY.md](SECURITY.md). Do not open public issues for exploitable
problems in the server itself.
