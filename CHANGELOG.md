# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- IDA Pro bootstrap (`fetch_tools.py --tools ida`, also in the default set):
  detect-first (existing install reused), else silent-install our one-click
  package (learner-hacker/ida-oneclick private release via `URM_GH_TOKEN`,
  public pixeldrain mirror by default, custom source via `URM_IDA_URL`;
  sha256-pinned; ONE UAC prompt), then idempotent idalib wiring into the
  venv (`idapro-*.whl` + `py-activate-idalib.py` + `idapyswitch
  --force-path`) and a doctor verify that reports `engine ida YES`.
- Crash-dump triage: `dbg_open_dump` (cdb `-z` sessions), `crash_analyze`
  (structured `!analyze -v`: exception code, faulting module+RVA, stack,
  failure bucket) with fast offline-symbol default and opt-in cached
  msdl symbols.
- Orchestrator workflows: `crash_to_source` (dump → analyze → static engine
  decompilation of the faulting function + callers, ~6s end-to-end),
  `pivot_to_static` (live runtime address → static image decompile).
- Session recording: every tool call captured centrally (SQLite + FTS5) with
  `recording_search` / `recording_timeline` / `recording_export` /
  `recording_stats`.
- `scripts/fetch_skills.py`: install the latest REA skills from
  github.com/morluto/rea into any client's skills directory.
- CI (GitHub Actions): pytest on windows-latest × Python 3.11–3.13 + ruff.

### Changed
- Ghidra engine keeps a persistent analyzed-project cache keyed by SHA-256
  (`%LOCALAPPDATA%\universal-re-mcp\ghidra_cache`): repeat `db_open` skips
  auto-analysis (~33s → ~14s JVM boot).
- Non-blocking MCP: all tool bodies offloaded to worker threads; doctor scan
  single-flight + cached in background; `env_doctor` answers in
  milliseconds.
- cdb backend: character-level prompt reader (the `N:MMM>` prompt carries no
  newline — a line-based reader stalls every command on dump sessions).

## [0.1.0] — initial public release

- EAL: IDA Pro (idalib workers, Hex-Rays), Ghidra (PyGhidra headless +
  GhidraMCP GUI bridge), radare2; neutral tool surface, capability matrix,
  cross-engine decompilation diff and symbol sync.
- DAL: GDB/MI (+gdbserver), x64dbg (automate ZMQ + ScyllaHide), WinDbg/CDB,
  Frida, IDA GUI bridge; normalized events, capability matrix.
- Anti-analysis & unpacking: protector YARA detection (VMProtect, Themida,
  CodeVirtualizer, Enigma, PELock, EXECryptor, ASProtect, UPX, MPRESS),
  `anti_bypass` (PEB hardening, NtQueryInformationProcess, timing freeze),
  `unpack_run` OEP tracing, `unpack_dump`, PE-sieve / hollows_hunter.
- Devirtualization orchestration (`devirt_auto`): NoVmp/VTIL, vmpdump,
  themida-unmutate, OldRod, unlicense — cloned on demand.
- Symbol intelligence: cross-engine SQLite symbol memory, Microsoft symbol
  server fetch, DebugInfo Workbench evidence export.
- Proxy subsystem for third-party MCP servers; audit log; eval harness
  (12 scenarios); pytest suite; agent skills (triage, unpack, debug,
  devirt, symbols); INSTALL.md agent playbook; tool/reference fetchers.
