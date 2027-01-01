---
name: re-unpack
description: Unpack packed/protected binaries (UPX, VMProtect, Themida, Enigma, PELock, EXECryptor...) to OEP and dump a working image with universal-re tools. Use when a binary is packed or "unpack this" is asked.
---

# Unpacking pipeline

1. `unpack_scan(path)` → protector + strategy.
2. Harden: `anti_bypass(path=...)` (spawns frida + full anti-anti-debug suite) or
   use x64dbg (ScyllaHide auto-active).
3. `unpack_run(path)` → runs to OEP via x64dbg conditional trace (auto backend);
   returns session_id + OEP RVA. No hop? → TLS gate / waiting stub / fully
   virtualized (see DEVIRTUALIZATION.md).
4. `unpack_dump(session_id)` → virtual main-module dump + pe-sieve pass.
5. `unpack_scan(path=<dump>)` to confirm clean, then `db_open` the dump.
UPX-only shortcut: `upx_unpack` (needs --unsafe + confirm).
NEVER execute dumped files; they are untrusted artifacts.
