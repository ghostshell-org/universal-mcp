---
name: re-devirt
description: Devirtualize VM-protected code (VMProtect, Themida/CodeVirtualizer, KoiVM/.NET) by orchestrating NoVmp, themida-unmutate, OldRod etc. via devirt_auto. Use when unpacking isn't enough because functions are virtualized.
---

# Devirtualization

1. Get a clean image first: `anti_bypass` → `unpack_run` → `unpack_dump`.
2. `devirt_auto(path)` → picks the right tool per protector, checks readiness,
   returns exact command + reference dir. `run=true` auto-runs OldRod (.NET).
3. Playbook: <repo-root>\DEVIRTUALIZATION.md
   - VMProtect 2/3 → NoVmp / vmpdump / Triton walk (references/ cloned)
   - Themida/CV mutation → themida-unmutate
   - .NET KoiVM → OldRod; general .NET → unlicense
4. In IDA, locate vm_entry (push imm32) in .vmp* sections; analyze handler table.
Virtualized funcs stay virtualized unless a lifter covers that build — say so honestly.
