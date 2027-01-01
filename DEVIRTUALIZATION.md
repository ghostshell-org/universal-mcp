# DEVIRTUALIZATION.md — the playbook (references cloned under references/)

Identify the VM first with `unpack_scan`, then follow the matching pipeline.

## VMProtect 2.x/3.x x64
| tool | refs dir | approach |
|---|---|---|
| **NoVmp** | `NoVmp` | static devirt → VTIL → recompile (VMP 3.0–3.5) |
| **vmpdump / vmpattack** | `vmpdump` | dynamic dumper + import fixer over VTIL |
| **vmprofiler** | `vmprofiler*` | VM handler profiler (pairs with vmp2 files) |
| **vmprotect-dumper** | `vmprotect-dumper` | section-unpack monitor + IAT rebuild |
| **Triton devirt** | `VMProtect-devirtualization` | Salwan's symbolic-execution walk of the VM |
**Agent flow:** `unpack_scan` → `anti_bypass` → `unpack_run` (OEP) → `unpack_dump` →
open dump in IDA → locate vm_entry (`push imm32; vm_entry`) → run the chosen tool
against the dump; lift to VTIL, read the optimized output.

## Themida / WinLicense / CodeVirtualizer
| tool | refs dir | approach |
|---|---|---|
| **themida-devirt** | `themida-devirt` | restores logic from VM bytecode |
| **themida-unmutate** | `themida-unmutate` | static de-mutation (Recon 2024) |
| **unthemidator** | (reddit find) | auto unpacker/dump fixer v3.0–v4 |
**Agent flow:** x64dbg + ScyllaHide (VMProtect profile) → section-hop OEP →
`unpack_dump` → for *mutated* (not virtualized) functions run themida-unmutate.

## .NET VMs (KoiVM/ConfuserEx, Themida-.NET, VirtualGuard)
| tool | refs dir | approach |
|---|---|---|
| **OldRod** | `OldRod` | automated KoiVM → CIL devirtualizer |
| **unlicense** | `unlicense` | automated .NET unpacker (Themida/WinLicense/.NET Reactor...) |
| curated list | `dotnet-deobfuscator-list` | pick per-protector .NET deobfuscator |

## Generic engines (pip-installable, doctor-detected)
`unicorn` (emulate handlers), `miasm`/`angr` (symbolic lift), `Triton` (DSE),
`capstone` (already core). Use `frida_stalker`/x64dbg traces as ground truth.

## Research reading
- Lifting Binaries Part 0 (nac-l, 2025) · Static Devirtualization of Themida
  (Aftermath Labs) · Recon 2024 "Seeing Through Themida's Code Mutation".
