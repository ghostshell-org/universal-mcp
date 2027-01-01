---
name: re-symbols
description: Fetch real PDBs from the Microsoft symbol server and persist/replay your renames across sessions and engines with universal-re symbol tools. Use for "get symbols" or when resuming analysis of a known binary.
---

# Symbol workflow

1. `sym_fetch(path=<PE>)` — auto-extracts GUID/age, downloads matching PDB into
   the symbols cache (msdl.symbol.microsoft.com).
2. Rename as you analyze: `sym_rename` — every name is stored in symbols.db
   keyed by file SHA; `db_open(recall_symbols=true)` (default) replays them in
   ANY engine on ANY later session.
3. `sym_generate(session_id)` — exports your recovered knowledge as
   DebugInfo Workbench evidence + the DIW command to build a real PDB/DWARF
   companion consumable by IDA/Ghidra/x64dbg.
4. `sync_symbols(src_session, dst_engine)` to push names into a second engine now.
