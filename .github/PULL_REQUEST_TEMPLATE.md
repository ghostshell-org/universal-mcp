## What

<!-- One-paragraph summary of the change. -->

## Why

<!-- The problem this solves / the capability this adds. Link issues. -->

Closes #

## How

<!-- Key design decisions, files touched, new tools added. -->

## Verification

- [ ] `python -m compileall -q src/universal_re_mcp` passes
- [ ] `pytest tests/ -q` passes
- [ ] If a tool changed: exercised it end-to-end (paste output / timings)
- [ ] If tool surface changed: regenerated `TOOL_REFERENCE.md`
      (`python scripts/gen_tool_reference.py`)
- [ ] Docs updated (README / AGENTS.md / INSTALL.md as needed)

## Safety

<!-- Does this add mutate-target/dangerous capability? If so, is it gated
     behind --unsafe and audited? -->
