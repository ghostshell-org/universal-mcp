---
name: Bug report
about: Something broke or misbehaves
labels: bug
assignees: ''
---

**What happened?**
A clear description of the bug.

**The exact tool call**
Which MCP tool(s), with arguments (redact paths/secrets you can't share):
```json
{"tool": "...", "arguments": {...}}
```

**Tool output**
Paste the JSON response (especially any `error` / `suggested_fix` fields).

**Environment**
- Windows version:
- Python version (`python --version`):
- How the server is launched (client config / CLI):
- `env_doctor` summary (paste the `engines` + `debuggers` sections):

**Logs**
If relevant: `%USERPROFILE%\.universal-re-mcp\artifacts\*.log` and the audit
log `audit.jsonl` entries around the failure.

**Anything else?**
Symptoms, workarounds, screenshots.
