"""Generate TOOL_REFERENCE.md from the live FastMCP tool registry (R38)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from universal_re_mcp.config import load_config
from universal_re_mcp.context import AppContext
from universal_re_mcp.server import build_server


def main() -> None:
    cfg = load_config(cli_exts=["all"])
    ctx = AppContext(cfg=cfg, root=ROOT)
    ctx.doctor = {"engines": {}, "debuggers": {}}
    mcp = build_server(cfg, ctx)
    tools = mcp._tool_manager.list_tools()
    groups: dict[str, list] = {}
    for t in sorted(tools, key=lambda x: x.name):
        prefix = t.name.split("_", 1)[0]
        groups.setdefault(prefix, []).append(t)
    lines = ["# TOOL_REFERENCE — generated from the live server\n",
             f"Total tools: **{len(tools)}** (extensions: all)\n",
             "> Regenerate: `python scripts/gen_tool_reference.py`\n"]
    risk = {
        "dbg": "mutate-target", "bp": "mutate-target", "frida": "mutate-target",
        "unpack": "mutate-target", "dump": "mutate-target", "anti": "mutate-target",
        "mem": "mixed (write=mutate-target)", "reg": "mixed (write=mutate-target)",
        "patch": "mutate-db", "sym": "mutate-db", "type": "mutate-db", "db": "mixed",
    }
    for prefix in sorted(groups):
        lines.append(f"\n## `{prefix}_*` ({len(groups[prefix])})\n")
        for t in groups[prefix]:
            desc = (t.description or "").strip().replace("\n", " ")
            params = ""
            try:
                schema = t.parameters or {}
                props = schema.get("properties", {})
                required = set(schema.get("required", []))
                params = ", ".join(
                    f"**{k}**{'*' if k in required else ''}:{v.get('type', '?')}"
                    for k, v in props.items())
            except Exception:
                pass
            lines.append(f"- ### `{t.name}`\n  {desc}\n"
                         f"  - params: {params or '—'}\n"
                         f"  - risk tier: {risk.get(prefix, 'safe')}\n")
    out = ROOT / "TOOL_REFERENCE.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {out} ({len(tools)} tools)")


if __name__ == "__main__":
    main()
