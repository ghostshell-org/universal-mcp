"""Proxy tools (ext=proxy): spawn/list/health/call/stop third-party MCP servers."""

from __future__ import annotations

import json
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..context import AppContext
from .common import error


def register(mcp: FastMCP, ctx: AppContext) -> None:
    pm = ctx.proxies
    registered: set[str] = set()

    def _register_dynamic(server_name: str, tools: list[dict[str, Any]], cap: int = 40) -> int:
        count = 0
        for t in tools[:cap]:
            raw = f"proxy_{server_name}_{t['name']}"
            fname = re.sub(r"[^A-Za-z0-9_-]", "_", raw)[:64]
            if fname in registered:
                continue

            def make(tool_name: str):
                def fn(arguments: dict[str, Any] | None = None) -> dict[str, Any]:
                    try:
                        res = pm.call(server_name, tool_name, arguments or {})
                        return {"ok": not res.get("isError", False), "proxy": server_name,
                                "tool": tool_name, "result": res}
                    except Exception as exc:
                        return error(fname, exc)
                fn.__name__ = fname
                return fn

            try:
                mcp.add_tool(make(t["name"]), name=fname,
                             description=f"[proxy:{server_name}] {t.get('description') or t['name']}"[:300])
                registered.add(fname)
                count += 1
            except Exception:
                continue
        return count

    @mcp.tool(name="proxy_spawn",
              description="Spawn any third-party MCP server over stdio and re-expose its tools as "
                          "proxy_<name>_<tool>. Example: proxy_spawn(name='peview', "
                          "command='python', args=['-m','peview_mcp'])")
    def proxy_spawn(name: str, command: str, args: list[str] | None = None,
                    env: dict[str, str] | None = None) -> dict[str, Any]:
        try:
            srv = pm.spawn(name, command, args=args, env=env)
            exposed = _register_dynamic(name, srv.tools)
            return {"ok": True, "name": name, "tools": srv.tools,
                    "count": len(srv.tools), "exposed_tools": exposed,
                    "note": f"call them as proxy_{name}_<tool>, or use proxy_call",
                    "next_actions": [
                        {"tool": "proxy_call", "args": {"name": name, "tool": srv.tools[0]["name"] if srv.tools else ""}},
                        {"tool": "proxy_health", "args": {"name": name}},
                    ]}
        except Exception as exc:
            return error("proxy_spawn", exc)

    @mcp.tool(name="proxy_list", description="List spawned third-party MCP servers, their tool counts and health.")
    def proxy_list() -> dict[str, Any]:
        servers = pm.list()
        return {"ok": True, "servers": servers, "total": len(servers)}

    @mcp.tool(name="proxy_health", description="Ping a proxied MCP server and report its health.")
    def proxy_health(name: str) -> dict[str, Any]:
        try:
            return {"ok": True, **pm.health(name)}
        except Exception as exc:
            return error("proxy_health", exc)

    @mcp.tool(name="proxy_call",
              description="Call a tool on a proxied MCP server. arguments is a JSON object matching that "
                          "server's schema (see proxy_spawn output). Example: proxy_call(name='x', tool='y', arguments={})")
    def proxy_call(name: str, tool: str, arguments: dict[str, Any] | None = None,
                   timeout_s: int = 120) -> dict[str, Any]:
        try:
            res = pm.call(name, tool, arguments or {}, timeout=timeout_s)
            return {"ok": not res.get("isError", False), "name": name, "tool": tool, "result": res}
        except Exception as exc:
            return error("proxy_call", exc)

    @mcp.tool(name="proxy_stop", description="Stop and dispose a proxied MCP server.")
    def proxy_stop(name: str) -> dict[str, Any]:
        try:
            return {"ok": True, **pm.stop(name)}
        except Exception as exc:
            return error("proxy_stop", exc)
