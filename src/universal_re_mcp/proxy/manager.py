"""Third-party MCP server proxy (R12).

Spawns arbitrary MCP servers over stdio and re-exposes their tools through this
server as `proxy_<name>_<tool>` plus a generic `proxy_call`.
"""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from ..errors import UrmError


@dataclass
class ProxyServer:
    name: str
    command: str
    args: list[str]
    env: dict[str, str] | None
    tools: list[dict[str, Any]] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    healthy: bool = True
    last_error: str | None = None
    _stack: Any = None
    _session: ClientSession | None = None


class ProxyManager:
    def __init__(self):
        self.servers: dict[str, ProxyServer] = {}
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, name="proxy-loop", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _submit(self, coro, timeout: float = 60):
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result(timeout=timeout)

    async def _spawn(self, srv: ProxyServer) -> None:
        from contextlib import AsyncExitStack
        stack = AsyncExitStack()
        await stack.__aenter__()
        params = StdioServerParameters(command=srv.command, args=srv.args, env=srv.env)
        read, write = await stack.enter_async_context(stdio_client(params))
        session = await stack.enter_async_context(ClientSession(read, write))
        await session.initialize()
        listed = await session.list_tools()
        srv.tools = [
            {"name": t.name, "description": t.description or "",
             "inputSchema": getattr(t, "inputSchema", None) or {}}
            for t in listed.tools
        ]
        srv._stack = stack
        srv._session = session
        srv.healthy = True

    def spawn(self, name: str, command: str, args: list[str] | None = None,
              env: dict[str, str] | None = None, timeout: float = 120) -> ProxyServer:
        if name in self.servers:
            raise UrmError("BAD_ARGS", f"proxy server {name!r} already exists",
                           "call proxy_stop first or pick another name")
        srv = ProxyServer(name=name, command=command, args=list(args or []), env=env)
        try:
            self._submit(self._spawn(srv), timeout=timeout)
        except Exception as exc:
            srv.healthy = False
            srv.last_error = str(exc)
            raise UrmError("INTERNAL", f"failed to spawn proxy {name!r}: {exc}",
                           "check the command/args/env; test it standalone first")
        self.servers[name] = srv
        return srv

    async def _call(self, srv: ProxyServer, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not srv._session:
            raise UrmError("ILLEGAL_STATE", f"proxy {srv.name!r} is not connected")
        res = await srv._session.call_tool(tool, arguments)
        content = []
        for c in getattr(res, "content", []) or []:
            content.append(getattr(c, "text", str(c)))
        return {"isError": bool(getattr(res, "isError", False)),
                "content": content,
                "structured": getattr(res, "structuredContent", None)}

    def call(self, name: str, tool: str, arguments: dict[str, Any] | None = None,
             timeout: float = 120) -> dict[str, Any]:
        srv = self.servers.get(name)
        if not srv:
            raise UrmError("NOT_FOUND", f"no proxy server {name!r}", "call proxy_list")
        try:
            return self._submit(self._call(srv, tool, arguments or {}), timeout=timeout)
        except Exception as exc:
            srv.last_error = str(exc)
            srv.healthy = False
            raise UrmError("INTERNAL", f"proxy call failed: {exc}", retryable=True)

    async def _stop(self, srv: ProxyServer) -> None:
        try:
            if srv._stack:
                await srv._stack.aclose()
        finally:
            srv._session = None
            srv._stack = None
            srv.healthy = False

    def stop(self, name: str) -> dict:
        srv = self.servers.pop(name, None)
        if not srv:
            raise UrmError("NOT_FOUND", f"no proxy server {name!r}")
        try:
            self._submit(self._stop(srv), timeout=30)
        except Exception:
            pass
        return {"stopped": name}

    def list(self) -> list[dict[str, Any]]:
        return [{
            "name": s.name, "command": s.command, "args": s.args,
            "tools": len(s.tools), "healthy": s.healthy,
            "uptime_s": round(time.time() - s.started, 1),
            "last_error": s.last_error,
        } for s in self.servers.values()]

    def health(self, name: str) -> dict[str, Any]:
        srv = self.servers.get(name)
        if not srv:
            raise UrmError("NOT_FOUND", f"no proxy server {name!r}")
        try:
            self._submit(self._ping(srv), timeout=10)
            srv.healthy = True
        except Exception as exc:
            srv.healthy = False
            srv.last_error = str(exc)
        return {"name": name, "healthy": srv.healthy, "last_error": srv.last_error,
                "tools": len(srv.tools)}

    async def _ping(self, srv: ProxyServer) -> None:
        if not srv._session:
            raise RuntimeError("not connected")
        await srv._session.send_ping()
