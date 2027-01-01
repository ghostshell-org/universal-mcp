"""universal-re-mcp: one MCP server for every reverse-engineering tool.

Layers:
    transport (stdio / streamable HTTP)
    session manager (leases, multi-engine)
    tool router (extension-gated domains)
    EAL (static analysis engines) + DAL (debugger backends) + proxy subsystem
"""

__version__ = "0.1.0"
