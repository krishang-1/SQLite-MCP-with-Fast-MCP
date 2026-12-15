"""The one place that knows which generation of the ``mcp`` SDK is installed.

1.x ships ``FastMCP``; 2.x renamed it ``MCPServer`` and kept the decorators.
mypy treats ``mcp`` as untyped (see pyproject.toml) so that type checking gives
the same answer whichever SDK version happens to be installed.
"""

from __future__ import annotations

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server

from mcp.types import ToolAnnotations

__all__ = ["Server", "ToolAnnotations"]
