"""The one place that knows which generation of the ``mcp`` SDK is installed.

1.x ships ``FastMCP``; 2.x renamed it ``MCPServer`` and kept the decorators.
mypy treats ``mcp`` as untyped (see pyproject.toml) so that type checking gives
the same answer whichever SDK version happens to be installed.
"""

from __future__ import annotations

try:  # mcp >= 2
    from mcp.server.mcpserver import Context
    from mcp.server.mcpserver import MCPServer as Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import Context
    from mcp.server.fastmcp import FastMCP as Server

from mcp.types import ToolAnnotations

__all__ = ["Context", "Server", "ToolAnnotations", "supports_elicitation"]


def supports_elicitation(ctx: Context) -> bool:
    """Whether the connected client said it can show the user a form."""
    if hasattr(type(ctx), "client_capabilities"):  # mcp >= 2
        capabilities = ctx.client_capabilities
    else:
        params = ctx.session.client_params
        capabilities = params.capabilities if params is not None else None
    elicitation = getattr(capabilities, "elicitation", None)
    if elicitation is None:
        return False
    # An empty capability means forms; a client may also declare only URL mode.
    return elicitation.form is not None or elicitation.url is None
