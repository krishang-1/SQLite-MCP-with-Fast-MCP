"""The one place that knows which generation of the ``mcp`` SDK is installed.

1.x ships ``FastMCP``; 2.x renamed it ``MCPServer`` and kept the decorators.
mypy treats ``mcp`` as untyped (see pyproject.toml) so that type checking gives
the same answer whichever SDK version happens to be installed.
"""

from __future__ import annotations

from typing import Any

try:  # mcp >= 2
    from mcp.server.mcpserver import Context
    from mcp.server.mcpserver import MCPServer as Server
    from mcp.server.mcpserver.exceptions import ResourceError
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import Context
    from mcp.server.fastmcp import FastMCP as Server
    from mcp.server.fastmcp.exceptions import ResourceError

from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations

__all__ = [
    "ClientVisibleError",
    "Context",
    "Server",
    "ToolAnnotations",
    "set_server_version",
    "streamable_http_app",
    "supports_elicitation",
]


class ClientVisibleError(ResourceError):  # type: ignore[misc]
    """An exception whose message is meant for the model.

    mcp 2.x replaces the text of every other exception with "Error executing tool X". Of the
    classes it passes on, ResourceError is the only one honoured in both tools and resources.
    """


def set_server_version(server: Server, version: str) -> None:
    """Report our version to clients. Only 2.x accepts it as an argument, so set it afterwards."""
    for name in ("_lowlevel_server", "_mcp_server"):  # 2.x, 1.x
        if hasattr(server, name):
            getattr(server, name).version = version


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


def streamable_http_app(server: Server, *, hosts: list[str], origins: list[str]) -> Any:  # noqa: ANN401 (a Starlette app; mcp is untyped here)
    """The SDK's streamable HTTP ASGI app, with its own DNS-rebinding check set to our lists.

    Our ``HttpGuard`` already checks Host and Origin; the SDK's check is kept on as a second layer,
    with the same lists so that both agree. 2.x takes the settings as an argument, 1.x reads them
    from ``server.settings`` (and pre-fills loopback-only lists, which would refuse a remote Host).
    """
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins
    )
    if hasattr(server, "_lowlevel_server"):  # mcp >= 2
        return server.streamable_http_app(transport_security=security)
    server.settings.transport_security = security  # mcp 1.x
    return server.streamable_http_app()
