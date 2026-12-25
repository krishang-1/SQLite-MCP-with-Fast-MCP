"""Streamable HTTP transport: the SDK's app behind ``HttpGuard``, served by uvicorn.

The guard is the outermost layer, so every request passes its checks (URL credentials, Host,
Origin, lockout, bearer token, body size) before the SDK parses anything. Behind it the same
``GuardedTools`` serve the same tools as over stdio: the guardrails do not know or care which
transport a call came in on.

uvicorn's access log is off (it writes to stdout and would log request paths) and its own
logging goes through ours, to stderr.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from sqlite_mcp_guard.http_guard import (
    ASGIApp,
    FailureLimiter,
    HttpGuard,
    HttpGuardConfig,
    audit_sink,
    check_bind,
    default_hosts,
    is_loopback,
)
from sqlite_mcp_guard.redaction import register_secret
from sqlite_mcp_guard.sdk import Server, streamable_http_app
from sqlite_mcp_guard.tools import GuardedTools

if TYPE_CHECKING:
    import uvicorn

log = logging.getLogger("sqlite_mcp_guard.http")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765


def allowed_hosts(host: str, port: int) -> frozenset[str]:
    """Loopback names, plus the bind address itself when the operator chose a remote one."""
    hosts = set(default_hosts(port))
    if not is_loopback(host):
        name = f"[{host}]" if ":" in host else host
        hosts.add(f"{name.lower()}:{port}")
    return frozenset(hosts)


def build_app(
    server: Server,
    tools: GuardedTools,
    *,
    host: str,
    port: int,
    token: str | None,
    limiter: FailureLimiter | None = None,
    no_auth: bool = False,
) -> ASGIApp:
    if token is not None:
        # The token may be any printable ASCII, so the token-shape rule alone could miss it.
        register_secret(token)
    hosts = allowed_hosts(host, port)
    origins = frozenset(f"http://{h}" for h in hosts)
    inner = streamable_http_app(server, hosts=sorted(hosts), origins=sorted(origins))
    config = HttpGuardConfig(
        token=token,
        allowed_hosts=hosts,
        allowed_origins=origins,
        limiter=limiter or FailureLimiter(),
        no_auth=no_auth,
    )
    return HttpGuard(inner, config, audit_sink(tools.audit))


def uvicorn_config(app: ASGIApp, *, host: str, port: int) -> uvicorn.Config:
    import uvicorn

    return uvicorn.Config(
        app,
        host=host.strip("[]"),
        port=port,
        log_config=None,
        access_log=False,
        lifespan="on",
        # On by default, uvicorn takes the client address from X-Forwarded-For when the peer is
        # loopback (or whatever FORWARDED_ALLOW_IPS says). Any local program could then send a
        # new address with every guess, never be locked out, and write addresses of its choice
        # into the audit log. The guard decides by the address of the connection only.
        proxy_headers=False,
    )


def serve(
    server: Server,
    tools: GuardedTools,
    *,
    host: str,
    port: int,
    token: str | None,
    allow_remote: bool,
    no_auth: bool = False,
) -> None:
    """Check the bind, then serve until interrupted. Raises ``HttpConfigError`` before listening."""
    import uvicorn

    check_bind(host, token=token, allow_remote=allow_remote, no_auth=no_auth)
    if no_auth:
        log.warning("--no-auth: every program on this machine, under any account, can call the tools")
    app = build_app(server, tools, host=host, port=port, token=token, no_auth=no_auth)
    log.info("listening on http://%s:%d/mcp (auth: %s)", host, port, "bearer" if token else "none")
    uvicorn.Server(uvicorn_config(app, host=host, port=port)).run()
