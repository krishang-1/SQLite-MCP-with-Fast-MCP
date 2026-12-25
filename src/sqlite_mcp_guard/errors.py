"""Exception hierarchy.

Anything derived from ``GuardrailViolation`` is an *expected* refusal: it is
audited as ``blocked`` and its message is safe to show to the model.
Everything else is audited as ``error`` and the model only sees a generic
message, so stack traces and file paths never leak into the context window.
"""

from typing import Literal

from sqlite_mcp_guard.sdk import ClientVisibleError

Layer = Literal[
    "arguments",  # strict pydantic validation
    "AST validator",
    "engine authorizer",
    "engine",  # read-only connection, single-statement rule, other SQLite errors
    "time budget",
    "size limit",
    "output caps",
    "approval",
    "user decision",
    "rate limit",
    "tool allowlist",  # the guard proxy: a tool the proxy policy does not name
    "content scan",  # the guard proxy: a tool whose definition reads like an injection
    "http",  # the HTTP transport's front door: auth, Host/Origin, body size, URL credentials
    "state check",  # the target row is missing or already has the requested value
]


class GuardrailViolation(ClientVisibleError):
    """A request was refused by policy. ``layer`` names the defence that refused it."""

    def __init__(self, message: str, *, layer: Layer) -> None:
        super().__init__(message)
        self.layer: Layer = layer


class ApprovalError(GuardrailViolation):
    """An approval token was missing, malformed, expired, reused or stale."""

    def __init__(self, message: str) -> None:
        super().__init__(message, layer="approval")


class ToolExecutionError(ClientVisibleError):
    """Unexpected internal failure, reported to the model without details."""
