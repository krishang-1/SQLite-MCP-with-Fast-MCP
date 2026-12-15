"""Exception hierarchy.

Anything derived from ``GuardrailViolation`` is an *expected* refusal: it is
audited as ``blocked`` and its message is safe to show to the model.
Everything else is audited as ``error`` and the model only sees a generic
message, so stack traces and file paths never leak into the context window.
"""


class GuardrailViolation(Exception):
    """A request was refused by policy."""


class ApprovalError(GuardrailViolation):
    """An approval token was missing, malformed, expired, reused or stale."""


class ToolExecutionError(Exception):
    """Unexpected internal failure, reported to the model without details."""
