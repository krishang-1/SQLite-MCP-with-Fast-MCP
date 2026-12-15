"""Structured, append-only JSONL audit trail.

Every tool call and resource read, allowed, blocked or failed, produces
exactly one line in ``audit.jsonl``:

    {"ts": "...", "request_id": "...", "tool": "query_readonly",
     "status": "blocked", "reason": "...", "row_count": null,
     "latency_ms": 0.42, "args": {...}}

Nothing is ever printed to stdout: under the stdio transport, stdout carries
JSON-RPC frames only, and a stray print would corrupt the session.
"""

from __future__ import annotations

import functools
import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Concatenate, Literal, ParamSpec, Protocol, TypeVar

from pydantic import ValidationError

from sqlite_mcp_guard.errors import GuardrailViolation, ToolExecutionError

log = logging.getLogger("sqlite_mcp_guard")  # configured to stderr in server.main()

Status = Literal["allowed", "blocked", "error"]


class HasAudit(Protocol):
    @property
    def audit(self) -> AuditLogger: ...


S = TypeVar("S", bound=HasAudit)
P = ParamSpec("P")
ToolMethod = Callable[Concatenate[S, P], dict[str, Any]]


class AuditLogger:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def record(
        self,
        *,
        tool: str,
        status: Status,
        reason: str | None,
        row_count: int | None,
        latency_ms: float,
        args: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "request_id": uuid.uuid4().hex[:12],
            "tool": tool,
            "status": status,
            "reason": reason,
            "row_count": row_count,
            "latency_ms": round(latency_ms, 3),
            "args": args or {},
        }
        if extra:
            entry.update(extra)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock, self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
        return entry

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]


def summarize_validation_error(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors()[:3]:
        loc = ".".join(str(p) for p in err.get("loc", ())) or "input"
        parts.append(f"{loc}: {err.get('msg')}")
    return "invalid arguments - " + "; ".join(parts)


def _default_redact(kwargs: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in kwargs.items():
        if isinstance(value, str) and len(value) > 500:
            value = value[:500] + "...[truncated]"
        out[key] = value
    return out


def audited(
    tool: str, redact: Callable[[dict[str, Any]], dict[str, Any]] = _default_redact
) -> Callable[[ToolMethod[S, P]], ToolMethod[S, P]]:
    """Wrap a ``GuardedTools`` method so every outcome is written to the audit log.

    * ``GuardrailViolation`` / pydantic ``ValidationError`` -> ``blocked``;
      re-raised as ``GuardrailViolation`` with a model-safe message.
    * anything else -> ``error``; re-raised as a generic ``ToolExecutionError``.
    """

    def decorator(fn: ToolMethod[S, P]) -> ToolMethod[S, P]:
        @functools.wraps(fn)
        def wrapper(self: S, /, *args: P.args, **kwargs: P.kwargs) -> dict[str, Any]:
            audit = self.audit
            start = time.perf_counter()
            safe_args = redact(dict(kwargs))

            def done(
                status: Status,
                reason: str | None,
                rows: int | None = None,
                extra: dict[str, Any] | None = None,
            ) -> None:
                audit.record(
                    tool=tool,
                    status=status,
                    reason=reason,
                    row_count=rows,
                    latency_ms=(time.perf_counter() - start) * 1000,
                    args=safe_args,
                    extra=extra,
                )

            try:
                result = fn(self, *args, **kwargs)
            except ValidationError as exc:
                reason = summarize_validation_error(exc)
                done("blocked", reason)
                raise GuardrailViolation(reason) from None
            except GuardrailViolation as exc:
                done("blocked", str(exc))
                raise
            except Exception as exc:
                log.exception("tool %s failed", tool)
                done("error", f"{type(exc).__name__}: {exc}")
                raise ToolExecutionError(f"{tool} failed due to an internal error; see server logs") from None

            rows = result.get("row_count")
            # Tools may attach audit-only fields under "_audit"; they never reach the model.
            extra = result.pop("_audit", None)
            done("allowed", None, rows, extra)
            return result

        return wrapper

    return decorator
