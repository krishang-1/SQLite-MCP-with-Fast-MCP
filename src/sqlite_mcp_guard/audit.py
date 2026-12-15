"""Structured, append-only JSONL audit trail.

Every tool call and resource read, allowed, blocked or failed, produces
exactly one line in ``audit.jsonl``:

    {"ts": "...", "request_id": "...", "tool": "query_readonly",
     "status": "blocked", "reason": "...", "layer": "...", "row_count": null,
     "latency_ms": 0.42, "args": {...}, "seq": 7, "prev_hash": "...", "hash": "..."}

Entries form a hash chain; see ``audit_chain.py`` and ``sqlite-mcp-audit verify``.

Nothing is ever printed to stdout: under the stdio transport, stdout carries
JSON-RPC frames only, and a stray print would corrupt the session.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Concatenate, Literal, ParamSpec, Protocol, TypeVar

from pydantic import ValidationError

from sqlite_mcp_guard import audit_chain
from sqlite_mcp_guard.errors import GuardrailViolation, Layer, ToolExecutionError
from sqlite_mcp_guard.filelock import exclusive_lock
from sqlite_mcp_guard.ratelimit import RateLimiter

log = logging.getLogger("sqlite_mcp_guard")  # configured to stderr in server.main()

Status = Literal["allowed", "blocked", "error"]

MAX_ARG_CHARS = 500
MAX_REASON_CHARS = 1000


class ToolHost(Protocol):
    @property
    def audit(self) -> AuditLogger: ...
    @property
    def limiter(self) -> RateLimiter: ...


S = TypeVar("S", bound=ToolHost)
P = ParamSpec("P")
ToolMethod = Callable[Concatenate[S, P], dict[str, Any]]


class AuditLogger:
    """Appends hash-chained entries to a JSONL file, rotating it by size."""

    def __init__(self, path: Path, *, max_bytes: int = 10 * 1024 * 1024) -> None:
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.last_entry: dict[str, Any] | None = None
        # (size, mtime) of the log right after our last write, and the entry we wrote. While the
        # file still matches, the tail need not be read back: on Windows, reopening a file that
        # was just written costs 10-20 ms because the virus scanner inspects it again.
        self._last_write: tuple[tuple[int, int], audit_chain.Head] | None = None

    def check_writable(self) -> None:
        """Raise ``OSError`` if the log cannot be appended to right now."""
        with self.path.open("ab"):
            pass

    def record(
        self,
        *,
        tool: str,
        status: Status,
        reason: str | None,
        layer: Layer | None = None,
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
            "reason": _clip(reason, MAX_REASON_CHARS) if reason is not None else None,
            "layer": layer,
            "row_count": row_count,
            "latency_ms": round(latency_ms, 3),
            "args": args or {},
            **(extra or {}),
        }
        with self._lock, exclusive_lock(audit_chain.lock_path(self.path)):
            last, prefix = self._chain_tail()
            entry["seq"] = last.seq + 1
            entry["prev_hash"] = last.hash
            entry["hash"] = audit_chain.entry_hash(entry)
            written = audit_chain.Head(entry["seq"], entry["hash"])
            with self.path.open("ab") as fh:
                fh.write(prefix + audit_chain.serialize(entry).encode("ascii") + b"\n")
            audit_chain.write_head(self.path, written)
            self._last_write = (self._stat(), written)
            self.last_entry = entry
        return entry

    def read_all(self) -> list[dict[str, Any]]:
        """Every entry, oldest first, across rotated segments."""
        return [json.loads(line) for _, _, line in audit_chain.iter_lines(self.path) if line.strip()]

    # ------------------------------------------------- called with the lock held

    def _stat(self) -> tuple[int, int]:
        st = self.path.stat()
        return st.st_size, st.st_mtime_ns

    def _chain_tail(self) -> tuple[audit_chain.Head, bytes]:
        """The entry to chain from, and what to write before the new line."""
        if self._last_write is not None and self.path.exists() and self._stat() == self._last_write[0]:
            last = self._last_write[1]
            self._rotate_if_full()
            return last, b""
        self._set_aside_unchained_log()
        self._rotate_if_full()
        # After a crash mid-write, start on a fresh line instead of gluing two entries together.
        return self._last_entry(), b"" if self._ends_with_newline() else b"\n"

    def _last_entry(self) -> audit_chain.Head:
        """The entry to chain from: the newer of the last log line and the head file.

        If log lines were removed, the head file is ahead. Continuing from it leaves a
        permanent gap for ``verify`` to find, instead of quietly healing the chain.
        """
        candidates = [audit_chain.GENESIS]
        recorded = audit_chain.read_head(self.path)
        if recorded is not None:
            candidates.append(recorded)
        for segment in reversed(audit_chain.all_segments(self.path)):
            line = _last_line(segment)
            if line:
                parsed = audit_chain.parse_line_head(line)
                if parsed is not None:
                    candidates.append(parsed)
                break
        return max(candidates, key=lambda h: h.seq)

    def _rotate_if_full(self) -> None:
        if not self.path.exists() or self.path.stat().st_size < self.max_bytes:
            return
        try:
            self.path.rename(audit_chain.next_segment_path(self.path))
        except OSError as exc:  # e.g. the file is open in an editor on Windows
            log.warning("audit log rotation postponed: %s", exc)

    def _set_aside_unchained_log(self) -> None:
        """Logs written before 0.2.0 have no chain; keep them, but out of the chained set."""
        if not self.path.exists() or audit_chain.read_head(self.path) is not None:
            return
        with self.path.open("rb") as fh:
            first = fh.readline().decode("utf-8", errors="replace")
        if not first.strip() or audit_chain.parse_line_head(first) is not None:
            return
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        self.path.rename(self.path.with_name(f"{self.path.stem}.unchained-{stamp}{self.path.suffix}"))

    def _ends_with_newline(self) -> bool:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return True
        with self.path.open("rb") as fh:
            fh.seek(-1, os.SEEK_END)
            return fh.read(1) == b"\n"


def _last_line(path: Path) -> str:
    """Last non-empty line, read from the end. Entries are size-bounded, so 256 KB always holds one."""
    with path.open("rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - 256 * 1024))
        lines = fh.read().rstrip().splitlines()
    return lines[-1].decode("utf-8", errors="replace") if lines else ""


def summarize_validation_error(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors()[:3]:
        loc = ".".join(str(p) for p in err.get("loc", ())) or "input"
        parts.append(f"{loc}: {err.get('msg')}")
    return "invalid arguments - " + "; ".join(parts)


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _loggable(value: object) -> object:
    """Bound one argument so that logging it can neither fail nor bloat the log.

    Arguments are attacker-controlled. If one could make the audit write raise (a huge
    integer, a self-nested list), the call would leave no trace.
    """
    if value is None or isinstance(value, bool | float):
        return value
    if isinstance(value, int):
        return value if value.bit_length() <= 64 else f"<int, {value.bit_length()} bits>"
    if isinstance(value, str):
        return _clip(value, MAX_ARG_CHARS)
    try:
        return _clip(repr(value), MAX_ARG_CHARS)
    except Exception:  # repr() of hostile input: recursion, oversized ints
        return f"<unprintable {type(value).__name__}>"


def _default_redact(kwargs: dict[str, Any]) -> dict[str, Any]:
    return {key: _loggable(value) for key, value in kwargs.items()}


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
            try:
                audit.check_writable()  # fail closed: never act if the action cannot be recorded
            except OSError:
                log.exception("audit log is not writable; refusing %s", tool)
                raise ToolExecutionError(f"{tool} refused: the audit log is unavailable") from None

            def done(
                status: Status,
                reason: str | None,
                rows: int | None = None,
                layer: Layer | None = None,
                extra: dict[str, Any] | None = None,
            ) -> None:
                audit.record(
                    tool=tool,
                    status=status,
                    reason=reason,
                    layer=layer,
                    row_count=rows,
                    latency_ms=(time.perf_counter() - start) * 1000,
                    args=safe_args,
                    extra=extra,
                )

            try:
                self.limiter.check(tool)  # inside the audited block, so refusals are logged too
                result = fn(self, *args, **kwargs)
            except ValidationError as exc:
                reason = summarize_validation_error(exc)
                done("blocked", reason, layer="arguments")
                raise GuardrailViolation(reason, layer="arguments") from None
            except GuardrailViolation as exc:
                done("blocked", str(exc), layer=exc.layer)
                raise
            except Exception as exc:
                log.exception("tool %s failed", tool)
                done("error", f"{type(exc).__name__}: {exc}")
                raise ToolExecutionError(f"{tool} failed due to an internal error; see server logs") from None

            rows = result.get("row_count")
            # Tools may attach audit-only fields under "_audit"; they never reach the model.
            extra = result.pop("_audit", None)
            done("allowed", None, rows, extra=extra)
            return result

        return wrapper

    return decorator
