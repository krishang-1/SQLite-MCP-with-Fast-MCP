"""Per-tool token buckets.

The threat is a looping agent more than a fast one: a model that retries a refused query
forever, or floods the user with proposals until one is approved by reflex.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sqlite_mcp_guard.errors import GuardrailViolation


@dataclass(frozen=True)
class RateLimit:
    """``burst`` calls at once, refilled at ``per_minute``."""

    per_minute: float
    burst: int

    def __post_init__(self) -> None:
        if not (math.isfinite(self.per_minute) and self.per_minute > 0 and self.burst >= 1):
            raise ValueError("a rate limit needs per_minute > 0 and burst >= 1")


DEFAULT_TOOL = "*"
DEFAULT_RATE_LIMITS: Mapping[str, RateLimit] = {
    DEFAULT_TOOL: RateLimit(per_minute=60, burst=30),
    "propose_incident_status_update": RateLimit(per_minute=10, burst=5),
    "confirm_incident_status_update": RateLimit(per_minute=10, burst=5),
    "propose_incident_note": RateLimit(per_minute=10, burst=5),
    "confirm_incident_note": RateLimit(per_minute=10, burst=5),
}


class RateLimiter:
    """One bucket per tool. A tool with no entry uses ``"*"``; with no ``"*"`` either, it is unlimited."""

    def __init__(self, limits: Mapping[str, RateLimit], clock: Callable[[], float] = time.monotonic) -> None:
        self._limits = dict(limits)
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # tool -> (tokens, last refill)

    def check(self, tool: str) -> None:
        """Take one token for ``tool`` or raise ``GuardrailViolation``."""
        limit = self._limits.get(tool, self._limits.get(DEFAULT_TOOL))
        if limit is None:
            return
        per_second = limit.per_minute / 60
        with self._lock:
            now = self._clock()
            tokens, last = self._buckets.get(tool, (float(limit.burst), now))
            tokens = min(float(limit.burst), tokens + max(0.0, now - last) * per_second)
            allowed = tokens >= 1
            self._buckets[tool] = (tokens - 1 if allowed else tokens, now)
        if not allowed:
            wait = math.ceil((1 - tokens) / per_second)
            raise GuardrailViolation(
                f"rate limit: {tool} allows {limit.per_minute:g} calls per minute (burst {limit.burst}); "
                f"wait {wait}s. If you are retrying a refused call, stop and ask the user instead",
                layer="rate limit",
            )
