"""Single-use, short-lived approval tokens for the two-step write workflow.

Design notes
* Tokens are 192-bit ``secrets.token_urlsafe`` values. Only their SHA-256
  digest is kept as the lookup key, and only a short fingerprint is ever
  written to the audit log.
* ``consume`` pops the entry under a lock *before* the write runs, so a token
  can never be redeemed twice, even by concurrent calls, and a failed write
  still burns the token (fail closed).
* Each token is bound to one action, its exact arguments and the state observed
  at proposal time. Applying it is a compare-and-swap on that state, so an
  approval for a diff the user saw cannot be applied to a different state.
* The store is bounded (``max_pending``) and in-memory: restarting the server
  invalidates every outstanding approval.
* ``clock`` is injectable so tests can expire tokens without sleeping.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from sqlite_mcp_guard.changes import ProposedChange
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation

TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{20,64}$")


def fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()[:12]


@dataclass(frozen=True)
class _Pending:
    change: ProposedChange
    expires_at: float


class ApprovalStore:
    def __init__(
        self,
        ttl_s: float = 120.0,
        max_pending: int = 50,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_s = ttl_s
        self.max_pending = max_pending
        self._clock = clock
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()

    def _purge_expired(self, now: float) -> None:
        for key in [k for k, v in self._pending.items() if v.expires_at <= now]:
            del self._pending[key]

    def pending_count(self) -> int:
        with self._lock:
            self._purge_expired(self._clock())
            return len(self._pending)

    def issue(self, change: ProposedChange) -> str:
        with self._lock:
            now = self._clock()
            self._purge_expired(now)
            if len(self._pending) >= self.max_pending:
                raise GuardrailViolation(
                    f"too many pending approvals ({self.max_pending}); confirm or let some expire first",
                    layer="approval",
                )
            token = secrets.token_urlsafe(24)
            self._pending[self._key(token)] = _Pending(change, now + self.ttl_s)
            return token

    def consume(self, token: str, action: str) -> ProposedChange:
        """Redeem a token for ``action``. The token is gone afterwards, whatever the outcome."""
        if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
            raise ApprovalError("malformed approval token")
        with self._lock:
            now = self._clock()
            pending = self._pending.pop(self._key(token), None)
            if pending is None:
                self._purge_expired(now)
                raise ApprovalError("unknown or already-used approval token")
            if pending.expires_at <= now:
                self._purge_expired(now)
                raise ApprovalError(
                    f"approval token expired (tokens live {self.ttl_s:g}s); propose the change again"
                )
            if pending.change.action != action:
                # Approving one kind of change must never authorise another.
                raise ApprovalError("approval token belongs to a different action; propose the change again")
            return pending.change
