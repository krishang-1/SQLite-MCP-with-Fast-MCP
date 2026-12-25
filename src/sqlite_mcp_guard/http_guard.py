"""The front door for the HTTP transport: checks that run before a request reaches the MCP SDK.

Under stdio only the process that started the server can talk to it. Over HTTP anything that can
reach the port can, including a web page in the user's browser (DNS rebinding, cross-site
requests) and, if the server listens beyond loopback, the network. Every check here exists for
one of those callers. It is a plain ASGI middleware, so it behaves the same under both SDK
generations, and it refuses before the SDK parses a byte of the body.

Order matters and is fixed:

1. Query strings that carry credentials are refused, so a token never ends up in a URL, a proxy
   log or browser history by being accepted there once.
2. ``Host`` must name this server (DNS rebinding: the attacker's domain resolves to 127.0.0.1,
   but the browser still sends the attacker's host name).
3. ``Origin``, when present, must be an allowed origin (a page on another site posting to us).
4. A client address (an IPv6 client's whole /64) that has failed authentication too often is
   locked out *before* its token is compared, so guessing gets no answers while locked out.
5. The bearer token is compared in constant time, as fixed-size digests so its length is hidden.
   With ``--no-auth`` there is no token; the client address must then be a loopback one.
6. The body is read in full up to a limit before the SDK sees it, so an oversized or endless
   body costs us at most the limit.

Nothing here writes to stdout.
"""

from __future__ import annotations

import codecs
import hashlib
import hmac
import ipaddress
import logging
import os
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote

from sqlite_mcp_guard.audit import AuditLogger

log = logging.getLogger("sqlite_mcp_guard.http")

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
# (reason, client address, HTTP status) -> None. Wired to the audit log by the server.
RefusalSink = Callable[[str, str, int], None]

TOKEN_ENV = "SQLITE_MCP_HTTP_TOKEN"  # noqa: S105 (the variable name, not a secret)
TOKEN_FILE_ENV = "SQLITE_MCP_HTTP_TOKEN_FILE"  # noqa: S105 (the variable name, not a secret)
MIN_TOKEN_CHARS = 32
MAX_TOKEN_CHARS = 512
DEFAULT_MAX_BODY_BYTES = 256 * 1024  # MCP requests are small JSON; our largest argument is 64 KB
# Query parameter names that clients and libraries commonly use for credentials.
CREDENTIAL_PARAMS = frozenset({"token", "access_token", "auth", "authorization", "api_key", "apikey", "key"})


class HttpConfigError(ValueError):
    """The HTTP transport was configured in a way that would be unsafe to start."""


# ------------------------------------------------------------------- startup checks


def is_loopback(host: str) -> bool:
    """Whether binding to ``host`` keeps the server reachable from this machine only."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False  # a host name other than localhost could resolve anywhere


def is_loopback_client(client: str) -> bool:
    """Whether a peer address is this machine. Unlike ``is_loopback`` it accepts no names."""
    try:
        addr = ipaddress.ip_address(client)
    except ValueError:
        return False  # "unknown": without an address there is nothing to trust
    mapped = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) else None
    return (mapped or addr).is_loopback


def check_bind(host: str, *, token: str | None, allow_remote: bool, no_auth: bool = False) -> None:
    """Refuse to listen without a token, and beyond loopback without ``--allow-remote`` as well.

    ``--no-auth`` is the one way to run without a token. It never combines with anything that
    points the other way: a remote bind, ``--allow-remote``, or a configured token (an operator
    who set one expects it to be checked).
    """
    if no_auth:
        if not is_loopback(host):
            raise HttpConfigError(f"--no-auth works only on loopback, not on {host!r}")
        if allow_remote:
            raise HttpConfigError("--no-auth cannot be combined with --allow-remote")
        if token is not None:
            raise HttpConfigError(
                f"--no-auth was given but a token is configured; drop the flag or unset {TOKEN_ENV} "
                f"and {TOKEN_FILE_ENV}"
            )
        return
    if is_loopback(host):
        if token is None:
            raise HttpConfigError(
                f"the HTTP transport needs a bearer token: set {TOKEN_FILE_ENV} or {TOKEN_ENV}, or pass "
                "--no-auth to let every program on this machine call the tools"
            )
        return
    missing = [
        what
        for what, ok in (("an auth token", token is not None), ("--allow-remote", allow_remote))
        if not ok
    ]
    if missing:
        raise HttpConfigError(
            f"refusing to listen on non-loopback address {host!r} without {' and '.join(missing)}"
        )


def load_token(env: MutableMapping[str, str] | None = None) -> str | None:
    """Read the bearer token from the environment or a file. Never from the command line.

    A token on the command line is visible to every user of the machine in the process list.
    """
    env = os.environ if env is None else env
    inline, path = env.get(TOKEN_ENV), env.get(TOKEN_FILE_ENV)
    if inline and path:
        raise HttpConfigError(f"set either {TOKEN_ENV} or {TOKEN_FILE_ENV}, not both")
    if path:
        try:
            raw = Path(path).expanduser().read_bytes()
        except OSError as exc:
            raise HttpConfigError(f"cannot read {TOKEN_FILE_ENV}: {exc.strerror}") from None
        token = _decode_token_file(raw).strip()
    elif inline:
        token = inline.strip()
    else:
        return None
    if not MIN_TOKEN_CHARS <= len(token) <= MAX_TOKEN_CHARS:
        raise HttpConfigError(f"the HTTP token must be {MIN_TOKEN_CHARS}-{MAX_TOKEN_CHARS} characters")
    if not token.isascii() or not token.isprintable() or " " in token:
        raise HttpConfigError("the HTTP token must be printable ASCII without spaces")
    return token


def _decode_token_file(raw: bytes) -> str:
    """Decode a token file as UTF-8, or as UTF-16 when it starts with a byte-order mark.

    On Windows, ``echo ... > file`` in PowerShell 5.1 writes UTF-16 with a BOM and Notepad can add
    a UTF-8 BOM. Either used to end in a traceback or a misleading "not printable" error.
    """
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    encoding = "utf-16" if utf16 else "utf-8-sig"  # utf-8-sig strips a UTF-8 BOM if there is one
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError:
        raise HttpConfigError(f"{TOKEN_FILE_ENV} must be a UTF-8 or UTF-16 text file") from None


def lockout_key(client: str) -> str:
    """The unit the failure lockout counts against: one IPv4 address, or one IPv6 /64.

    A single IPv6 host is usually given a whole /64 and can pick any address in it, so counting
    per address would let it rotate through fresh addresses and never be locked out. An
    IPv4-mapped IPv6 address (a dual-stack socket) counts as the IPv4 address it maps.
    """
    try:
        addr = ipaddress.ip_address(client.split("%", 1)[0])
    except ValueError:
        return client  # "unknown", or a non-IP transport: counted as given
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def default_hosts(port: int) -> frozenset[str]:
    return frozenset(f"{h}:{port}" for h in ("127.0.0.1", "localhost", "[::1]"))


def default_origins(port: int) -> frozenset[str]:
    return frozenset(f"http://{h}" for h in default_hosts(port))


# --------------------------------------------------------------- failure lockout


class FailureLimiter:
    """Locks out a client address after ``max_failures`` bad tokens within ``window_s``.

    The table is bounded, so a flood from many addresses costs memory once, not per request.
    """

    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_s: float = 60.0,
        max_clients: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self.max_clients = max_clients
        self._clock = clock
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()

    def _recent(self, client: str) -> deque[float]:
        times = self._failures.get(client)
        if times is None:
            return deque()
        cutoff = self._clock() - self.window_s
        while times and times[0] <= cutoff:
            times.popleft()
        return times

    def locked_out(self, client: str) -> bool:
        return len(self._recent(client)) >= self.max_failures

    def record_failure(self, client: str) -> bool:
        """Count one failure; return True if this one started a lockout."""
        times = self._recent(client)
        times.append(self._clock())
        self._failures[client] = times
        self._failures.move_to_end(client)
        while len(self._failures) > self.max_clients:
            self._failures.popitem(last=False)
        return len(times) == self.max_failures


# --------------------------------------------------------------------- middleware


@dataclass
class HttpGuardConfig:
    token: str | None
    allowed_hosts: frozenset[str]
    allowed_origins: frozenset[str]
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    limiter: FailureLimiter = field(default_factory=FailureLimiter)
    no_auth: bool = False

    def __post_init__(self) -> None:
        # Fail closed: a token lost on the way here must be an error, never an open server.
        if self.no_auth != (self.token is None):
            raise HttpConfigError("exactly one of a token and no_auth is required")


class _Refused(Exception):
    def __init__(self, status: int, reason: str, *, audit: bool = True) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.audit = audit


def _headers(scope: Scope) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in scope.get("headers", []):
        out.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1"))
    return out


def _single(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name)
    if values is None:
        return None
    if len(values) != 1:
        # Two Host or Authorization headers: different components may each read a different one.
        raise _Refused(400, f"duplicate {name} header")
    return values[0]


class HttpGuard:
    """ASGI middleware applying the checks listed in the module docstring."""

    def __init__(self, app: ASGIApp, config: HttpGuardConfig, on_refusal: RefusalSink) -> None:
        self.app = app
        self.config = config
        self.on_refusal = on_refusal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            return  # websockets: never accepted, the connection is simply closed
        client = (scope.get("client") or ("unknown", 0))[0]
        try:
            self._check_headers(scope, client)
            self._check_declared_length(scope)
            body = await self._read_body(receive)
        except _Refused as refused:
            if refused.audit:
                self.on_refusal(refused.reason, client, refused.status)
            await _respond(send, refused.status, refused.reason)
            return
        await self.app(scope, _replay(body, receive), send)

    def _check_headers(self, scope: Scope, client: str) -> None:
        cfg = self.config
        query = scope.get("query_string", b"").decode("latin-1")
        if query:
            names = {name.lower() for name, _ in parse_qsl(query, keep_blank_values=True)}
            leaked = cfg.token is not None and cfg.token in unquote(query)
            if names & CREDENTIAL_PARAMS or leaked:
                # Refused even when the value is right: accepting it once teaches clients to do it.
                raise _Refused(400, "credentials are not accepted in the URL; use the Authorization header")

        headers = _headers(scope)
        host = _single(headers, "host")
        if host is None or host.lower() not in cfg.allowed_hosts:
            raise _Refused(421, "Host header does not name this server")
        origin = _single(headers, "origin")
        if origin is not None and origin.lower() not in cfg.allowed_origins:
            raise _Refused(403, "Origin not allowed")

        if cfg.token is None:  # only with no_auth, see HttpGuardConfig
            # The bind check trusted the name "localhost"; a hosts file can point it elsewhere.
            if not is_loopback_client(client):
                raise _Refused(403, "without authentication only loopback clients are served")
            return
        key = lockout_key(client)
        if cfg.limiter.locked_out(key):
            # Not audited per request: the lockout start was, and a flood must not flood the log.
            raise _Refused(429, "too many failed authentication attempts; try again later", audit=False)
        auth = _single(headers, "authorization") or ""
        scheme, _, presented = auth.partition(" ")
        # compare_digest takes time independent of where the first difference is, but returns at
        # once on a length mismatch. Comparing fixed-size digests hides the token's length too.
        ok = scheme.lower() == "bearer" and hmac.compare_digest(
            hashlib.sha256(presented.encode("utf-8", "surrogateescape")).digest(),
            hashlib.sha256(cfg.token.encode("ascii")).digest(),
        )
        if not ok:
            started = cfg.limiter.record_failure(key)
            reason = "missing or invalid bearer token"
            if started:
                reason += f"; client locked out for {cfg.limiter.window_s:g}s"
            raise _Refused(401, reason)

    def _check_declared_length(self, scope: Scope) -> None:
        declared = _single(_headers(scope), "content-length")
        if declared is None:
            return
        # isdigit() alone accepts non-ASCII digits ("\u00b2" via latin-1) that int() then rejects,
        # and int() refuses strings over 4300 digits: both used to raise instead of refusing.
        # uvicorn's parsers reject such headers first; this keeps the guard safe behind any server.
        well_formed = declared.isascii() and declared.isdigit() and len(declared) <= 18
        if not well_formed or int(declared) > self.config.max_body_bytes:
            raise _Refused(413, f"request body over {self.config.max_body_bytes} bytes")

    async def _read_body(self, receive: Receive) -> list[Message]:
        """Read the whole body, refusing as soon as it passes the limit."""
        limit = self.config.max_body_bytes
        messages: list[Message] = []
        size = 0
        while True:
            message = await receive()
            messages.append(message)
            if message["type"] != "http.request":
                return messages  # client went away; let the app see the disconnect
            size += len(message.get("body", b""))
            if size > limit:
                raise _Refused(413, f"request body over {limit} bytes")
            if not message.get("more_body", False):
                return messages


def _replay(messages: list[Message], receive: Receive) -> Receive:
    pending = list(messages)

    async def replay() -> Message:
        if pending:
            return pending.pop(0)
        return await receive()

    return replay


async def _respond(send: Send, status: int, reason: str) -> None:
    body = ('{"error": "' + reason.replace('"', "'") + '"}').encode("ascii", "replace")
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    if status == 401:
        headers.append((b"www-authenticate", b'Bearer realm="sqlite-mcp-guard"'))
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


def audit_sink(audit: AuditLogger) -> RefusalSink:
    """Record each refusal in the same hash-chained log as tool calls.

    Only the reason, client address and status are logged. Never the presented token: a wrong
    token is often a right token for something else.
    """

    def record(reason: str, client: str, status: int) -> None:
        audit.record(
            tool="http",
            status="blocked",
            reason=reason,
            layer="http",
            row_count=None,
            latency_ms=0.0,
            extra={"client": client[:64], "http_status": status},
        )

    return record
