"""The guard proxy's stdio relay: ``sqlite-mcp-guard proxy --policy proxy.toml -- <upstream...>``.

The client (Claude Desktop, an agent) talks to this process over stdio; this process starts the
upstream MCP server as a child and talks to it over its stdio. Messages are newline-delimited
JSON-RPC, handled raw rather than through either SDK (see ENGINEERING_LOG, N3a), so the relay
behaves the same under mcp 1.x and 2.x and passes everything it does not inspect through as is.

What the relay inspects:

* ``tools/list`` responses are filtered to the policy's allowlist (``ProxyGuard.filter_tools``);
* ``tools/call`` requests are checked (``ProxyGuard.check_call``), refused with an ``isError``
  result, or, for destructive tools, held until the user says yes through ``elicitation/create``;
* ``tools/call`` responses are marked as untrusted, scanned for instructions to the model and
  capped on the bytes actually written (``ProxyGuard.screen_response``);
* tool definitions and the upstream's ``instructions`` are scanned as well, and hits audited;
* every ``tools/call``, forwarded or refused, gets one audit entry.

The upstream is started with a minimal environment plus the policy's ``[upstream] env`` names,
not the proxy's own (``proxy_env``).

Responses are matched to requests by id in both directions. A response nobody asked for is
dropped, so an upstream cannot answer a call the proxy refused, and a client cannot answer a
request the upstream never sent. Resources, prompts and everything else pass through unchanged.

Threads only read: one for the client's stdin, one for the upstream's stdout. All decisions and
all writes happen on the main thread, so no state is shared between threads but the queue.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from sqlite_mcp_guard.audit import AuditLogger, Status, loggable
from sqlite_mcp_guard.errors import GuardrailViolation, Layer
from sqlite_mcp_guard.proxy_env import build_upstream_environment
from sqlite_mcp_guard.proxy_guard import ProxyGuard, wire_bytes
from sqlite_mcp_guard.proxy_policy import ProxyPolicyError, load_proxy_policy
from sqlite_mcp_guard.redaction import redact_arguments

log = logging.getLogger("sqlite_mcp_guard")

# A client request is small JSON; a line beyond this is refused. An upstream result may be big
# before it is capped, but reading it must not cost unbounded memory either.
MAX_CLIENT_LINE = 1024 * 1024
MAX_UPSTREAM_LINE = 16 * 1024 * 1024
# How much of an oversized upstream line is kept to find out which request it answers.
_SNIFF_BYTES = 4096
# Ids of the proxy's own requests to the client. The random part means neither side can guess
# one, so an upstream cannot make the client answer the proxy's question on its behalf.
_OWN_ID_PREFIX = "guard-proxy:"
_UPSTREAM_EXIT_WAIT_S = 5.0
_MAX_PROMPT_ARGS_CHARS = 2000
# Nesting beyond this is refused. Python's json recurses: a 200 KB line of "[" raises
# RecursionError, which would otherwise end the relay's main thread.
_MAX_NESTING = 128

Message = dict[str, Any]


@dataclass
class _Forwarded:
    """A client request sent upstream and not yet answered."""

    method: str
    started: float
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    first_page: bool = True


@dataclass
class _Held:
    """A destructive ``tools/call`` waiting for the user's answer."""

    request: Message
    tool: str
    args: dict[str, Any]
    started: float
    deadline: float


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError("number out of range")
    return value


def _loads(line: bytes) -> object:
    """Strict JSON: Python's json reads NaN, Infinity and 1e400 (as inf), other parsers refuse
    them. Passing them on would let the proxy and the other side disagree about a message."""
    try:
        value = json.loads(line, parse_constant=_reject_constant, parse_float=_finite)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    level = [value]
    for _ in range(_MAX_NESTING):
        level = [
            child
            for node in level
            if isinstance(node, dict | list)
            for child in (node.values() if isinstance(node, dict) else node)
        ]
        if not level:
            return value
    raise ValueError("nested too deeply")


def _key(request_id: object) -> str:
    # JSON text, so the request ids 1 and "1" stay distinct.
    return json.dumps(request_id, sort_keys=True)


def _valid_id(request_id: object) -> bool:
    return (isinstance(request_id, int) and not isinstance(request_id, bool)) or isinstance(request_id, str)


def _audit_args(tool: object, arguments: object) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(tool, str):
        out["requested_tool"] = loggable(tool)
    if isinstance(arguments, dict):
        # Redacted by the whole name, then clipped: the 64 characters kept of a longer name need
        # not show that it ends in "password", and could end in half a token.
        kept = redact_arguments(dict(list(arguments.items())[:20]))
        out.update({str(k)[:64]: loggable(v) for k, v in kept.items()})
    elif arguments is not None:
        out["arguments"] = loggable(arguments)
    return out


def _refusal(request_id: object, text: str) -> Message:
    """A refused call, as a tool result the model reads (protocol errors are often hidden)."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    }


def _error(request_id: object, code: int, message: str) -> Message:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _sniff_id(head: bytes) -> object:
    """The id of an oversized response, read from its first bytes, if it is a plain one."""
    text = head.decode("utf-8", errors="replace")
    marker = text.find('"id"')
    if marker < 0:
        return None
    decoder = json.JSONDecoder()
    rest = text[marker + 4 :].lstrip()
    if not rest.startswith(":"):
        return None
    try:
        value, _ = decoder.raw_decode(rest[1:].lstrip())
    except (ValueError, RecursionError):
        return None
    return value if _valid_id(value) else None


def _read_lines(stream: IO[bytes], limit: int, source: str, events: queue.Queue[tuple[str, Any]]) -> None:
    """Reader thread: one event per line, ("<source>-big", head) for an oversized one, None at EOF."""
    try:
        while True:
            line = stream.readline(limit + 1)
            if not line:
                break
            if len(line) > limit and not line.endswith(b"\n"):
                head = line[:_SNIFF_BYTES]
                while line and not line.endswith(b"\n"):  # skip the rest of the line
                    line = stream.readline(1024 * 1024)
                events.put((f"{source}-big", head))
                continue
            if line.strip():
                events.put((source, line))
    except (OSError, ValueError):
        log.exception("reading from the %s failed", source)
    events.put((source, None))


class Relay:
    def __init__(
        self,
        guard: ProxyGuard,
        audit: AuditLogger,
        upstream: subprocess.Popen[bytes],
        *,
        client_in: IO[bytes],
        client_out: IO[bytes],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.guard = guard
        self.audit = audit
        self.upstream = upstream
        self.client_in = client_in
        self.client_out = client_out
        self.clock = clock
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.client_can_elicit = False
        self.forwarded: dict[str, _Forwarded] = {}  # client request id -> request sent upstream
        self.upstream_asked: set[str] = set()  # upstream request ids the client has not answered
        self.held: dict[str, _Held] = {}  # our elicitation id -> the call waiting for it

    # ------------------------------------------------------------------ main loop

    def run(self) -> int:
        """Relay until the client or the upstream goes away. Returns the process exit code."""
        if self.upstream.stdout is None or self.upstream.stdin is None:
            raise ValueError("the upstream must be started with stdin and stdout pipes")
        readers = [
            (self.client_in, MAX_CLIENT_LINE, "client"),
            (self.upstream.stdout, MAX_UPSTREAM_LINE, "upstream"),
        ]
        for stream, limit, source in readers:
            threading.Thread(
                target=_read_lines, args=(stream, limit, source, self.events), daemon=True
            ).start()
        while True:
            try:
                source, payload = self.events.get(timeout=self._wait())
            except queue.Empty:
                self._expire_held()
                continue
            if source == "client" and payload is None:
                self._stop_upstream()
                return 0
            if source == "upstream" and payload is None:
                self._upstream_gone()
                return 1
            if source == "client-big":
                self._send_client(_error(None, -32600, "request too large for the guard proxy"))
            elif source == "upstream-big":
                log.warning("upstream sent a message over %d bytes; dropped", MAX_UPSTREAM_LINE)
                self._unreadable_upstream(payload, "upstream response too large to read")
            elif source == "client":
                self._from_client(payload)
            else:
                self._from_upstream(payload)
            self._expire_held()

    def _wait(self) -> float | None:
        if not self.held:
            return None
        return max(0.0, min(h.deadline for h in self.held.values()) - self.clock())

    # ------------------------------------------------------------------ writing

    def _send_client(self, message: Message) -> None:
        self.client_out.write(wire_bytes(message) + b"\n")
        self.client_out.flush()

    def _send_upstream(self, message: Message) -> None:
        if self.upstream.stdin is None:
            return
        try:
            self.upstream.stdin.write(wire_bytes(message) + b"\n")
            self.upstream.stdin.flush()
        except OSError:
            # The upstream is gone; its reader thread reports EOF and the pending calls get errors.
            log.warning("could not write to the upstream server")

    # ------------------------------------------------------------------ client -> upstream

    def _from_client(self, line: bytes) -> None:
        try:
            message = _loads(line)
        except ValueError:
            self._send_client(_error(None, -32700, "parse error"))
            return
        if not isinstance(message, dict):
            # JSON-RPC batches are refused: a batch is one more way to slip a call past a
            # per-message check, and current MCP revisions have dropped them.
            self._send_client(_error(None, -32600, "the guard proxy does not accept batches"))
            return
        method = message.get("method")
        request_id = message.get("id")
        if not isinstance(method, str):
            self._client_response(message)
            return
        if "id" not in message:  # a notification
            if not method.startswith("notifications/"):
                # A request method without an id skips every tools/call check, and an upstream that
                # dispatches on the method alone would run it. Nothing can be answered: drop it.
                log.warning("dropping a client notification with a request method")
                return
            self._send_upstream(message)
            return
        if not _valid_id(request_id):
            self._send_client(_error(None, -32600, "invalid request id"))
            return
        if self._in_use(request_id):
            # Two requests with one id would make the upstream's answers ambiguous.
            self._send_client(_error(request_id, -32600, "request id already in use"))
            return
        if method == "tools/call":
            self._tool_call(message)
            return
        if method.startswith("tasks/"):
            # ``tasks/result`` returns the result of a tool call made in the background, which
            # nothing here would cap, scan or audit. Calls cannot start a task either.
            self._send_client(_error(request_id, -32601, "the guard proxy does not support tasks"))
            return
        if method == "initialize":
            params = message.get("params")
            capabilities = params.get("capabilities") if isinstance(params, dict) else None
            self.client_can_elicit = isinstance(capabilities, dict) and isinstance(
                capabilities.get("elicitation"), dict
            )
        first_page = True
        if method == "tools/list":
            params = message.get("params")
            first_page = not (isinstance(params, dict) and params.get("cursor") is not None)
        self.forwarded[_key(request_id)] = _Forwarded(method, self.clock(), first_page=first_page)
        self._send_upstream(message)

    def _in_use(self, request_id: object) -> bool:
        key = _key(request_id)
        return key in self.forwarded or any(_key(h.request["id"]) == key for h in self.held.values())

    def _client_response(self, message: Message) -> None:
        """The client answering a request: ours (elicitation) or the upstream's."""
        key = _key(message.get("id"))
        if key in self.held:
            self._answered(self.held.pop(key), message)
        elif key in self.upstream_asked:
            self.upstream_asked.discard(key)
            self._send_upstream(message)
        else:
            log.warning("dropping a client response to a request nobody sent")

    def _tool_call(self, message: Message) -> None:
        request_id = message["id"]
        params = message.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        tool = name if isinstance(name, str) and name in self.guard.policy.tools else "(not allowed)"
        args = _audit_args(name, arguments)
        started = self.clock()
        try:
            self.audit.check_writable()  # fail closed: never forward a call that cannot be recorded
        except OSError:
            log.exception("audit log is not writable; refusing %s", tool)
            self._send_client(_refusal(request_id, "refused: the guard proxy's audit log is unavailable"))
            return
        try:
            destructive = self.guard.check_call(name, arguments)
            self.guard.check_params(params if isinstance(params, dict) else {})
            self.guard.require_listed(tool)  # check_call has refused names outside the policy
            if destructive:
                self._needs_user(message, tool, args, started)
                return
        except GuardrailViolation as exc:
            self._refuse(request_id, tool, args, started, str(exc), exc.layer)
            return
        self.forwarded[_key(request_id)] = _Forwarded("tools/call", started, tool=tool, args=args)
        self._send_upstream(message)

    def _refuse(
        self, request_id: object, tool: str, args: dict[str, Any], started: float, reason: str, layer: Layer
    ) -> None:
        self._audit(tool, "blocked", reason, args, started, layer=layer)
        self._send_client(_refusal(request_id, f"blocked by the guard proxy ({layer}): {reason}"))

    # ------------------------------------------------------------------ destructive calls

    def _needs_user(self, message: Message, tool: str, args: dict[str, Any], started: float) -> None:
        """Ask the user about a destructive call, or refuse it (raises GuardrailViolation)."""
        if self.guard.policy.proxy.destructive == "refuse":
            raise GuardrailViolation(
                f"{tool} is destructive and this proxy's policy never forwards destructive calls",
                layer="approval",
            )
        if not self.client_can_elicit:
            # The model's own say-so is not consent: without a way to ask the user, refuse.
            raise GuardrailViolation(
                f"{tool} is destructive and needs the user's yes, but this client cannot ask the user",
                layer="approval",
            )
        own_id = _OWN_ID_PREFIX + uuid.uuid4().hex
        params = message.get("params")
        arguments = params.get("arguments") if isinstance(params, dict) else None
        # ensure_ascii: invisible and right-to-left characters in the model's arguments show up
        # as \\u escapes, so the user sees what will actually be sent.
        shown = json.dumps(arguments or {}, ensure_ascii=True, sort_keys=True, indent=1)
        if len(shown) > _MAX_PROMPT_ARGS_CHARS:
            shown = shown[:_MAX_PROMPT_ARGS_CHARS] + f"... [{len(shown) - _MAX_PROMPT_ARGS_CHARS} chars more]"
        prompt = (
            f"The assistant wants to call the tool {tool}, which can change or delete data, "
            f"with these arguments:\n{shown}\nAllow this one call?"
        )
        timeout = self.guard.policy.proxy.elicitation_timeout_s
        self.held[_key(own_id)] = _Held(message, tool, args, started, self.clock() + timeout)
        self._send_client(
            {
                "jsonrpc": "2.0",
                "id": own_id,
                "method": "elicitation/create",
                "params": {
                    "message": prompt,
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"approve": {"type": "boolean", "description": "Allow this call?"}},
                        "required": ["approve"],
                    },
                },
            }
        )

    def _answered(self, held: _Held, answer: Message) -> None:
        result = answer.get("result")
        content = result.get("content") if isinstance(result, dict) else None
        # Only an explicit accept with approve exactly true counts; decline, cancel, an error,
        # "yes" or 1 all refuse.
        approved = (
            isinstance(result, dict)
            and result.get("action") == "accept"
            and isinstance(content, dict)
            and content.get("approve") is True
        )
        request_id = held.request["id"]
        if not approved:
            self._refuse(
                request_id, held.tool, held.args, held.started, "the user did not approve", "user decision"
            )
            return
        if _key(request_id) in self.forwarded:
            self._send_client(_error(request_id, -32600, "request id already in use"))
            return
        self.forwarded[_key(request_id)] = _Forwarded(
            "tools/call", held.started, tool=held.tool, args={**held.args, "user_approved": True}
        )
        self._send_upstream(held.request)

    def _expire_held(self) -> None:
        now = self.clock()
        for key in [k for k, h in self.held.items() if h.deadline <= now]:
            held = self.held.pop(key)
            self._send_client(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": json.loads(key), "reason": "timed out"},
                }
            )
            self._refuse(
                held.request["id"],
                held.tool,
                held.args,
                held.started,
                "the user did not answer in time",
                "user decision",
            )

    # ------------------------------------------------------------------ upstream -> client

    def _from_upstream(self, line: bytes) -> None:
        try:
            message = _loads(line)
        except ValueError:
            # Answer the request it was meant for, if its id can be read, so the call does not hang.
            self._unreadable_upstream(line[:_SNIFF_BYTES], "upstream sent a response that is not valid JSON")
            return
        if not isinstance(message, dict):
            log.warning("dropping a batch or non-object message from the upstream")
            return
        method = message.get("method")
        if isinstance(method, str):
            self._upstream_request(message, method)
            return
        forwarded = self.forwarded.pop(_key(message.get("id")), None)
        if forwarded is None:
            # Unsolicited, or an answer to a call the proxy refused and never sent.
            log.warning("dropping an upstream response to a request the client did not send")
            return
        if forwarded.method == "tools/call":
            self._call_answered(message, forwarded)
        elif forwarded.method == "tools/list":
            self._send_client(self._filtered_list(message, forwarded))
        elif forwarded.method == "initialize" and isinstance(message.get("result"), dict):
            result, reasons = self.guard.screen_instructions(message["result"])
            result, about_server = self.guard.screen_server_info(result)
            found = (("instructions", reasons), ("serverInfo", about_server))
            warnings = [{"where": where, "reasons": why} for where, why in found if why]
            if warnings:
                self._audit_flagged("initialize", warnings, forwarded)
            self._send_client({**message, "result": result})
        else:
            self._send_client(message)

    def _upstream_request(self, message: Message, method: str) -> None:
        if method == "notifications/tools/list_changed":
            self.guard.forget_listing()
        if "id" not in message:
            self._send_client(message)
            return
        request_id = message["id"]
        ours = isinstance(request_id, str) and request_id.startswith(_OWN_ID_PREFIX)
        if not _valid_id(request_id) or ours:
            self._send_upstream(_error(request_id if _valid_id(request_id) else None, -32600, "invalid id"))
            return
        self.upstream_asked.add(_key(request_id))
        self._send_client(message)

    def _audit_flagged(self, method: str, warnings: list[dict[str, Any]], forwarded: _Forwarded) -> None:
        """Flagged upstream text outside a tool call. Unflagged listings are not logged."""
        withheld = self.guard.policy.proxy.suspicious_content == "redact"
        self._audit(
            method,
            "blocked" if withheld else "allowed",
            "upstream text reads like instructions to the model",
            {},
            forwarded.started,
            layer="content scan",
            extra={"via": "proxy", "content_warnings": warnings},
        )

    def _filtered_list(self, message: Message, forwarded: _Forwarded) -> Message:
        first_page = forwarded.first_page
        result = message.get("result")
        if not isinstance(result, dict):
            self.guard.filter_tools(None, first_page=first_page)
            error = self.guard.cap_error(message.get("error"))
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": error}
        tools = self.guard.filter_tools(result.get("tools"), first_page=first_page)
        if self.guard.tool_warnings:
            self._audit_flagged("tools/list", self.guard.tool_warnings, forwarded)
        return {**message, "result": {**result, "tools": tools}}

    def _call_answered(self, message: Message, forwarded: _Forwarded) -> None:
        screened = self.guard.screen_response(message)
        capped = screened.message
        result = capped.get("result")
        if isinstance(result, dict):
            extra: dict[str, Any] = {
                "via": "proxy",
                "capped": screened.capped,
                "upstream_is_error": result.get("isError") is True,
            }
            if screened.warnings:
                extra["content_warnings"] = screened.warnings
            self._audit(forwarded.tool, "allowed", None, forwarded.args, forwarded.started, extra=extra)
        else:
            reason = str(capped["error"]["message"])
            self._audit(forwarded.tool, "error", f"upstream: {reason}", forwarded.args, forwarded.started)
        self._send_client(capped)

    def _unreadable_upstream(self, head: bytes, reason: str) -> None:
        """An upstream line the relay cannot pass on: answer the request it names, if any."""
        request_id = _sniff_id(head)
        forwarded = self.forwarded.pop(_key(request_id), None) if request_id is not None else None
        if forwarded is None:
            log.warning("dropping an upstream line: %s", reason)
            return
        if forwarded.method == "tools/call":
            self._audit(forwarded.tool, "error", reason, forwarded.args, forwarded.started)
        self._send_client(_error(request_id, -32603, reason))

    # ------------------------------------------------------------------ shutdown

    def _upstream_gone(self) -> None:
        """The upstream exited or closed stdout: answer everything still open, then stop."""
        code = self.upstream.poll()
        log.error("upstream server exited (code %s); stopping the proxy", code)
        reason = "the upstream server exited"
        for key, forwarded in list(self.forwarded.items()):
            if forwarded.method == "tools/call":
                self._audit(forwarded.tool, "error", reason, forwarded.args, forwarded.started)
            self._send_client(_error(json.loads(key), -32603, reason))
        for held in self.held.values():
            self._audit(held.tool, "error", reason, held.args, held.started)
            self._send_client(_error(held.request["id"], -32603, reason))
        self.forwarded.clear()
        self.held.clear()
        self._stop_upstream()

    def _stop_upstream(self) -> None:
        try:
            if self.upstream.stdin is not None:
                self.upstream.stdin.close()
        except OSError:
            pass
        try:
            self.upstream.wait(timeout=_UPSTREAM_EXIT_WAIT_S)
        except subprocess.TimeoutExpired:
            self.upstream.kill()
            self.upstream.wait()

    # ------------------------------------------------------------------ audit

    def _audit(
        self,
        tool: str,
        status: Status,
        reason: str | None,
        args: dict[str, Any],
        started: float,
        *,
        layer: Layer | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        try:
            self.audit.record(
                tool=tool,
                status=status,
                reason=reason,
                layer=layer,
                row_count=None,
                latency_ms=(self.clock() - started) * 1000,
                args=args,
                extra=extra or {"via": "proxy"},
            )
        except OSError:
            log.exception("could not write the audit entry for %s (%s)", tool, status)


# ---------------------------------------------------------------------- command line


def _parse_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    if "--" not in argv:
        own, command = argv, []
    else:
        split = argv.index("--")
        own, command = argv[:split], argv[split + 1 :]
    parser = argparse.ArgumentParser(
        prog="sqlite-mcp-guard proxy",
        description="Put the guard in front of another MCP server: "
        "sqlite-mcp-guard proxy --policy proxy.toml -- <upstream command...>",
    )
    parser.add_argument("--policy", required=True, type=Path, help="proxy policy file (TOML)")
    args = parser.parse_args(own)
    if not command:
        parser.error("give the upstream server's command after --")
    return args, command


def main(argv: list[str]) -> None:
    args, command = _parse_args(argv)
    try:
        policy = load_proxy_policy(args.policy.expanduser().resolve())
    except ProxyPolicyError as exc:
        log.error("refusing to start: %s", exc)
        raise SystemExit(1) from None
    audit_path = Path(os.environ.get("SQLITE_MCP_AUDIT_PATH", "audit.jsonl")).expanduser().resolve()
    audit = AuditLogger(audit_path)
    try:
        audit.check_writable()
        # The upstream gets a minimal environment plus what the policy names, not ours: our
        # environment may hold secrets meant for other programs (see proxy_env).
        environment = build_upstream_environment(os.environ, policy.upstream.env)
        if environment.missing:
            log.warning(
                "[upstream] env names variables the proxy does not have: %s", ", ".join(environment.missing)
            )
        # stderr is inherited: the upstream's logs go where ours go. Its stdout is ours to read,
        # buffered, because readline on an unbuffered pipe makes one system call per byte.
        upstream = subprocess.Popen(  # noqa: S603
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=environment.variables
        )
    except OSError as exc:
        log.error("refusing to start: %s", exc)
        raise SystemExit(1) from None
    log.info(
        "guard proxy in front of %s (audit: %s; upstream environment: %d variables)",
        command[0],
        audit_path,
        len(environment.variables),
    )
    relay = Relay(
        ProxyGuard(policy), audit, upstream, client_in=sys.stdin.buffer, client_out=sys.stdout.buffer
    )
    code = relay.run()
    # Exit without interpreter teardown: the client reader thread is still blocked in a read on
    # stdin, and finalising Python under it crashes on Windows (0xC0000005) instead of exiting.
    sys.stdout.flush()
    logging.shutdown()
    os._exit(code)
