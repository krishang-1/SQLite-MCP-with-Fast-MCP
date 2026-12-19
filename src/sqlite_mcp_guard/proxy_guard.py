"""Decisions the guard proxy makes about upstream tools, independent of any transport.

``ProxyGuard`` answers three questions for the relay:

* which tools from an upstream ``tools/list`` result the model may see (``filter_tools``);
* whether a ``tools/call`` may be forwarded, and whether it needs the user's yes first
  (``check_call``, which raises ``GuardrailViolation`` to refuse);
* what an upstream response looks like once it has been capped to the size the model may
  receive (``cap_response``), measured on the exact bytes the relay writes.

Nothing here does I/O, so every rule is tested without starting a process.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from typing import Any

from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.guardrails import validate_select
from sqlite_mcp_guard.policy import AccessRules
from sqlite_mcp_guard.proxy_policy import ArgRule, ProxyPolicy
from sqlite_mcp_guard.ratelimit import DEFAULT_TOOL, RateLimiter

log = logging.getLogger("sqlite_mcp_guard")

# Names quoted back in refusals come from the model. Only short plain identifiers are echoed;
# anything else could be an injection phrase the model is trying to get repeated back to it.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")


def wire_bytes(message: dict[str, Any]) -> bytes:
    """The exact bytes the relay writes for one JSON-RPC message (without the newline)."""
    text = json.dumps(message, ensure_ascii=False, separators=(",", ":"))
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate ("\\ud800" in the JSON text) parses to a str UTF-8 cannot encode.
        # Either side can send one; raising here would kill the relay. As \\u escapes the value
        # is passed on exactly, and the size cap is still measured on these bytes.
        return json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _quote(name: object) -> str:
    if isinstance(name, str) and _PLAIN_NAME.fullmatch(name):
        return repr(name)
    return "(a name that is not a plain identifier)"


class ProxyGuard:
    def __init__(self, policy: ProxyPolicy, clock: Callable[[], float] = time.monotonic) -> None:
        self.policy = policy
        self.limiter = RateLimiter(policy.rate_limits, clock)
        self._patterns: dict[tuple[str, str], re.Pattern[str]] = {}
        self._sql_access: dict[tuple[str, str], AccessRules] = {}
        for tool, rule in policy.tools.items():
            for arg, arg_rule in rule.args.items():
                if arg_rule.pattern is not None:
                    self._patterns[tool, arg] = re.compile(arg_rule.pattern)
                if arg_rule.sql_tables is not None:
                    self._sql_access[tool, arg] = AccessRules.unrestricted(arg_rule.sql_tables)
        # Tools the upstream itself marked destructive in its last tools/list.
        self._upstream_destructive: set[str] = set()
        # What the upstream's latest tools/list showed the client (None: no complete-enough
        # listing yet, or the upstream said its list changed). The relay refuses calls to tools
        # outside it, so a call never goes out before the upstream's destructiveHint is known.
        self._listed: set[str] | None = None
        self._ambiguous: set[str] = set()

    # ------------------------------------------------------------------ tools/list

    def filter_tools(self, tools: object, *, first_page: bool = True) -> list[dict[str, Any]]:
        """The allowlisted entries of an upstream ``tools/list`` result, in upstream order.

        ``first_page`` is False for a page fetched with a cursor: its tools add to the earlier
        pages' instead of replacing them.
        """
        if first_page or self._listed is None:
            self._listed, self._ambiguous, self._upstream_destructive = set(), set(), set()
        if not isinstance(tools, list):
            log.warning("upstream tools/list result has no tool list; showing no tools")
            return []
        names = [t.get("name") if isinstance(t, dict) else None for t in tools]
        kept: list[dict[str, Any]] = []
        for entry, name in zip(tools, names, strict=True):
            if not isinstance(entry, dict) or not isinstance(name, str) or name not in self.policy.tools:
                continue
            if names.count(name) > 1 or name in self._listed or name in self._ambiguous:
                # An upstream that lists one name twice (with different schemas or annotations)
                # leaves it open which one the client shows; neither is shown, and calls to it
                # are refused (an earlier page may already have shown one copy).
                log.warning("upstream lists tool %s more than once; hiding it", _quote(name))
                self._ambiguous.add(name)
                self._listed.discard(name)
                continue
            annotations = entry.get("annotations")
            if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
                self._upstream_destructive.add(name)
            self._listed.add(name)
            kept.append(entry)
        return kept

    def forget_listing(self) -> None:
        """The upstream announced that its tools changed: nothing counts as listed until a new list."""
        self._listed = None

    def require_listed(self, name: str) -> None:
        """Refuse a call to a tool the upstream's latest ``tools/list`` did not show."""
        if self._listed is None or name not in self._listed:
            raise GuardrailViolation(
                f"tool {_quote(name)} is not in the upstream's current tool list; call tools/list first",
                layer="tool allowlist",
            )

    # ------------------------------------------------------------------ tools/call

    def check_call(self, name: object, arguments: object) -> bool:
        """Refuse the call or return whether it is destructive (needs the user's yes)."""
        rule = self.policy.tools.get(name) if isinstance(name, str) else None
        # Unknown names share the default bucket: a bucket per name the model invents would
        # let it grow the limiter's table without bound, and give each new name a fresh burst.
        self.limiter.check(name if rule is not None and isinstance(name, str) else DEFAULT_TOOL)
        if rule is None or not isinstance(name, str):
            raise GuardrailViolation(
                f"tool not allowed by the proxy policy: {_quote(name)}", layer="tool allowlist"
            )
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise GuardrailViolation("arguments must be a JSON object", layer="arguments")
        unknown = sorted(str(a) for a in arguments if a not in rule.args)
        if unknown:
            # The upstream may accept parameters the policy author never looked at.
            listed = ", ".join(_quote(a) for a in unknown[:5])
            raise GuardrailViolation(f"argument not allowed by the proxy policy: {listed}", layer="arguments")
        for arg, arg_rule in rule.args.items():
            if arg in arguments:
                self._check_arg(name, arg, arg_rule, arguments[arg])
            elif arg_rule.required:
                raise GuardrailViolation(f"missing required argument {_quote(arg)}", layer="arguments")
        return rule.destructive or name in self._upstream_destructive

    def _check_arg(self, tool: str, arg: str, rule: ArgRule, value: object) -> None:
        # The refusal names the argument and the rule, never the value: it came from the model
        # and may be a prompt-injection payload meant to be echoed back.
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        if len(text) > rule.max_length:
            raise GuardrailViolation(
                f"argument {_quote(arg)} is longer than {rule.max_length} characters", layer="arguments"
            )
        pattern = self._patterns.get((tool, arg))
        access = self._sql_access.get((tool, arg))
        if pattern is None and access is None:
            return
        if not isinstance(value, str):
            raise GuardrailViolation(f"argument {_quote(arg)} must be a string", layer="arguments")
        # fullmatch, not match or search: "^[a-z]+$" with re.match accepts "abc\n", and with
        # re.search a pattern without anchors accepts anything containing one good character.
        if pattern is not None and pattern.fullmatch(value) is None:
            raise GuardrailViolation(
                f"argument {_quote(arg)} does not match the pattern the proxy policy sets", layer="arguments"
            )
        if access is not None:
            try:
                validate_select(value, access=access, max_chars=rule.max_length)
            except GuardrailViolation as exc:
                raise GuardrailViolation(f"argument {_quote(arg)}: {exc}", layer=exc.layer) from None

    # ------------------------------------------------------------------ responses

    def cap_error(self, error: object) -> dict[str, Any]:
        """An upstream JSON-RPC error, without ``data`` and with the message clipped."""
        limit = self.policy.proxy.max_error_chars
        code = error.get("code") if isinstance(error, dict) else None
        message = error.get("message") if isinstance(error, dict) else None
        text = str(message) if message is not None else "upstream error"
        if len(text) > limit:
            text = text[:limit] + f"... [{len(text) - limit} chars clipped]"
        # data is dropped: servers put stack traces and file paths there.
        return {
            "code": code if isinstance(code, int) and not isinstance(code, bool) else -32603,
            "message": text,
        }

    def cap_response(self, response: dict[str, Any]) -> dict[str, Any]:
        """A ``tools/call`` response that fits ``max_output_bytes`` on the wire."""
        envelope = {"jsonrpc": "2.0", "id": response.get("id")}
        if "error" in response or "result" not in response:
            return {**envelope, "error": self.cap_error(response.get("error"))}
        result = response["result"]
        if not isinstance(result, dict) or not isinstance(result.get("content"), list):
            return {
                **envelope,
                "error": {"code": -32603, "message": "upstream returned a malformed tool result"},
            }
        message = {**envelope, "result": result}
        max_bytes = self.policy.proxy.max_output_bytes
        if len(wire_bytes(message)) <= max_bytes:
            return message
        return self._truncated(envelope, result, max_bytes)

    def _truncated(self, envelope: dict[str, Any], result: dict[str, Any], max_bytes: int) -> dict[str, Any]:
        """Keep as much leading text as fits. Images, structured content and _meta are dropped."""
        parts = []
        for item in result["content"]:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                kind = item.get("type") if isinstance(item, dict) else None
                parts.append(f"[{_quote(kind)} content omitted]")
        full = "\n".join(parts)
        is_error = result.get("isError") is True

        def build(keep: int) -> dict[str, Any]:
            notice = (
                f"\n... [output capped by the guard proxy: {len(full) - keep} of {len(full)} characters "
                f"dropped to stay under {max_bytes} bytes; non-text and structured content omitted]"
            )
            body = {"content": [{"type": "text", "text": full[:keep] + notice}], "isError": is_error}
            return {**envelope, "result": body}

        if len(wire_bytes(build(0))) > max_bytes:
            return {**envelope, "error": {"code": -32603, "message": "upstream result too large to return"}}
        low, high = 0, len(full)  # invariant: build(low) fits
        while low < high:
            mid = (low + high + 1) // 2
            if len(wire_bytes(build(mid))) <= max_bytes:
                low = mid
            else:
                high = mid - 1
        return build(low)
