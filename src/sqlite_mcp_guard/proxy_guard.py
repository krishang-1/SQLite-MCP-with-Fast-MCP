"""Decisions the guard proxy makes about upstream tools, independent of any transport.

``ProxyGuard`` answers four questions for the relay:

* which tools from an upstream ``tools/list`` result the model may see (``filter_tools``);
* whether a ``tools/call`` may be forwarded, and whether it needs the user's yes first
  (``check_call``, which raises ``GuardrailViolation`` to refuse);
* what an upstream response looks like once it has been capped to the size the model may
  receive (``cap_response``), measured on the exact bytes the relay writes;
* what in an upstream's text reads like instructions to the model, and whether it is flagged or
  withheld (``screen_response``, ``filter_tools``, ``screen_instructions``; see ``proxy_scan``).

Nothing here does I/O, so every rule is tested without starting a process.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.guardrails import validate_select
from sqlite_mcp_guard.policy import AccessRules
from sqlite_mcp_guard.proxy_policy import ArgRule, ProxyPolicy
from sqlite_mcp_guard.proxy_scan import (
    flagged_text,
    provenance_block,
    scan_definition,
    scan_startup_text,
    scan_upstream,
    screen_result,
)
from sqlite_mcp_guard.ratelimit import DEFAULT_TOOL, RateLimiter
from sqlite_mcp_guard.redaction import clip_before_token
from sqlite_mcp_guard.untrusted import redacted

log = logging.getLogger("sqlite_mcp_guard")

# Names quoted back in refusals come from the model. Only short plain identifiers are echoed;
# anything else could be an injection phrase the model is trying to get repeated back to it.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")


# What a ``tools/call`` may carry. ``task`` would make the upstream run the call in the background
# and hand out the result through another method, past the cap, the scan and the audit log.
_CALL_PARAMS = frozenset({"name", "arguments", "_meta"})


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


@dataclass(frozen=True)
class Screened:
    """A ``tools/call`` response ready for the client, and what the audit log says about it."""

    message: dict[str, Any]
    capped: bool = False
    warnings: list[dict[str, Any]] = field(default_factory=list)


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
        # Listed tools hidden because their definition reads like an injection (``redact``).
        self._withheld: set[str] = set()
        # What the last filter_tools call flagged, for the audit log.
        self.tool_warnings: list[dict[str, Any]] = []

    @property
    def _redact(self) -> bool:
        return self.policy.proxy.suspicious_content == "redact"

    # ------------------------------------------------------------------ tools/list

    def filter_tools(self, tools: object, *, first_page: bool = True) -> list[dict[str, Any]]:
        """The allowlisted entries of an upstream ``tools/list`` result, in upstream order.

        ``first_page`` is False for a page fetched with a cursor: its tools add to the earlier
        pages' instead of replacing them.
        """
        if first_page or self._listed is None:
            self._listed, self._ambiguous, self._upstream_destructive = set(), set(), set()
            self._withheld = set()
        self.tool_warnings = []
        if not isinstance(tools, list):
            log.warning("upstream tools/list result has no tool list; showing no tools")
            return []
        names = [t.get("name") if isinstance(t, dict) else None for t in tools]
        kept: list[dict[str, Any]] = []
        for entry, name in zip(tools, names, strict=True):
            if not isinstance(entry, dict) or not isinstance(name, str) or name not in self.policy.tools:
                continue
            seen_before = name in self._listed or name in self._ambiguous or name in self._withheld
            if names.count(name) > 1 or seen_before:
                # An upstream that lists one name twice (with different schemas or annotations)
                # leaves it open which one the client shows; neither is shown, and calls to it
                # are refused (an earlier page may already have shown one copy).
                log.warning("upstream lists tool %s more than once; hiding it", _quote(name))
                self._ambiguous.add(name)
                self._listed.discard(name)
                continue
            reasons = scan_definition(entry)
            if reasons:
                # Tool poisoning: the definition is in the model's context before any call.
                log.warning("definition of upstream tool %s: %s", _quote(name), "; ".join(reasons))
                self.tool_warnings.append({"tool": name, "reasons": reasons})
                if self._redact:
                    self._withheld.add(name)
                    continue
                description = flagged_text("this tool's definition", reasons, entry.get("description"))
                entry = {**entry, "description": description}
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
        if self._listed is not None and name in self._withheld:
            raise GuardrailViolation(
                f"tool {_quote(name)} is withheld: its definition reads like instructions to the model",
                layer="content scan",
            )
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

    def check_params(self, params: dict[str, Any]) -> None:
        """Refuse a ``tools/call`` with members next to the tool's name and arguments."""
        unknown = sorted(set(params) - _CALL_PARAMS)
        if unknown:
            listed = ", ".join(_quote(p) for p in unknown[:5])
            raise GuardrailViolation(
                f"the guard proxy does not forward this tools/call parameter: {listed}", layer="arguments"
            )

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

    def screen_instructions(self, result: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """An ``initialize`` result: clients put its ``instructions`` into the system prompt."""
        instructions = result.get("instructions")
        if instructions is not None and not isinstance(instructions, str):
            return {k: v for k, v in result.items() if k != "instructions"}, []  # not valid MCP
        reasons = scan_startup_text(instructions) if isinstance(instructions, str) else []
        if not reasons:
            return result, []
        shown = redacted(reasons) if self._redact else flagged_text("instructions", reasons, instructions)
        return {**result, "instructions": shown}, reasons

    def screen_server_info(self, result: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """The upstream's name, title and the like in an ``initialize`` result, which clients show
        and may put in front of its tools. ``redact`` replaces them all when one is flagged."""
        info = result.get("serverInfo")
        reasons = scan_startup_text(json.dumps(info, ensure_ascii=False)) if info else []
        if reasons and self._redact:
            result = {**result, "serverInfo": {"name": "withheld-by-guard-proxy", "version": "0"}}
        return result, reasons

    def screen_response(self, response: dict[str, Any]) -> Screened:
        """A ``tools/call`` response: marked as untrusted, scanned, and within ``max_output_bytes``."""
        result = response.get("result")
        well_formed = isinstance(result, dict) and isinstance(result.get("content"), list)
        if "error" in response or not isinstance(result, dict) or not well_formed:
            return Screened(self.cap_response(response))
        max_bytes = self.policy.proxy.max_output_bytes
        screened, flags = screen_result(result, max_chars=max_bytes, redact=self._redact)
        marked = {
            **screened,
            "content": [provenance_block(flags, max_bytes=max_bytes), *screened["content"]],
        }
        message = self.cap_response({"id": response.get("id"), "result": marked}, lead=1)
        # cap_response returns the same result object unless it had to truncate.
        capped = message.get("result") is not marked
        return Screened(message, capped, [flag.as_warning() for flag in flags[:20]])

    def cap_error(self, error: object) -> dict[str, Any]:
        """An upstream JSON-RPC error, without ``data`` and with the message clipped."""
        limit = self.policy.proxy.max_error_chars
        code = error.get("code") if isinstance(error, dict) else None
        message = error.get("message") if isinstance(error, dict) else None
        text = str(message) if message is not None else "upstream error"
        if len(text) > limit:
            shown = clip_before_token(text, limit)  # the message is audited in this form
            text = f"{shown}... [{len(text) - len(shown)} chars clipped]"
        # The model reads an error message like any other result.
        reasons = scan_upstream(text)
        if reasons:
            text = redacted(reasons) if self._redact else flagged_text("this error message", reasons, text)
        # data is dropped: servers put stack traces and file paths there.
        return {
            "code": code if isinstance(code, int) and not isinstance(code, bool) else -32603,
            "message": text,
        }

    def cap_response(self, response: dict[str, Any], *, lead: int = 0) -> dict[str, Any]:
        """A ``tools/call`` response that fits ``max_output_bytes`` on the wire. The first ``lead``
        content blocks are the proxy's own and are never cut."""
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
        return self._truncated(envelope, result, max_bytes, lead)

    def _truncated(
        self, envelope: dict[str, Any], result: dict[str, Any], max_bytes: int, lead: int
    ) -> dict[str, Any]:
        """Keep as much leading text as fits. Images, structured content and _meta are dropped."""
        parts = []
        for item in result["content"][lead:]:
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
            text = {"type": "text", "text": full[:keep] + notice}
            body = {"content": [*result["content"][:lead], text], "isError": is_error}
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
