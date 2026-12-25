"""The proxy policy: which upstream tools the model may see and call, and with which arguments.

``sqlite-mcp-guard proxy --policy proxy.toml -- <upstream command>`` puts this package's
guardrails in front of any MCP server. The policy is an allowlist at every level:

* a tool the policy does not name is hidden from ``tools/list`` and refused on ``tools/call``;
* an argument the policy does not name is refused, so a model cannot pass a parameter the
  upstream accepts but the policy author never considered (argument smuggling);
* every argument has a length cap, even when the policy sets none.

As with the server policy, a file that cannot be applied exactly as written is fatal.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from sqlite_mcp_guard.ratelimit import DEFAULT_TOOL, RateLimit


class ProxyPolicyError(Exception):
    """The proxy policy is invalid. Always fatal at startup."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


DEFAULT_MAX_ARG_CHARS = 4000


class ArgRule(_Model):
    """Rules for one argument. Several rules on one argument must all hold.

    max_length  characters for a string; for any other JSON value, characters of its JSON text
    pattern     a regular expression the whole string must match (``re.fullmatch``)
    sql_tables  the string must be one read-only SELECT over these tables (the package's
                AST validator); the upstream's own database layer is not replaced by this
    required    the call is refused when the argument is missing
    """

    max_length: int = Field(default=DEFAULT_MAX_ARG_CHARS, ge=1, le=1_000_000)
    pattern: str | None = None
    sql_tables: list[str] | None = Field(default=None, min_length=1)
    required: bool = False

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"pattern does not compile: {exc}") from None
        return value

    @field_validator("sql_tables")
    @classmethod
    def _real_tables(cls, value: list[str] | None) -> list[str] | None:
        for name in value or []:
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ValueError(f"not a plain table name: {name!r}")
            if name.lower().startswith(("sqlite_", "pragma_")):
                raise ValueError(f"SQLite internal tables cannot be allowed: {name}")
        return value


class ToolRule(_Model):
    """One upstream tool the model may use.

    destructive  the call changes or deletes something. It needs the user's yes through
                 elicitation (or is refused, see ``[proxy] destructive``). An upstream that
                 marks the tool ``destructiveHint: true`` gets the same treatment whatever this
                 says: the policy can add caution, not remove it.
    """

    destructive: bool = False
    args: dict[str, ArgRule] = Field(default_factory=dict)


class ProxySettings(_Model):
    """Limits on what goes back to the model, and how destructive tools are handled.

    destructive  "elicit": ask the user through the MCP client, refuse if it cannot ask;
                 "refuse": never forward a destructive call
    suspicious_content  what happens to upstream text that reads like instructions to the model.
                 "warn": passed on, listed in ``content_warnings`` and the audit log, and a
                 flagged tool description carries a warning; "redact": withheld, and a tool
                 with a flagged definition is hidden and refused
    """

    max_output_bytes: int = Field(default=8 * 1024, ge=1024, le=256 * 1024)
    max_error_chars: int = Field(default=500, ge=32, le=10_000)
    destructive: Literal["elicit", "refuse"] = "elicit"
    suspicious_content: Literal["warn", "redact"] = "warn"
    elicitation_timeout_s: float = Field(default=300.0, gt=0, le=3600, allow_inf_nan=False)


# A plain variable name. Anything else (``=`` in particular, which Windows uses for its hidden
# per-drive variables, or a wildcard) is refused rather than guessed at.
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
MAX_ENV_NAMES = 64


class UpstreamSettings(_Model):
    """How the upstream is started.

    env  names of variables passed from the proxy's environment to the upstream, on top of the
         minimal set a process needs to start (``proxy_env.BASE_VARIABLES``). Names only: a
         value never lives in the policy file. Everything else in the proxy's environment,
         secrets included, stays out of the upstream's.
    """

    env: list[str] = Field(default_factory=list, max_length=MAX_ENV_NAMES)

    @field_validator("env")
    @classmethod
    def _plain_names(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        for name in value:
            if not _ENV_NAME.fullmatch(name):
                raise ValueError(f"not a plain environment variable name: {name!r}")
            # Upper-cased: on Windows "Api_Key" and "API_KEY" are one variable.
            if name.upper() in seen:
                raise ValueError(f"listed twice: {name}")
            seen.add(name.upper())
        return value


def _default_rate_limits() -> dict[str, RateLimit]:
    return {DEFAULT_TOOL: RateLimit(per_minute=60, burst=30)}


class ProxyPolicy(_Model):
    proxy: ProxySettings = Field(default_factory=ProxySettings)
    upstream: UpstreamSettings = Field(default_factory=UpstreamSettings)
    tools: dict[str, ToolRule] = Field(min_length=1)
    rate_limits: dict[str, RateLimit] = Field(default_factory=_default_rate_limits)

    @model_validator(mode="after")
    def _consistent(self) -> ProxyPolicy:
        if self.rate_limits and DEFAULT_TOOL not in self.rate_limits:
            raise ValueError(
                f'rate_limits needs a "{DEFAULT_TOOL}" entry, or must be empty to turn limits off'
            )
        unknown = sorted(set(self.rate_limits) - set(self.tools) - {DEFAULT_TOOL})
        if unknown:
            raise ValueError(f"rate_limits names tools the policy does not allow: {', '.join(unknown)}")
        return self


def load_proxy_policy(path: Path) -> ProxyPolicy:
    """Read a proxy policy file. ``[tools]`` must name at least one tool."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        if "tools" not in raw:
            raise ProxyPolicyError(f"proxy policy {path}: missing [tools] section")
        # Via JSON: strict mode then accepts plain tables for nested models, but still no coercion.
        return ProxyPolicy.model_validate_json(json.dumps(raw))
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'policy'}: {e['msg']}" for e in exc.errors()
        )
        raise ProxyPolicyError(f"proxy policy {path}: {problems}") from None
    except (OSError, ValueError, TypeError) as exc:
        raise ProxyPolicyError(f"proxy policy {path}: {exc}") from None
