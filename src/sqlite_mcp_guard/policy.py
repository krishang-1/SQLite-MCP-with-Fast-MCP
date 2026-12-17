"""The access policy: which tables and columns exist for the model, and every limit.

The defaults in these models *are* the built-in policy for the incident tracker. A TOML file
named by ``SQLITE_MCP_POLICY_PATH`` replaces it, which is how the server is pointed at any
other SQLite database (see ``policy.example.toml``).

A policy that cannot be applied exactly as written stops the server. Falling back to a
default, or ignoring a misspelled column name, would expose data the author meant to hide.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sqlite_mcp_guard.ratelimit import DEFAULT_RATE_LIMITS, DEFAULT_TOOL, RateLimit


class PolicyError(Exception):
    """The policy is invalid, or does not fit the database. Always fatal at startup."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TablePolicy(_Model):
    description: str = ""
    deny_columns: list[str] = Field(default_factory=list)
    allow_columns: list[str] | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _one_style(self) -> TablePolicy:
        if self.allow_columns is not None and self.deny_columns:
            raise ValueError("use allow_columns or deny_columns, not both")
        return self


class Limits(_Model):
    max_rows: int = Field(default=50, ge=1, le=500)
    default_rows: int = Field(default=25, ge=1)
    max_output_bytes: int = Field(default=8 * 1024, ge=1024, le=256 * 1024)
    max_cell_chars: int = Field(default=1000, ge=16, le=100_000)
    max_sql_chars: int = Field(default=4000, ge=16, le=100_000)
    query_timeout_s: float = Field(default=2.0, gt=0, le=60, allow_inf_nan=False)
    # One SQLite function call cannot be interrupted, and some cost the square of this value.
    max_value_bytes: int = Field(default=64 * 1024, ge=1024, le=256 * 1024)

    @model_validator(mode="after")
    def _default_fits(self) -> Limits:
        if self.default_rows > self.max_rows:
            raise ValueError("default_rows must not exceed max_rows")
        return self


class Approvals(_Model):
    ttl_s: float = Field(default=120.0, gt=0, le=3600, allow_inf_nan=False)
    max_pending: int = Field(default=50, ge=1, le=1000)


class Writes(_Model):
    """Which write actions exist. Empty means the server is read-only."""

    actions: list[str] = Field(default_factory=lambda: ["incident_status_update", "incident_note"])
    # Ask the user through the MCP client before a confirmed change is applied:
    #   auto      ask if the client supports elicitation, otherwise rely on the token alone
    #   required  refuse writes from clients that cannot ask
    #   off       never ask
    elicitation: Literal["auto", "required", "off"] = "auto"


class Content(_Model):
    """What happens to returned cells that read like instructions to the model.

    warn    the value is returned and listed in ``content_warnings`` (and the audit log)
    redact  the value is replaced by a placeholder naming the reasons, and still listed
    """

    suspicious_cells: Literal["warn", "redact"] = "warn"


def _default_tables() -> dict[str, TablePolicy]:
    return {
        "services": TablePolicy(
            description="Production services and their owning teams. tier is 1 (most critical) to 3."
        ),
        "deployments": TablePolicy(
            description="Each rollout of a service version to an environment, with its outcome."
        ),
        "incidents": TablePolicy(
            description="Operational incidents, optionally linked to the deployment "
            "suspected of causing them."
        ),
        "incident_audit_notes": TablePolicy(
            description="Append-only timeline notes on incidents, including every status change "
            "made through this server."
        ),
    }


class Policy(_Model):
    tables: dict[str, TablePolicy] = Field(default_factory=_default_tables, min_length=1)
    limits: Limits = Field(default_factory=Limits)
    approvals: Approvals = Field(default_factory=Approvals)
    writes: Writes = Field(default_factory=Writes)
    content: Content = Field(default_factory=Content)
    rate_limits: dict[str, RateLimit] = Field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))

    @model_validator(mode="after")
    def _consistent(self) -> Policy:
        lowered = [name.lower() for name in self.tables]
        if len(set(lowered)) != len(lowered):
            raise ValueError("the same table is listed twice (table names are case-insensitive)")
        internal = [n for n in lowered if n.startswith(("sqlite_", "pragma_"))]
        if internal:
            raise ValueError(f"SQLite internal tables cannot be allowed: {', '.join(internal)}")
        if self.rate_limits and DEFAULT_TOOL not in self.rate_limits:
            raise ValueError(
                f'rate_limits needs a "{DEFAULT_TOOL}" entry, or must be empty to turn limits off'
            )
        return self


def load_policy(path: Path) -> Policy:
    """Read a policy file. ``tables`` and ``writes`` must be spelled out; limits may be omitted."""
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        for section in ("tables", "writes"):
            if section not in raw:
                raise PolicyError(f"policy file {path}: missing [{section}] section")
        # Via JSON: strict mode then accepts plain tables for nested models, but still no coercion.
        return Policy.model_validate_json(json.dumps(raw))
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'policy'}: {e['msg']}" for e in exc.errors()
        )
        raise PolicyError(f"policy file {path}: {problems}") from None
    except (OSError, ValueError, TypeError) as exc:
        raise PolicyError(f"policy file {path}: {exc}") from None


# ------------------------------------------------------------------ access rules


@dataclass(frozen=True)
class TableAccess:
    """Column rules for one table, resolved against the real schema. Names are lower-case."""

    visible: frozenset[str] | None = None  # None: every column, including ones added later
    hidden: frozenset[str] = frozenset()

    @property
    def restricted(self) -> bool:
        return self.visible is not None

    def allows(self, column: str) -> bool:
        return self.visible is None or column.lower() in self.visible


@dataclass(frozen=True)
class AccessRules:
    """What both read layers enforce. Keys are lower-case table names."""

    tables: Mapping[str, TableAccess] = field(default_factory=dict)

    def allows_table(self, name: str) -> bool:
        return name.lower() in self.tables

    @property
    def restricted(self) -> bool:
        return any(t.restricted for t in self.tables.values())

    @classmethod
    def unrestricted(cls, tables: Iterable[str]) -> AccessRules:
        return cls({name.lower(): TableAccess() for name in tables})


def resolve_table_access(name: str, rule: TablePolicy, actual_columns: list[str]) -> TableAccess:
    """Match a table's column rules against its real columns. Unknown names are an error."""
    actual = {c.lower() for c in actual_columns}
    listed = {c.lower() for c in (rule.deny_columns if rule.allow_columns is None else rule.allow_columns)}
    unknown = listed - actual
    if unknown:
        raise PolicyError(
            f"policy lists columns that table {name} does not have: {', '.join(sorted(unknown))}"
        )
    if rule.allow_columns is None and not rule.deny_columns:
        return TableAccess()
    visible = listed if rule.allow_columns is not None else actual - listed
    if not visible:
        raise PolicyError(f"policy hides every column of table {name}; remove the table instead")
    return TableAccess(visible=frozenset(visible), hidden=frozenset(actual - visible))
