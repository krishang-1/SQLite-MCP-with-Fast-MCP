"""Runtime settings, read from environment variables.

Claude Desktop launches MCP servers from an unpredictable working directory,
so set ``SQLITE_MCP_DB_PATH`` and ``SQLITE_MCP_AUDIT_PATH`` to absolute paths
in ``claude_desktop_config.json``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from sqlite_mcp_guard.policy import Policy, load_policy


def _env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default)).expanduser().resolve()


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    return float(raw) if raw else default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_path: Path
    audit_path: Path
    policy: Policy = field(default_factory=Policy)
    auto_seed: bool = True
    audit_max_bytes: int = 10 * 1024 * 1024

    @classmethod
    def from_env(cls) -> Settings:
        """Paths come from the environment, everything about access from the policy.

        The two limit variables predate the policy file and override it when set.
        """
        policy_path = os.environ.get("SQLITE_MCP_POLICY_PATH")
        policy = load_policy(Path(policy_path).expanduser().resolve()) if policy_path else Policy()
        raw = policy.model_dump()
        raw["limits"]["query_timeout_s"] = _env_float(
            "SQLITE_MCP_QUERY_TIMEOUT_S", policy.limits.query_timeout_s
        )
        raw["approvals"]["ttl_s"] = _env_float("SQLITE_MCP_APPROVAL_TTL_S", policy.approvals.ttl_s)
        return cls(
            db_path=_env_path("SQLITE_MCP_DB_PATH", "incidents.db"),
            audit_path=_env_path("SQLITE_MCP_AUDIT_PATH", "audit.jsonl"),
            policy=Policy.model_validate_json(json.dumps(raw)),
            audit_max_bytes=int(_env_float("SQLITE_MCP_AUDIT_MAX_BYTES", 10 * 1024 * 1024)),
            # The demo data only makes sense with the built-in policy.
            auto_seed=_env_bool("SQLITE_MCP_AUTO_SEED", True) and not policy_path,
        )
