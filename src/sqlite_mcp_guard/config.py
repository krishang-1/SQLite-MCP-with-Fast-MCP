"""Runtime settings, read from environment variables.

Claude Desktop launches MCP servers from an unpredictable working directory,
so set ``SQLITE_MCP_DB_PATH`` and ``SQLITE_MCP_AUDIT_PATH`` to absolute paths
in ``claude_desktop_config.json``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from sqlite_mcp_guard.ratelimit import DEFAULT_RATE_LIMITS, RateLimit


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
    max_rows: int = 50
    default_rows: int = 25
    max_output_bytes: int = 8 * 1024
    max_cell_chars: int = 1000
    max_sql_chars: int = 4000
    query_timeout_s: float = 2.0
    approval_ttl_s: float = 120.0
    max_pending_approvals: int = 50
    rate_limits: Mapping[str, RateLimit] = field(default_factory=lambda: dict(DEFAULT_RATE_LIMITS))
    auto_seed: bool = True
    audit_max_bytes: int = 10 * 1024 * 1024

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=_env_path("SQLITE_MCP_DB_PATH", "incidents.db"),
            audit_path=_env_path("SQLITE_MCP_AUDIT_PATH", "audit.jsonl"),
            query_timeout_s=_env_float("SQLITE_MCP_QUERY_TIMEOUT_S", 2.0),
            approval_ttl_s=_env_float("SQLITE_MCP_APPROVAL_TTL_S", 120.0),
            audit_max_bytes=int(_env_float("SQLITE_MCP_AUDIT_MAX_BYTES", 10 * 1024 * 1024)),
            auto_seed=_env_bool("SQLITE_MCP_AUTO_SEED", True),
        )
