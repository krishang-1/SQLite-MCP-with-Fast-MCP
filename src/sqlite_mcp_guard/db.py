"""SQLite access, split into three deliberately different connection types.

* ``read_query``: ``file:...?mode=ro`` URI + ``PRAGMA query_only`` + an
  engine-level authorizer that only permits SELECT/READ on allowlisted
  tables, plus a wall-clock budget and a string-length limit. This is the
  second and third line of defence behind the sqlglot validator.
* ``load_catalog``: trusted, read-only introspection used once to build the
  schema resource and ``describe_table`` output. Never runs model input.
* ``apply_status_update``: the only write path. Fixed, parameterized SQL in a
  single IMMEDIATE transaction with a compare-and-swap on the old status.
"""

from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation

_ALLOWED = frozenset(ALLOWED_TABLES)
_SQLITE_RECURSIVE = getattr(sqlite3, "SQLITE_RECURSIVE", 33)
_SQLITE_FUNCTION = getattr(sqlite3, "SQLITE_FUNCTION", 31)

# Mirrors guardrails.DENIED_FUNCTIONS; duplicated on purpose so the engine
# layer does not depend on the parser layer being correct.
_ENGINE_DENIED_FUNCTIONS = frozenset(
    {"load_extension", "randomblob", "zeroblob", "readfile", "writefile", "edit", "fts3_tokenizer"}
)


def readonly_uri(db_path: Path) -> str:
    # Path.as_uri() percent-encodes spaces and handles Windows drive letters
    # (file:///C:/Projects/SQLite%20MCP/incidents.db).
    return f"{Path(db_path).resolve().as_uri()}?mode=ro"


def _authorizer(
    action: int, arg1: str | None, arg2: str | None, db_name: str | None, _src: str | None
) -> int:
    """Engine-level allowlist, consulted by SQLite while it compiles each statement."""
    if action == sqlite3.SQLITE_SELECT or action == _SQLITE_RECURSIVE:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ:
        if db_name is None:
            # Reads of a CTE / subquery result (e.g. COUNT(*) over a WITH). Real
            # tables always report their schema ("main"), so this can't reach one.
            return sqlite3.SQLITE_OK
        if db_name == "main" and (arg1 or "").lower() in _ALLOWED:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY
    if action == _SQLITE_FUNCTION:
        return sqlite3.SQLITE_DENY if (arg2 or "").lower() in _ENGINE_DENIED_FUNCTIONS else sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    if not Path(db_path).exists():
        raise FileNotFoundError(f"database not found: {db_path}")
    conn = sqlite3.connect(readonly_uri(db_path), uri=True, check_same_thread=False)
    conn.execute("PRAGMA query_only = ON")
    return conn


def read_query(
    db_path: Path,
    sql: str,
    *,
    max_rows: int,
    timeout_s: float,
    max_value_length: int = 1_000_000,
) -> tuple[list[str], list[tuple[Any, ...]], bool]:
    """Run a validated SELECT. Returns (columns, rows, more_rows_available)."""
    with closing(_open_readonly(db_path)) as conn:
        if hasattr(conn, "setlimit"):
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max_value_length)
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        deadline = time.monotonic() + timeout_s
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
        conn.set_authorizer(_authorizer)
        try:
            cur = conn.execute(sql)
            columns = [d[0] for d in (cur.description or [])]
            rows = cur.fetchmany(max_rows + 1)  # SQLite steps lazily; never materialises the rest
        except sqlite3.Warning as exc:  # "You can only execute one statement at a time."
            raise GuardrailViolation(f"rejected by sqlite3: {exc}") from None
        except sqlite3.DatabaseError as exc:
            msg = str(exc).lower()
            if "not authorized" in msg or "prohibited" in msg:
                raise GuardrailViolation(
                    "blocked by engine authorizer (non-allowlisted table, function or operation)"
                ) from None
            if "interrupted" in msg:
                raise GuardrailViolation(f"query exceeded the {timeout_s:g}s execution budget") from None
            if "too big" in msg:
                raise GuardrailViolation("query produced a value larger than the size limit") from None
            if "readonly" in msg or "read-only" in msg:
                raise GuardrailViolation("write attempted on read-only connection") from None
            raise GuardrailViolation(f"SQLite rejected the query: {exc}") from None
    return columns, rows[:max_rows], len(rows) > max_rows


# ---------------------------------------------------------------------------
# Trusted schema catalog
# ---------------------------------------------------------------------------

TABLE_DESCRIPTIONS: dict[str, str] = {
    "services": "Production services and their owning teams. tier is 1 (most critical) to 3.",
    "deployments": "Each rollout of a service version to an environment, with its outcome.",
    "incidents": "Operational incidents, optionally linked to the deployment suspected of causing them.",
    "incident_audit_notes": (
        "Append-only timeline notes on incidents, including every status change made through this server."
    ),
}


@dataclass
class Column:
    name: str
    type: str
    not_null: bool
    primary_key: bool
    default: str | None


@dataclass
class TableInfo:
    name: str
    description: str
    ddl: str
    columns: list[Column] = field(default_factory=list)
    foreign_keys: list[dict[str, str]] = field(default_factory=list)
    row_count: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "table": self.name,
            "description": self.description,
            "table_row_count": self.row_count,
            "columns": [c.__dict__ for c in self.columns],
            "foreign_keys": self.foreign_keys,
            "ddl": self.ddl,
        }


def load_catalog(db_path: Path) -> dict[str, TableInfo]:
    catalog: dict[str, TableInfo] = {}
    with closing(_open_readonly(db_path)) as conn:
        for table in ALLOWED_TABLES:
            ddl_row = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            ).fetchone()
            if ddl_row is None:
                raise RuntimeError(f"allowlisted table missing from database: {table}")
            info = TableInfo(name=table, description=TABLE_DESCRIPTIONS[table], ddl=ddl_row[0])
            for _cid, name, ctype, notnull, default, pk in conn.execute(f'PRAGMA table_info("{table}")'):
                info.columns.append(Column(name, ctype, bool(notnull), bool(pk), default))
            for fk in conn.execute(f'PRAGMA foreign_key_list("{table}")'):
                info.foreign_keys.append({"column": fk[3], "references": f"{fk[2]}({fk[4]})"})
            # `table` comes from the hardcoded allowlist, never from the model.
            info.row_count = conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]  # noqa: S608
            catalog[table] = info
    return catalog


# ---------------------------------------------------------------------------
# Controlled write path
# ---------------------------------------------------------------------------


def get_incident(db_path: Path, incident_id: int) -> dict[str, Any] | None:
    with closing(_open_readonly(db_path)) as conn:
        row = conn.execute(
            "SELECT incident_id, title, severity, status FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
    if row is None:
        return None
    return {"incident_id": row[0], "title": row[1], "severity": row[2], "status": row[3]}


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def apply_status_update(
    db_path: Path,
    *,
    incident_id: int,
    expected_old_status: str,
    new_status: str,
    reason: str,
    author: str = "mcp-assistant (user-approved)",
) -> dict[str, Any]:
    now = _utc_now()
    with closing(sqlite3.connect(str(db_path), timeout=5, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                """
                UPDATE incidents
                   SET status = ?,
                       resolved_at = CASE WHEN ? = 'resolved' THEN ? ELSE NULL END
                 WHERE incident_id = ? AND status = ?
                """,
                (new_status, new_status, now, incident_id, expected_old_status),
            )
            if cur.rowcount != 1:
                raise ApprovalError(
                    "incident changed since the proposal was made (stale approval); propose again"
                )
            note = f"Status changed {expected_old_status} -> {new_status}. Reason: {reason}"
            note_id = conn.execute(
                "INSERT INTO incident_audit_notes (incident_id, author, note, created_at) "
                "VALUES (?, ?, ?, ?)",
                (incident_id, author, note, now),
            ).lastrowid
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    return {
        "incident_id": incident_id,
        "old_status": expected_old_status,
        "new_status": new_status,
        "audit_note_id": note_id,
        "committed_at": now,
    }
