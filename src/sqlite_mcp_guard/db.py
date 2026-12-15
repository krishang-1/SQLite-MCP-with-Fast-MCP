"""SQLite access, split into two deliberately different paths.

* ``read_query``: the only place model-written SQL runs. ``file:...?mode=ro`` URI,
  ``PRAGMA query_only``, an authorizer, a check of the compiled bytecode, a wall-clock budget
  and value-size limits. It must hold even if the sqlglot validator is wrong.
* ``apply_status_update``: the only write path. Fixed, parameterized SQL in a
  single IMMEDIATE transaction with a compare-and-swap on the old status.
"""

from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation
from sqlite_mcp_guard.policy import AccessRules

DEFAULT_ACCESS = AccessRules.unrestricted(ALLOWED_TABLES)
SqlValue = str | int | float | bytes | None
_SQLITE_RECURSIVE = getattr(sqlite3, "SQLITE_RECURSIVE", 33)
_SQLITE_FUNCTION = getattr(sqlite3, "SQLITE_FUNCTION", 31)

# Mirrors guardrails.DENIED_FUNCTIONS; duplicated on purpose so the engine
# layer does not depend on the parser layer being correct.
_ENGINE_DENIED_FUNCTIONS = frozenset(
    {
        "load_extension",
        "randomblob",
        "zeroblob",
        "readfile",
        "writefile",
        "edit",
        "fts3_tokenizer",
        "sqlite_compileoption_get",
        "sqlite_compileoption_used",
        "sqlite_offset",
    }
)


def readonly_uri(db_path: Path) -> str:
    # Path.as_uri() percent-encodes spaces and handles Windows drive letters
    # (file:///C:/Projects/SQLite%20MCP/incidents.db).
    return f"{Path(db_path).resolve().as_uri()}?mode=ro"


Authorizer = Callable[[int, str | None, str | None, str | None, str | None], int]

# A single opcode cannot be interrupted, so the progress-handler budget does not cover one slow
# function call. instr/replace/trim cost up to len(x) * len(y) and LIKE costs len(text) *
# len(pattern); these two limits keep the worst case well under a second.
MAX_VALUE_BYTES = 64 * 1024
MAX_LIKE_PATTERN_BYTES = 256


def _real_object_names(conn: sqlite3.Connection) -> frozenset[str]:
    """Every name that resolves to stored or virtual data, lower-cased."""
    names = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")}
    names |= {row[0] for row in conn.execute("PRAGMA module_list")}
    return frozenset(name.lower() for name in names)


def _make_authorizer(access: AccessRules, real_objects: frozenset[str]) -> Authorizer:
    """Engine-level allowlist, consulted by SQLite while it compiles each statement."""

    def is_hidden(name: str) -> bool:
        return not access.allows_table(name) and (
            name in real_objects or name.startswith(("sqlite_", "pragma_"))
        )

    def may_read(table: str, column: str, db_name: str | None) -> bool:
        if db_name is None:
            # A read that names no column, e.g. COUNT(*), carries no schema name. It looks the
            # same for a CTE and for a real table, so real names have to be known up front.
            return not is_hidden(table)
        rule = access.tables.get(table)
        return db_name == "main" and rule is not None and (column == "" or rule.allows(column))

    def authorize(
        action: int, arg1: str | None, arg2: str | None, db_name: str | None, source: str | None
    ) -> int:
        if source is not None and is_hidden(source.lower()):
            # `source` is the view being expanded, or a CTE of that name. Good enough to deny on,
            # but never to allow on: a query can name a CTE after an allowed view.
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_SELECT or action == _SQLITE_RECURSIVE:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            allowed = may_read((arg1 or "").lower(), arg2 or "", db_name)
            return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY
        if action == _SQLITE_FUNCTION:
            denied = (arg2 or "").lower() in _ENGINE_DENIED_FUNCTIONS
            return sqlite3.SQLITE_DENY if denied else sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return authorize


def _allowed_root_pages(conn: sqlite3.Connection, access: AccessRules) -> frozenset[int]:
    """Root pages of every allowlisted table and its indexes."""
    rows = conn.execute("SELECT tbl_name, rootpage FROM sqlite_master WHERE type IN ('table', 'index')")
    return frozenset(root for table, root in rows if access.allows_table(table))


def _check_compiled_program(conn: sqlite3.Connection, sql: str, allowed_roots: frozenset[int]) -> None:
    """Refuse the query if its bytecode opens any b-tree outside the allowlisted tables.

    The authorizer is not told about every read: NATURAL JOIN and USING produce no event for
    the joined columns, so ``SELECT count(*) FROM secrets NATURAL JOIN services`` can produce
    none at all. The compiled program cannot hide what it opens.
    """
    for row in conn.execute("EXPLAIN " + sql):
        opcode, root, database = row[1], row[3], row[4]
        opens_btree = opcode in ("OpenRead", "ReopenIdx", "OpenWrite")
        if opcode in ("VOpen", "OpenWrite") or (opens_btree and (database != 0 or root not in allowed_roots)):
            raise GuardrailViolation(
                "blocked by compiled-query check (reads outside the allowlisted tables)",
                layer="engine authorizer",
            )


# What SQLite's tokenizer treats as one quoted string, quoted identifier or comment.
_QUOTED_OR_COMMENT = re.compile(
    r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`(?:[^`]|``)*`|\[[^\]]*\]|--[^\n]*|/\*.*?(?:\*/|\Z)", re.DOTALL
)
_IMPLICIT_JOIN = re.compile(r"\b(?:natural|using)\b", re.IGNORECASE)


def _check_implicit_joins(sql: str, access: AccessRules) -> None:
    """With hidden columns in play, refuse joins that compare columns without naming them visibly.

    ``t JOIN guesses USING (secret)`` would confirm guesses about a hidden column, and the
    authorizer gets no event for it. This scan does not depend on the sqlglot layer.
    """
    if access.restricted and _IMPLICIT_JOIN.search(_QUOTED_OR_COMMENT.sub(" ", sql)):
        raise GuardrailViolation(
            "NATURAL JOIN and USING are not available while the policy hides columns; use JOIN ... ON",
            layer="engine",
        )


def _install_checked_printf(
    conn: sqlite3.Connection, scratch: sqlite3.Connection, max_value_bytes: int
) -> None:
    """Make an oversized printf()/format() an error.

    The built-in returns NULL once its output passes SQLITE_LIMIT_LENGTH, which would turn a
    size violation into a silently wrong answer. The real work still happens in SQLite, on a
    scratch connection with a larger (but bounded) limit.
    """
    scratch.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1_000_000)

    def checked_printf(*args: SqlValue) -> SqlValue:
        placeholders = ",".join("?" * len(args))
        value: SqlValue = scratch.execute(f"SELECT printf({placeholders})", args).fetchone()[0]
        if isinstance(value, str) and len(value.encode("utf-8", "surrogatepass")) > max_value_bytes:
            raise ValueError("printf result too big")
        return value

    for name in ("printf", "format"):
        conn.create_function(name, -1, checked_printf, deterministic=True)


def open_readonly(db_path: Path) -> sqlite3.Connection:
    if not Path(db_path).exists():
        raise FileNotFoundError(f"database not found: {db_path}")
    conn = sqlite3.connect(readonly_uri(db_path), uri=True, check_same_thread=False)
    conn.execute("PRAGMA query_only = ON")
    return conn


def read_query(
    db_path: Path,
    sql: str,
    *,
    access: AccessRules = DEFAULT_ACCESS,
    max_rows: int,
    timeout_s: float,
    max_value_bytes: int = MAX_VALUE_BYTES,
) -> tuple[list[str], list[tuple[Any, ...]], bool]:
    """Run a validated SELECT. Returns (columns, rows, more_rows_available)."""
    with closing(open_readonly(db_path)) as conn, closing(sqlite3.connect(":memory:")) as scratch:
        conn.execute("BEGIN")  # one snapshot for the checks below and the query itself
        authorizer = _make_authorizer(access, _real_object_names(conn))
        allowed_roots = _allowed_root_pages(conn, access)
        _install_checked_printf(conn, scratch, max_value_bytes)
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max_value_bytes)
        conn.setlimit(sqlite3.SQLITE_LIMIT_LIKE_PATTERN_LENGTH, MAX_LIKE_PATTERN_BYTES)
        conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        deadline = time.monotonic() + timeout_s
        conn.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 1000)
        conn.set_authorizer(authorizer)
        try:
            _check_implicit_joins(sql, access)
            _check_compiled_program(conn, sql, allowed_roots)
            cur = conn.execute(sql)
            columns = [d[0] for d in (cur.description or [])]
            rows = cur.fetchmany(max_rows + 1)  # SQLite steps lazily; never materialises the rest
        except ValueError as exc:  # sqlite3 refuses embedded NUL characters itself
            raise GuardrailViolation(f"rejected by sqlite3: {exc}", layer="engine") from None
        except sqlite3.Warning as exc:  # "You can only execute one statement at a time."
            raise GuardrailViolation(f"rejected by sqlite3: {exc}", layer="engine") from None
        except sqlite3.DatabaseError as exc:
            msg = str(exc).lower()
            if "not authorized" in msg or "prohibited" in msg:
                raise GuardrailViolation(
                    "blocked by engine authorizer (non-allowlisted table, function or operation)",
                    layer="engine authorizer",
                ) from None
            if "interrupted" in msg:
                raise GuardrailViolation(
                    f"query exceeded the {timeout_s:g}s execution budget", layer="time budget"
                ) from None
            if "too big" in msg or "user-defined function raised" in msg:
                raise GuardrailViolation(
                    "query produced a value larger than the size limit", layer="size limit"
                ) from None
            if "readonly" in msg or "read-only" in msg:
                raise GuardrailViolation("write attempted on read-only connection", layer="engine") from None
            raise GuardrailViolation(f"SQLite rejected the query: {exc}", layer="engine") from None
    return columns, rows[:max_rows], len(rows) > max_rows


# ---------------------------------------------------------------------------
# Controlled write path
# ---------------------------------------------------------------------------


def get_incident(db_path: Path, incident_id: int) -> dict[str, Any] | None:
    with closing(open_readonly(db_path)) as conn:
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
