"""Layer 1 of read-path defence: static SQL validation on the sqlglot AST.

The validator is deliberately allowlist-shaped: the root must be a plain
SELECT (or a UNION/INTERSECT/EXCEPT of SELECTs), every table reference must
be an allowlisted domain table or a CTE defined in the same query, and no
node anywhere in the tree may be a DDL/DML/admin statement. Anything sqlglot
cannot parse is refused rather than passed through.

This layer is not trusted on its own; ``db.py`` adds an engine-level
authorizer and a read-only connection so that a parser blind spot cannot
become a write or a schema leak.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.errors import GuardrailViolation

# sqlglot warns (to stderr) when it falls back to exp.Command; we refuse those
# anyway, so keep the noise out of the MCP host's logs.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

ALLOWED_TABLE_SET = frozenset(ALLOWED_TABLES)
_SEMICOLON: tuple[type, ...] = tuple(t for t in (getattr(exp, "Semicolon", None),) if t is not None)

_ALLOWED_ROOTS: tuple[type[exp.Expression], ...] = (
    exp.Select,
    exp.Union,
    exp.Intersect,
    exp.Except,
)


def _exp_types(*names: str) -> tuple[type[exp.Expression], ...]:
    """Resolve sqlglot node classes by name, skipping ones a version lacks."""
    return tuple(getattr(exp, n) for n in names if hasattr(exp, n))


FORBIDDEN_NODES = _exp_types(
    "Insert", "Update", "Delete", "Merge",
    "Create", "Drop", "Alter", "AlterColumn", "RenameTable", "TruncateTable",
    "Pragma", "Attach", "Detach", "Command", "Transaction", "Commit", "Rollback",
    "Set", "Use", "Copy", "LoadData", "Analyze", "Into",
)

# Functions that can exhaust memory, touch the filesystem or load code.
# (load_extension is also disabled at the connection level by default.)
DENIED_FUNCTIONS = frozenset(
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


@dataclass(frozen=True)
class ValidatedQuery:
    sql: str
    tables: frozenset[str]


def _function_name(node: exp.Func) -> str:
    if isinstance(node, exp.Anonymous):
        return str(node.name).lower()
    return node.sql_name().lower()


def validate_select(sql: Any, *, max_chars: int = 4000) -> ValidatedQuery:
    """Return the query if it is a single read-only SELECT over allowlisted tables."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardrailViolation("empty query")
    if len(sql) > max_chars:
        raise GuardrailViolation(f"query longer than {max_chars} characters")
    if "\x00" in sql:
        raise GuardrailViolation("NUL byte in query")

    try:
        parsed = sqlglot.parse(sql, read="sqlite")
        # A trailing "; -- comment" parses as a bare Semicolon node; it is not a statement.
        statements = [s for s in parsed if s is not None and not isinstance(s, _SEMICOLON)]
    except (ParseError, sqlglot.errors.TokenError) as exc:
        raise GuardrailViolation(f"query could not be parsed as SQLite SQL ({type(exc).__name__})") from None

    if not statements:
        raise GuardrailViolation("empty query")
    if len(statements) > 1:
        raise GuardrailViolation(f"multi-statement input rejected ({len(statements)} statements)")

    root = statements[0]
    if not isinstance(root, _ALLOWED_ROOTS):
        raise GuardrailViolation(f"only SELECT queries are allowed (got {type(root).__name__.upper()})")

    for node in root.walk():
        node = node[0] if isinstance(node, tuple) else node  # sqlglot < 22 yields tuples
        if isinstance(node, FORBIDDEN_NODES):
            raise GuardrailViolation(f"forbidden operation inside query: {type(node).__name__.upper()}")
        if isinstance(node, exp.Func) and _function_name(node) in DENIED_FUNCTIONS:
            raise GuardrailViolation(f"function not allowed: {_function_name(node)}()")

    cte_names = {cte.alias_or_name.lower() for cte in root.find_all(exp.CTE)}
    referenced: set[str] = set()
    for table in root.find_all(exp.Table):
        if not isinstance(table.this, exp.Identifier):
            # e.g. FROM pragma_table_info('x') / json_each(...) table-valued functions
            raise GuardrailViolation("table-valued functions are not allowed in FROM")
        if table.args.get("db") is not None or table.args.get("catalog") is not None:
            raise GuardrailViolation("schema-qualified table names are not allowed")
        name = table.name.lower()
        if name in cte_names:
            continue
        if name not in ALLOWED_TABLE_SET:
            raise GuardrailViolation(f"table not in allowlist: {table.name}")
        referenced.add(name)

    return ValidatedQuery(sql=sql, tables=frozenset(referenced))


# ---------------------------------------------------------------------------
# Output shaping: keep tool results small enough not to flood the context.
# ---------------------------------------------------------------------------

def _clip(value: Any, max_cell_chars: int) -> tuple[Any, bool]:
    if isinstance(value, bytes):
        return f"<blob {len(value)} bytes>", True
    if isinstance(value, str) and len(value) > max_cell_chars:
        return value[:max_cell_chars] + f"... [{len(value) - max_cell_chars} chars clipped]", True
    return value, False


def payload_size(body: dict[str, Any]) -> int:
    return len(json.dumps(body, default=str, ensure_ascii=False).encode("utf-8"))


def shape_result(
    columns: list[str],
    rows: list[tuple[Any, ...]],
    *,
    limit: int,
    more_rows_available: bool,
    max_bytes: int,
    max_cell_chars: int,
) -> dict[str, Any]:
    """Build the tool payload, dropping trailing rows until it fits ``max_bytes``."""
    clean_rows: list[list[Any]] = []
    clipped = False
    for row in rows:
        out = []
        for value in row:
            v, was_clipped = _clip(value, max_cell_chars)
            clipped |= was_clipped
            out.append(v)
        clean_rows.append(out)

    reasons: list[str] = []
    if more_rows_available:
        reasons.append(f"row cap: only the first {limit} rows were returned")
    if clipped:
        reasons.append(f"cell cap: long values clipped to {max_cell_chars} chars")

    def payload() -> dict[str, Any]:
        return {
            "columns": columns,
            "rows": clean_rows,
            "row_count": len(clean_rows),
            "limit_applied": limit,
            "truncated": bool(reasons),
            "truncation_reason": "; ".join(reasons) or None,
        }

    if payload_size(payload()) > max_bytes:
        reasons.append(f"byte cap: trailing rows dropped to stay under {max_bytes} bytes")
        while clean_rows and payload_size(payload()) > max_bytes:
            clean_rows.pop()
    return payload()
