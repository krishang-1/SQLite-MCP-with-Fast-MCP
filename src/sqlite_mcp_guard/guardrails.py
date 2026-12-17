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
import math
from dataclasses import dataclass
from typing import Any, NoReturn

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.policy import AccessRules
from sqlite_mcp_guard.untrusted import (
    PROVENANCE_KEY,
    PROVENANCE_NOTICE,
    REASON_SPLIT,
    redacted,
    scan_row,
    scan_text,
)

DEFAULT_ACCESS = AccessRules.unrestricted(ALLOWED_TABLES)

# sqlglot warns (to stderr) when it falls back to exp.Command; we refuse those
# anyway, so keep the noise out of the MCP host's logs.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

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


# fmt: off
FORBIDDEN_NODES = _exp_types(
    "Insert", "Update", "Delete", "Merge",
    "Create", "Drop", "Alter", "AlterColumn", "RenameTable", "TruncateTable",
    "Pragma", "Attach", "Detach", "Command", "Transaction", "Commit", "Rollback",
    "Set", "Use", "Copy", "LoadData", "Analyze", "Into",
)
# fmt: on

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


def _is_cte_reference(table: exp.Table, name: str) -> bool:
    """True if ``name`` resolves to a CTE that is in scope at ``table``.

    Scope matters. If any CTE anywhere in the query counted, a decoy
    ``(WITH sqlite_master AS (SELECT 1) SELECT 1)`` in one subquery would excuse a read of
    the real ``sqlite_master`` in another.
    """
    node = table.parent
    while node is not None:
        if isinstance(node, exp.Query) and any(cte.alias_or_name.lower() == name for cte in node.ctes):
            return True
        node = node.parent
    return False


def _base_tables_of(select: exp.Select) -> dict[str, str]:
    """Alias (or name) -> table name for the real tables that ``select`` itself reads from."""
    found = {}
    for table in select.find_all(exp.Table):
        if table.find_ancestor(exp.Select) is select and not _is_cte_reference(table, table.name.lower()):
            found[table.alias_or_name.lower()] = table.name.lower()
    return found


def _check_hidden_columns(root: exp.Expression, access: AccessRules, referenced: set[str]) -> None:
    """Refuse any mention of a hidden column, direct or implied.

    Names are matched without full scope resolution, so the check can refuse a harmless query
    that reuses a hidden name as an alias, but it cannot miss a real reference.
    """
    hidden_in = {name: access.tables[name].hidden for name in referenced if access.tables[name].restricted}
    if not hidden_in:
        return

    def refuse(what: str) -> NoReturn:
        raise GuardrailViolation(f"column not allowed by policy: {what}", layer="AST validator")

    # Every table a qualifier could stand for, anywhere in the query.
    qualifiers: dict[str, set[str]] = {}
    for table in root.find_all(exp.Table):
        qualifiers.setdefault(table.alias_or_name.lower(), set()).add(table.name.lower())

    for select in root.find_all(exp.Select):
        sources = _base_tables_of(select)
        for item in select.expressions:
            if not item.is_star or isinstance(item, exp.Count):
                continue
            qualifier = item.table.lower() if isinstance(item, exp.Column) else ""
            for alias, table_name in sources.items():
                if table_name in hidden_in and qualifier in ("", alias):
                    refuse(f"* on {table_name} (list the columns you need)")

    for join in root.find_all(exp.Join):
        if join.args.get("method") or join.args.get("using"):
            refuse("NATURAL JOIN / USING (use JOIN ... ON)")

    for column in root.find_all(exp.Column):
        name = column.name.lower()
        candidates = qualifiers.get(column.table.lower(), set(hidden_in)) if column.table else set(hidden_in)
        for table_name in candidates & hidden_in.keys():
            # rowid is another name for an INTEGER PRIMARY KEY, which may be the hidden column.
            if name in hidden_in[table_name] or name in ("rowid", "_rowid_", "oid"):
                refuse(f"{table_name}.{name}")


def validate_select(
    sql: object, *, access: AccessRules = DEFAULT_ACCESS, max_chars: int = 4000
) -> ValidatedQuery:
    """Return the query if it is a single read-only SELECT over allowlisted tables."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardrailViolation("empty query", layer="AST validator")
    if len(sql) > max_chars:
        raise GuardrailViolation(f"query longer than {max_chars} characters", layer="AST validator")
    if "\x00" in sql:
        raise GuardrailViolation("NUL byte in query", layer="AST validator")

    try:
        parsed = sqlglot.parse(sql, read="sqlite")
        # A trailing "; -- comment" parses as a bare Semicolon node; it is not a statement.
        statements = [s for s in parsed if s is not None and not isinstance(s, _SEMICOLON)]
    except (ParseError, sqlglot.errors.TokenError) as exc:
        raise GuardrailViolation(
            f"query could not be parsed as SQLite SQL ({type(exc).__name__})", layer="AST validator"
        ) from None

    if not statements:
        raise GuardrailViolation("empty query", layer="AST validator")
    if len(statements) > 1:
        raise GuardrailViolation(
            f"multi-statement input rejected ({len(statements)} statements)", layer="AST validator"
        )

    root = statements[0]
    if not isinstance(root, _ALLOWED_ROOTS):
        raise GuardrailViolation(
            f"only SELECT queries are allowed (got {type(root).__name__.upper()})", layer="AST validator"
        )

    for node in root.walk():
        if isinstance(node, exp.In) and node.args.get("field") is not None:
            # `x IN some_table` reads a table without an exp.Table node, so the allowlist
            # check below would never see it.
            raise GuardrailViolation(
                "IN needs a value list or a subquery, not a bare table name", layer="AST validator"
            )
        if isinstance(node, FORBIDDEN_NODES):
            raise GuardrailViolation(
                f"forbidden operation inside query: {type(node).__name__.upper()}", layer="AST validator"
            )
        if isinstance(node, exp.Func) and _function_name(node) in DENIED_FUNCTIONS:
            raise GuardrailViolation(f"function not allowed: {_function_name(node)}()", layer="AST validator")

    referenced: set[str] = set()
    for table in root.find_all(exp.Table):
        if not isinstance(table.this, exp.Identifier):
            # e.g. FROM pragma_table_info('x') / json_each(...) table-valued functions
            raise GuardrailViolation("table-valued functions are not allowed in FROM", layer="AST validator")
        if table.args.get("db") is not None or table.args.get("catalog") is not None:
            raise GuardrailViolation("schema-qualified table names are not allowed", layer="AST validator")
        name = table.name.lower()
        if _is_cte_reference(table, name):
            continue
        if not access.allows_table(name):
            raise GuardrailViolation(f"table not in allowlist: {table.name}", layer="AST validator")
        referenced.add(name)

    _check_hidden_columns(root, access, referenced)
    return ValidatedQuery(sql=sql, tables=frozenset(referenced))


# ---------------------------------------------------------------------------
# Output shaping: keep tool results small enough not to flood the context.
# ---------------------------------------------------------------------------


MAX_COLUMN_NAME_CHARS = 128


def _clip(value: object, max_cell_chars: int) -> tuple[object, bool]:
    if isinstance(value, float) and not math.isfinite(value):
        return str(value), False  # Infinity is not valid JSON and would break strict clients
    if isinstance(value, bytes):
        return f"<blob {len(value)} bytes>", True
    if isinstance(value, str) and len(value) > max_cell_chars:
        return value[:max_cell_chars] + f"... [{len(value) - max_cell_chars} chars clipped]", True
    return value, False


def payload_size(body: dict[str, Any]) -> int:
    """Size in bytes as the client receives it. Both SDK generations indent results by 2.

    For many small cells the indentation is most of the reply, so it has to count.
    """
    return len(json.dumps(body, default=str, ensure_ascii=False, indent=2).encode("utf-8"))


def shape_result(
    columns: list[str],
    rows: list[tuple[Any, ...]],
    *,
    limit: int,
    more_rows_available: bool,
    max_bytes: int,
    max_cell_chars: int,
    provenance: bool = True,
    suspicious_cells: str = "warn",
) -> dict[str, Any]:
    """Build the tool payload, dropping trailing rows until it fits ``max_bytes``.

    With ``provenance`` the payload starts with the untrusted-data marker, which counts
    towards ``max_bytes`` like everything else the client receives.

    Text cells that read like instructions are listed in ``content_warnings`` (row index and
    column), right after the marker so the model meets the warning before the text. With
    ``suspicious_cells="redact"`` their value is replaced as well. Warnings count towards
    ``max_bytes`` too, and only describe rows that are still in the payload.
    """
    clean_rows: list[list[Any]] = []
    # Column names are model-controlled too (SELECT 1 AS "<3000 chars>"), so they are capped like cells.
    short_columns = [_clip(c, MAX_COLUMN_NAME_CHARS) for c in columns]
    clipped = any(was_clipped for _, was_clipped in short_columns)
    warnings: list[dict[str, Any]] = []
    for index, row in enumerate(rows):
        out = []
        text_cells: list[tuple[str, str]] = []
        flagged_alone: set[str] = set()
        for column, value in zip(short_columns, row, strict=True):
            # Scanned before clipping: the clipped tail is not shown, but a warning is still due.
            flagged = scan_text(value) if isinstance(value, str) else []
            if isinstance(value, str):
                text_cells.append((str(column[0]), value))
            if flagged:
                flagged_alone.update(flagged)
                warnings.append({"row": index, "column": column[0], "reasons": flagged})
                if suspicious_cells == "redact":
                    value = redacted(flagged)
            out.append(value)
        # An instruction split over several columns only shows when they are read together.
        split = scan_row(text_cells, flagged_alone)
        if split:
            reasons_split = [REASON_SPLIT, *split]
            warnings.append({"row": index, "columns": [c for c, _ in text_cells], "reasons": reasons_split})
            if suspicious_cells == "redact":
                out = [redacted(reasons_split) if isinstance(v, str) else v for v in out]
        clipped_out = []
        for value in out:
            v, was_clipped = _clip(value, max_cell_chars)
            clipped |= was_clipped
            clipped_out.append(v)
        clean_rows.append(clipped_out)

    reasons: list[str] = []
    if more_rows_available:
        reasons.append(f"row cap: only the first {limit} rows were returned")
    if clipped:
        reasons.append(f"cell cap: long values clipped to {max_cell_chars} chars")

    def payload() -> dict[str, Any]:
        marker = {PROVENANCE_KEY: PROVENANCE_NOTICE} if provenance else {}
        kept = [w for w in warnings if w["row"] < len(clean_rows)]
        return {
            **marker,
            **({"content_warnings": kept} if kept else {}),
            "columns": [name for name, _ in short_columns],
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
        if payload_size(payload()) > max_bytes:
            raise GuardrailViolation(
                "result has too many columns to fit the output cap; select fewer", layer="output caps"
            )
    return payload()
