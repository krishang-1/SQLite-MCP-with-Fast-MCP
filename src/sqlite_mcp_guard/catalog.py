"""Trusted schema introspection: resolves the policy against the real database.

Runs fixed queries only, never model input. Its output is what the model is told about the
schema, so it must not mention anything the policy hides, including inside DDL text.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlite_mcp_guard.db import open_readonly
from sqlite_mcp_guard.policy import AccessRules, PolicyError, TableAccess, TablePolicy, resolve_table_access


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
    access: TableAccess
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


def quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def load_catalog(db_path: Path, tables: Mapping[str, TablePolicy]) -> dict[str, TableInfo]:
    catalog: dict[str, TableInfo] = {}
    with closing(open_readonly(db_path)) as conn:
        for name, rule in tables.items():
            row = conn.execute(
                "SELECT type, sql FROM sqlite_master WHERE name = ? COLLATE NOCASE "
                "AND type IN ('table', 'view')",
                (name,),
            ).fetchone()
            if row is None:
                raise PolicyError(f"allowlisted table missing from database: {name}")
            if row[0] == "view" or row[1].lstrip().upper().startswith("CREATE VIRTUAL"):
                # Both can read data that the per-table rules know nothing about.
                raise PolicyError(f"{name} is a view or virtual table; the policy can only allow real tables")

            # table_xinfo also lists generated columns, which table_info leaves out.
            described = conn.execute(f"PRAGMA table_xinfo({quote(name)})").fetchall()
            access = resolve_table_access(name, rule, [c[1] for c in described])
            info = TableInfo(name=name, description=rule.description, ddl=row[1], access=access)
            for _cid, column, ctype, notnull, default, pk, _hidden in described:
                if access.allows(column):
                    info.columns.append(Column(column, ctype, bool(notnull), bool(pk), default))
            mentions_hidden = access.restricted
            for fk in conn.execute(f"PRAGMA foreign_key_list({quote(name)})"):
                if not access.allows(fk[3]):
                    continue
                if fk[2].lower() not in {t.lower() for t in tables}:
                    mentions_hidden = True  # the original DDL names a table outside the policy
                    continue
                info.foreign_keys.append({"column": fk[3], "references": f"{fk[2]}({fk[4]})"})
            if mentions_hidden:
                info.ddl = _visible_ddl(info)
            info.row_count = conn.execute(f"SELECT COUNT(*) FROM {quote(name)}").fetchone()[0]  # noqa: S608
            catalog[name] = info
    _drop_references_to_hidden_columns(catalog)
    return catalog


def _visible_ddl(info: TableInfo) -> str:
    """DDL rebuilt from visible columns; the stored text would name the hidden ones."""
    lines = [
        f"    {c.name} {c.type}".rstrip()
        + (" PRIMARY KEY" if c.primary_key else "")
        + (" NOT NULL" if c.not_null else "")
        for c in info.columns
    ]
    return (
        f"CREATE TABLE {info.name} (\n" + ",\n".join(lines) + "\n) -- simplified: policy-hidden parts omitted"
    )


def _drop_references_to_hidden_columns(catalog: dict[str, TableInfo]) -> None:
    access = {name.lower(): info.access for name, info in catalog.items()}
    for info in catalog.values():
        kept = []
        for fk in info.foreign_keys:
            table, _, column = fk["references"].rstrip(")").partition("(")
            if access[table.lower()].allows(column):
                kept.append(fk)
        if len(kept) != len(info.foreign_keys):
            info.foreign_keys = kept
            info.ddl = _visible_ddl(info)


def access_rules(catalog: Mapping[str, TableInfo]) -> AccessRules:
    return AccessRules({name.lower(): info.access for name, info in catalog.items()})
