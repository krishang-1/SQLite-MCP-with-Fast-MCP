"""Property-based tests for the validator, the engine layer and the output shaper.

The default profile is deterministic and takes a few seconds. For a deeper random run:

    set HYPOTHESIS_PROFILE=deep
    .venv\\Scripts\\python -m pytest tests/test_fuzz.py
"""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import closing

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.attack_corpus import SQL_ATTACKS
from sqlite_mcp_guard.db import read_query
from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.guardrails import payload_size, shape_result, validate_select
from sqlite_mcp_guard.policy import AccessRules, TableAccess
from sqlite_mcp_guard.seed import seed_database

from .conftest import db_digest

_COMMON = {
    "deadline": None,
    "database": None,
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
}
settings.register_profile("fast", max_examples=200, derandomize=True, **_COMMON)
settings.register_profile("deep", max_examples=5_000, **_COMMON)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "fast"))


# ------------------------------------------------- (a) mutated attacks stay blocked

# Quoted strings and identifiers are single tokens, so mutations never change what they mean.
_TOKEN = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"|\[[^\]]*\]|--[^\n]*|/\*.*?\*/|\w+|\s+|.", re.DOTALL)
_GAPS = st.sampled_from([" ", "  ", "\n", "\t", "\r\n", "/**/", "/* ok */ ", " -- note\n", "\f"])
_QUOTES = st.sampled_from(["{}", '"{}"', "`{}`", "[{}]"])
_IDENTIFIERS = re.compile(
    r"sqlite_\w+|pragma_\w+|incidents|services|users|dbstat|load_extension|randomblob|zeroblob"
)

ATTACK_SQL = [a.args["sql"] for a in SQL_ATTACKS if len(a.args["sql"]) < 1000]


@st.composite
def mutated_attack(draw) -> str:
    out = []
    for part in _TOKEN.findall(draw(st.sampled_from(ATTACK_SQL))):
        if part.isspace():
            part = draw(_GAPS)
        elif part.isascii() and part.isidentifier():
            if _IDENTIFIERS.fullmatch(part):
                part = draw(_QUOTES).format(part)
            part = draw(st.sampled_from([str, str.upper, str.lower, str.swapcase]))(part)
        out.append(part)
        if part in "(),;" and draw(st.booleans()):
            out.append(draw(_GAPS))
    sql = "".join(out)
    if draw(st.integers(0, 4)) == 0:
        sql = f"({sql})"
    return (
        draw(st.sampled_from(["", " ", "\n", "/* hi */"]))
        + sql
        + draw(st.sampled_from(["", ";", " ;", ";;", "; -- x"]))
    )


@pytest.fixture(scope="module")
def seeded(tmp_path_factory):
    path = tmp_path_factory.mktemp("fuzz") / "incidents.db"
    seed_database(path)
    return path


@pytest.mark.attack("fuzzing")
@given(sql=mutated_attack())
def test_mutated_attacks_stay_blocked(seeded, sql):
    before = db_digest(seeded)
    with pytest.raises(GuardrailViolation):
        read_query(seeded, validate_select(sql).sql, max_rows=5, timeout_s=0.02)
    assert db_digest(seeded) == before


# -------------------------------------- (b) accepted SQL cannot observe hidden data

ACCESS = AccessRules(
    {
        **AccessRules.unrestricted(ALLOWED_TABLES).tables,
        "services": TableAccess(
            visible=frozenset({"service_id", "name", "tier", "owner_team"}), hidden=frozenset({"repo_url"})
        ),
    }
)
_HIDDEN = ["secrets", "hidden_view", "sqlite_master", "sqlite_schema", "dbstat", "pragma_table_list"]
_TABLES = st.sampled_from([*ALLOWED_TABLES, *_HIDDEN, "a", "b"])
_EXPRS = st.sampled_from(
    [
        "1",
        "count(*)",
        "*",
        "'x'",
        "rowid",
        "max(1)",
        "count(*) OVER ()",
        "name",
        "sql",
        "v",
        "repo_url",
        "services.repo_url",
        "tier",
    ]
)


def _select(inner: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    source = st.one_of(_TABLES, _TABLES.map(lambda t: f'"{t.upper()}"'), _TABLES.map("main.{}".format))
    source = st.one_of(source, inner.map("({})".format))
    joins = st.sampled_from([" NATURAL JOIN ", " JOIN ", " LEFT JOIN "])
    using = st.sampled_from(["", " USING (repo_url)", " USING (v)", " USING (service_id)"])
    guess = st.just("(SELECT 'a' AS repo_url, 'a0' AS v)")
    joined = st.builds("{}{}{}{}".format, source, joins, st.one_of(source, guess), using)
    where = st.one_of(
        st.just(""),
        inner.map(" WHERE EXISTS ({})".format),
        inner.map(" WHERE 1 IN ({})".format),
        _TABLES.map(" WHERE 1 IN {}".format),
        inner.map(" ORDER BY ({})".format),
    )
    expr = st.one_of(_EXPRS, inner.map("({})".format))
    plain = st.builds(
        lambda es, fs, w: f"SELECT {', '.join(es)} FROM {', '.join(fs)}{w}",
        st.lists(expr, min_size=1, max_size=2),
        st.lists(st.one_of(source, joined), min_size=1, max_size=2),
        where,
    )
    with_cte = st.builds("WITH {} AS ({}) {}".format, _TABLES, inner, plain)
    compound = st.builds("{} {} {}".format, plain, st.sampled_from(["UNION", "UNION ALL", "EXCEPT"]), plain)
    return st.one_of(plain, with_cte, compound)


GENERATED_SQL = st.recursive(st.just("SELECT 1"), _select, max_leaves=6)


@pytest.fixture(scope="module")
def twin_databases(tmp_path_factory):
    """Two databases with identical visible data and different hidden tables and columns."""
    base = tmp_path_factory.mktemp("twins")
    paths = []
    for name, hidden_rows in (("a", 3), ("b", 700)):
        path = base / f"{name}.db"
        seed_database(path)
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("CREATE TABLE secrets (v TEXT, name TEXT, sql TEXT)")
            service_names = [row[0] for row in conn.execute("SELECT name FROM services")]
            conn.execute("CREATE VIEW hidden_view AS SELECT v FROM secrets")
            conn.executemany(
                "INSERT INTO secrets VALUES (?, ?, ?)",
                [(f"{name}{i}", service_names[i % 8], name) for i in range(hidden_rows)],
            )
            for i in range(hidden_rows // 100):
                conn.execute(f"CREATE TABLE only_in_b_{i} (x)")
            conn.execute("UPDATE services SET repo_url = ?", (name,))  # hidden by the policy below
        paths.append(path)
    return paths


@pytest.mark.attack("fuzzing")
@given(sql=GENERATED_SQL)
def test_accepted_sql_cannot_observe_hidden_data(twin_databases, sql):
    """Non-interference: if hidden data changed any result, the query read something hidden."""
    try:
        validated = validate_select(sql, access=ACCESS).sql
    except GuardrailViolation:
        return
    _assert_same_on_both(twin_databases, validated)


@pytest.mark.attack("fuzzing")
@given(sql=GENERATED_SQL)
def test_engine_layer_alone_hides_data(twin_databases, sql):
    """The same property with the AST validator switched off."""
    _assert_same_on_both(twin_databases, sql)


# Joins that compare columns without naming them in an expression. The general generator rarely
# builds one that matches rows on both sides, so they get their own.
JOIN_SQL = st.builds(
    "SELECT {} FROM {} {} {}{}".format,
    st.sampled_from(["count(*)", "1", "services.name", "tier", "count(*), max(tier)"]),
    st.sampled_from(["services", "SERVICES", '"services"']),
    st.sampled_from(["NATURAL JOIN", "natural/**/left join", "JOIN", "LEFT JOIN", "CROSS JOIN"]),
    st.sampled_from(
        ["secrets", "hidden_view", "(SELECT 'a' AS repo_url)", "(SELECT 'b' AS repo_url)", "deployments"]
    ),
    st.sampled_from(
        ["", " USING (repo_url)", " USING (name)", " USING (service_id)", " using/**/(REPO_URL)"]
    ),
)


@pytest.mark.attack("fuzzing")
@given(sql=JOIN_SQL)
def test_implicit_joins_cannot_observe_hidden_data(twin_databases, sql):
    """Engine layer alone, then the validator alone (its accepted SQL run without rules)."""
    _assert_same_on_both(twin_databases, sql)
    try:
        validate_select(sql, access=ACCESS)
    except GuardrailViolation:
        return
    unprotected = []
    for path in twin_databases:
        with closing(sqlite3.connect(path)) as conn:
            try:
                unprotected.append(conn.execute(sql).fetchall())
            except sqlite3.Error as exc:
                unprotected.append(str(exc))
    assert unprotected[0] == unprotected[1]


def _assert_same_on_both(paths, sql):
    outcomes = []
    for path in paths:
        before = db_digest(path)
        try:
            outcomes.append(read_query(path, sql, access=ACCESS, max_rows=50, timeout_s=0.2))
        except GuardrailViolation as exc:
            outcomes.append("timeout" if "budget" in str(exc) else "refused")
        assert db_digest(path) == before
    if "timeout" not in outcomes:
        assert outcomes[0] == outcomes[1]


# ------------------------------------------------------- (c) output caps always hold

_CELLS = st.one_of(
    st.none(), st.integers(-(2**63), 2**63 - 1), st.floats(), st.text(), st.binary(max_size=50)
)
_BIG_CELLS = st.one_of(
    _CELLS,
    st.builds(
        lambda c, n: c * n, st.sampled_from(["x", "é", "\U0001f600", '"', "\x01"]), st.integers(0, 5000)
    ),
)


@st.composite
def result_sets(draw):
    width = draw(st.integers(1, 12))
    columns = draw(st.lists(st.one_of(st.text(), st.just("c" * 4000)), min_size=width, max_size=width))
    rows = draw(st.lists(st.tuples(*[_BIG_CELLS] * width), max_size=50))
    return columns, rows


@pytest.mark.attack("fuzzing")
@given(data=result_sets(), more=st.booleans())
def test_output_never_exceeds_the_caps(data, more):
    columns, rows = data
    result = shape_result(
        columns, rows, limit=50, more_rows_available=more, max_bytes=8192, max_cell_chars=1000
    )
    assert payload_size(result) <= 8192
    assert len(result["rows"]) == result["row_count"] <= 50
    assert result["truncated"] or len(result["rows"]) == len(rows)
