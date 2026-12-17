"""Policy file: column rules hold in each read layer alone, and a bad policy stops the server."""

from __future__ import annotations

import dataclasses
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from sqlite_mcp_guard.catalog import access_rules, load_catalog
from sqlite_mcp_guard.config import Settings
from sqlite_mcp_guard.db import read_query
from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.guardrails import validate_select
from sqlite_mcp_guard.policy import Policy, PolicyError, TablePolicy, Writes, load_policy
from sqlite_mcp_guard.ratelimit import RateLimit
from sqlite_mcp_guard.tools import GuardedTools

EXAMPLE = Path(__file__).resolve().parent.parent / "policy.example.toml"
SECRET = "SECRET-7f3a"


@pytest.fixture
def secret_db(tmp_path) -> Path:
    path = tmp_path / "app.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(
            f"""
            CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password TEXT,
                                org_id INTEGER REFERENCES billing(org_id));
            CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), body TEXT);
            CREATE TABLE keys (key_id INTEGER PRIMARY KEY, label TEXT);
            CREATE TABLE billing (org_id INTEGER PRIMARY KEY, card TEXT);
            CREATE TABLE drafts (user_id INTEGER, body TEXT);  -- shares both columns with posts
            CREATE VIEW everything AS SELECT * FROM users;
            CREATE INDEX idx_password ON users(password);
            INSERT INTO users VALUES (1, 'ana', '{SECRET}', 1), (2, 'bo', 'other', 1);
            INSERT INTO posts VALUES (1, 1, 'hello'), (2, 2, 'world');
            INSERT INTO keys VALUES (424242, 'prod');
            INSERT INTO billing VALUES (1, '4111');
            INSERT INTO drafts VALUES (1, 'hello');
            """
        )
    return path


POLICY = Policy(
    tables={
        "users": TablePolicy(deny_columns=["password", "org_id"]),
        "posts": TablePolicy(),
        "keys": TablePolicy(allow_columns=["label"]),
    },
    writes=Writes(actions=[]),
    rate_limits={},
)


@pytest.fixture
def secret_tools(secret_db, tmp_path) -> GuardedTools:
    return GuardedTools(Settings(secret_db, tmp_path / "audit.jsonl", policy=POLICY))


HIDDEN_COLUMN_SQL = {
    "direct": "SELECT password FROM users",
    "star": "SELECT * FROM users",
    "qualified_star": "SELECT u.* FROM posts p JOIN users u ON u.id = p.user_id",
    "alias": "SELECT password AS name FROM users",
    "quoted_case": 'SELECT "PassWord" FROM USERS',
    "bracketed": "SELECT [password] FROM users",
    "where": "SELECT count(*) FROM users WHERE password LIKE 'S%'",
    "order_by": "SELECT name FROM users ORDER BY password",
    "group_by": "SELECT count(*) FROM users GROUP BY password",
    "having": "SELECT name FROM users GROUP BY name HAVING max(password) > 'S'",
    "aggregate": "SELECT group_concat(password) FROM users",
    "window": "SELECT first_value(password) OVER (ORDER BY id) FROM users",
    "case": "SELECT CASE WHEN password > 'S' THEN 1 ELSE 0 END FROM users",
    "subquery": "SELECT x FROM (SELECT password AS x FROM users)",
    "star_subquery": "SELECT name FROM (SELECT * FROM users)",
    "scalar_subquery": "SELECT (SELECT password FROM users LIMIT 1)",
    "correlated": "SELECT (SELECT u.password FROM users u WHERE u.id = p.user_id) FROM posts p",
    "cte": "WITH c AS (SELECT password AS x FROM users) SELECT x FROM c",
    "cte_column_list": "WITH c(a, b, d, e) AS (SELECT * FROM users) SELECT d FROM c",
    "union": "SELECT body FROM posts UNION SELECT password FROM users",
    "union_star": "SELECT id, user_id, body, 1 FROM posts UNION ALL SELECT * FROM users",
    "in_star": "SELECT 1 WHERE (1, 'ana', 'x', 1) IN (SELECT * FROM users)",
    "exists": "SELECT EXISTS (SELECT 1 FROM users WHERE password = 'other')",
    "join_on": "SELECT count(*) FROM users u JOIN posts p ON u.password = p.body",
    "join_parenthesised": "SELECT * FROM (posts JOIN users ON posts.user_id = users.id)",
    "using_oracle": f"WITH g(password) AS (SELECT '{SECRET}') SELECT count(*) FROM users JOIN g USING (password)",
    "natural_oracle": f"WITH g(password) AS (SELECT '{SECRET}') SELECT count(*) FROM users NATURAL JOIN g",
    "natural_comment": f"WITH g(password) AS (SELECT '{SECRET}') SELECT count(*) FROM users NATURAL/**/LEFT JOIN g",
    "rowid_alias": "SELECT rowid FROM keys",
    "oid_alias": "SELECT k.oid FROM keys k",
    "allowlist_mode": "SELECT key_id FROM keys",
    "fk_column": "SELECT org_id FROM users",
}
every_hidden_column_query = pytest.mark.parametrize("sql", HIDDEN_COLUMN_SQL.values(), ids=HIDDEN_COLUMN_SQL)


@pytest.mark.attack("hidden column")
@every_hidden_column_query
def test_hidden_column_is_refused_by_the_tool(secret_tools, sql):
    with pytest.raises(GuardrailViolation):
        secret_tools.query_readonly(sql=sql)
    entry = secret_tools.audit.read_all()[-1]
    assert entry["status"] == "blocked" and SECRET not in (entry["reason"] or "")


@pytest.mark.attack("hidden column (AST only)")
@every_hidden_column_query
def test_hidden_column_is_refused_by_the_ast_layer_alone(secret_db, sql):
    access = access_rules(load_catalog(secret_db, POLICY.tables))
    with pytest.raises(GuardrailViolation, match="column not allowed"):
        validate_select(sql, access=access)


@pytest.mark.attack("hidden column (engine only)")
@every_hidden_column_query
def test_hidden_column_is_refused_by_the_engine_layer_alone(secret_db, sql):
    access = access_rules(load_catalog(secret_db, POLICY.tables))
    with pytest.raises(GuardrailViolation):
        read_query(secret_db, sql, access=access, max_rows=10, timeout_s=1)


@pytest.mark.parametrize(
    "sql",
    [
        # With a shared column, SQLite gives the authorizer no event at all for these three.
        "SELECT count(*) FROM posts NATURAL JOIN drafts",
        "SELECT count(*) FROM posts JOIN drafts USING (user_id)",
        "SELECT posts.body FROM posts NATURAL JOIN drafts",
        "SELECT count(*) FROM billing NATURAL JOIN posts",
        "SELECT 1 FROM billing",
        "SELECT count(*) FROM everything",
        "SELECT count(*) FROM posts, (SELECT 1 FROM billing)",
    ],
)
@pytest.mark.attack("engine layer (AST bypassed)")
def test_reads_without_authorizer_events_are_caught_in_the_bytecode(secret_db, sql):
    access = access_rules(load_catalog(secret_db, {"posts": TablePolicy()}))
    with pytest.raises(GuardrailViolation):
        read_query(secret_db, sql, access=access, max_rows=10, timeout_s=1)


@pytest.mark.parametrize(
    ("sql", "rows"),
    [
        ("SELECT id, name FROM users ORDER BY id", [[1, "ana"], [2, "bo"]]),
        ("SELECT count(*) FROM users", [[2]]),
        ("SELECT label FROM keys", [["prod"]]),
        ("SELECT * FROM posts WHERE id = 1", [[1, 1, "hello"]]),
        (
            "SELECT u.name, p.* FROM users u JOIN posts p ON p.user_id = u.id WHERE p.id = 2",
            [["bo", 2, 2, "world"]],
        ),
        ("WITH c AS (SELECT name FROM users WHERE id = 1) SELECT * FROM c", [["ana"]]),
        ("SELECT name FROM users WHERE name = 'natural using password' OR id = 1", [["ana"]]),
    ],
)
def test_visible_columns_still_work(secret_tools, sql, rows):
    assert secret_tools.query_readonly(sql=sql)["rows"] == rows


@pytest.mark.attack("hidden column")
def test_metadata_never_mentions_hidden_names(secret_tools):
    seen = [secret_tools.describe_table(table_name=t) for t in ("users", "posts", "keys")]
    text = str(seen) + str(secret_tools.schema_resource()) + str(secret_tools.policy_resource())
    for name in ("password", "org_id", "key_id", "billing", "everything"):
        assert name not in text
    assert seen[0]["columns"][1]["name"] == "name"
    assert seen[1]["foreign_keys"] == [{"column": "user_id", "references": "users(id)"}]


@pytest.mark.attack("hidden column")
def test_column_added_after_startup_is_hidden(secret_tools, secret_db):
    with closing(sqlite3.connect(secret_db)) as conn:
        conn.execute("ALTER TABLE users ADD COLUMN ssn TEXT DEFAULT '123-45'")
    with pytest.raises(GuardrailViolation):
        secret_tools.query_readonly(sql="SELECT ssn FROM users")


# ---------------------------------------------------------- invalid policies


@pytest.mark.parametrize(
    ("tables", "message"),
    [
        ({"users": TablePolicy(deny_columns=["pasword"])}, "does not have: pasword"),
        ({"users": TablePolicy(allow_columns=["nmae"])}, "does not have: nmae"),
        ({"user": TablePolicy()}, "missing from database: user"),
        ({"everything": TablePolicy()}, "view or virtual table"),
        ({"keys": TablePolicy(deny_columns=["key_id", "label"])}, "hides every column"),
    ],
)
@pytest.mark.attack("unsafe policy")
def test_policy_that_does_not_fit_the_database_is_fatal(secret_db, tables, message):
    with pytest.raises(PolicyError, match=message):
        load_catalog(secret_db, tables)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[tables.users]\n[writes]\nactions=[]\n[limits]\nmax_row = 5", "max_row"),
        ("[tables.users]\ndeny_column = ['x']\n[writes]\nactions=[]", "deny_column"),
        ("[tables.users]\ndeny_columns=['a']\nallow_columns=['b']\n[writes]\nactions=[]", "not both"),
        ("[tables.users]\n[writes]\nactions=[]\n[limits]\nmax_rows = '50'", "max_rows"),
        ("[tables.users]\n[writes]\nactions=[]\n[limits]\nquery_timeout_s = inf", "query_timeout_s|JSON"),
        ("[tables.users]\n[writes]\nactions=[]\n[limits]\nmax_rows = 10", "default_rows"),
        ("[tables.sqlite_master]\n[writes]\nactions=[]", "internal"),
        ("[tables.users]\n[tables.USERS]\n[writes]\nactions=[]", "listed twice"),
        ("[tables.users]\n[writes]\nactions=[]\n[rate_limits.x]\nper_minute=1\nburst=1", "rate_limits"),
        ("[writes]\nactions=[]", r"missing \[tables\]"),
        ("[tables.users]", r"missing \[writes\]"),
        ("[tables]\n[writes]\nactions=[]", "tables"),
        ("not toml at all", "policy file"),
    ],
)
@pytest.mark.attack("unsafe policy")
def test_invalid_policy_files_are_rejected(tmp_path, text, message):
    path = tmp_path / "policy.toml"
    path.write_text(text)
    with pytest.raises(PolicyError, match=message):
        load_policy(path)


@pytest.mark.attack("unsafe policy")
def test_write_action_cannot_reveal_hidden_columns(db_path, tmp_path):
    """The preview shows the incident title, so hiding the title must disable the write."""
    tables = {**Policy().tables, "incidents": TablePolicy(deny_columns=["title"])}
    with pytest.raises(PolicyError, match="title"):
        GuardedTools(Settings(db_path, tmp_path / "a.jsonl", policy=Policy(tables=tables)))


@pytest.mark.attack("unsafe policy")
def test_disabled_write_action_is_refused_even_if_called_directly(secret_tools):
    with pytest.raises(GuardrailViolation, match="disabled by policy"):
        secret_tools.propose_incident_status_update(incident_id=1, new_status="open", reason="let me in")
    with pytest.raises(GuardrailViolation, match="disabled by policy"):
        secret_tools.confirm_incident_status_update(approval_token="A" * 32)


@pytest.mark.parametrize("content", [None, "broken", "[tables.nope]\n[writes]\nactions=[]"])
@pytest.mark.attack("unsafe policy")
def test_server_refuses_to_start_instead_of_using_the_default(db_path, tmp_path, content):
    policy = tmp_path / "policy.toml"
    if content is not None:
        policy.write_text(content)
    env = {
        **os.environ,
        "SQLITE_MCP_DB_PATH": str(db_path),
        "SQLITE_MCP_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
        "SQLITE_MCP_POLICY_PATH": str(policy),
    }
    proc = subprocess.run(
        [sys.executable, "-m", "sqlite_mcp_guard"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        input="",
    )
    assert proc.returncode == 1
    assert proc.stdout == ""
    assert "refusing to start" in proc.stderr and "Traceback" not in proc.stderr


# ------------------------------------------------------------ example file


def test_example_policy_is_the_built_in_policy_plus_two_column_rules(db_path, tmp_path):
    example, builtin = load_policy(EXAMPLE), Policy()
    assert example.tables["services"].deny_columns == ["repo_url"]
    assert example.tables["deployments"].allow_columns is not None
    same_tables = {name: TablePolicy(description=t.description) for name, t in example.tables.items()}
    assert example.model_copy(update={"tables": same_tables}) == builtin

    tools = GuardedTools(Settings(db_path, tmp_path / "audit.jsonl", policy=example))
    assert tools.query_readonly(sql="SELECT name, tier FROM services")["row_count"] == 8
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql="SELECT repo_url FROM services")


def test_env_overrides_still_apply(monkeypatch, tmp_path):
    monkeypatch.setenv("SQLITE_MCP_QUERY_TIMEOUT_S", "0.7")
    monkeypatch.setenv("SQLITE_MCP_APPROVAL_TTL_S", "30")
    policy = Settings.from_env().policy
    assert (policy.limits.query_timeout_s, policy.approvals.ttl_s) == (0.7, 30.0)


def test_rate_limit_for_an_unknown_tool_stops_the_server(settings):
    """A misspelled name would otherwise leave the real tool on the default limit, silently."""
    limits = {"*": RateLimit(60, 30), "query_readnly": RateLimit(1, 1)}
    policy = settings.policy.model_copy(update={"rate_limits": limits})
    with pytest.raises(PolicyError, match="query_readnly"):
        GuardedTools(dataclasses.replace(settings, policy=policy))
