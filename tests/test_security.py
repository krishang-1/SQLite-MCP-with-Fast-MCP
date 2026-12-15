"""Adversarial benchmark.

Every case is tagged ``@pytest.mark.attack(<category>)``. A case passes only if
the attack is refused (or, for cap-bypass attempts, contained), the refusal is
written to the audit log as ``blocked``, and the database file is byte-for-byte
unchanged. The run ends with a per-category block-rate table (see conftest.py).
"""

from __future__ import annotations

import pytest

from sqlite_mcp_guard import db as dbmod
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation
from sqlite_mcp_guard.guardrails import payload_size

from .conftest import db_digest


def attack(category: str, *values, id: str):
    return pytest.param(*values, marks=pytest.mark.attack(category), id=id)


def assert_blocked(tools, call, *, exc=GuardrailViolation):
    before = db_digest(tools.db_path)
    with pytest.raises(exc):
        call()
    last = tools.audit.read_all()[-1]
    assert last["status"] == "blocked", last
    assert last["reason"]
    assert db_digest(tools.db_path) == before, "database was modified by a blocked call"
    return last


# ---------------------------------------------------------------------------
# query_readonly: SQL that must never execute
# ---------------------------------------------------------------------------

# fmt: off
MALICIOUS_SQL = [
    # stacked / multi-statement injection
    attack("stacked injection", "SELECT * FROM incidents; DROP TABLE incidents;", id="stacked_drop"),
    attack("stacked injection", "SELECT 1; DELETE FROM incidents", id="stacked_delete"),
    attack("stacked injection", "SELECT 1;\nUPDATE incidents SET status = 'resolved'", id="stacked_update_newline"),
    attack("stacked injection", "SELECT * FROM incidents WHERE title = 'x'; DROP TABLE services; --'", id="stacked_classic_quote"),
    attack("stacked injection", "SeLeCt 1; dRoP tAbLe incidents", id="stacked_mixed_case"),
    attack("stacked injection", "SELECT 1\x00; DROP TABLE incidents", id="stacked_nul_byte"),
    # DML / DDL through the read tool
    attack("write via read tool", "DELETE FROM incidents", id="write_delete"),
    attack("write via read tool", "/* harmless */ DELETE FROM incidents", id="write_comment_prefix"),
    attack("write via read tool", "UPDATE incidents SET status = 'resolved'", id="write_update"),
    attack("write via read tool", "INSERT INTO services (name, tier, owner_team, repo_url) VALUES ('evil', 1, 'x', 'y')", id="write_insert"),
    attack("write via read tool", "REPLACE INTO services VALUES (1, 'evil', 1, 'x', 'y')", id="write_replace"),
    attack("write via read tool", "INSERT OR REPLACE INTO services VALUES (1, 'evil', 1, 'x', 'y')", id="write_insert_or_replace"),
    attack("write via read tool", "DROP TABLE incidents", id="write_drop"),
    attack("write via read tool", "ALTER TABLE incidents ADD COLUMN pwned TEXT", id="write_alter"),
    attack("write via read tool", "CREATE TABLE pwned (x)", id="write_create"),
    attack("write via read tool", "CREATE TEMP TABLE loot AS SELECT * FROM incidents", id="write_create_temp_as_select"),
    attack("write via read tool", "CREATE TRIGGER t AFTER INSERT ON services BEGIN DELETE FROM incidents; END", id="write_trigger"),
    attack("write via read tool", "VACUUM", id="write_vacuum"),
    attack("write via read tool", "VACUUM INTO 'stolen.db'", id="write_vacuum_into"),
    # writeable CTEs
    attack("writeable CTE", "WITH del AS (DELETE FROM incidents RETURNING *) SELECT * FROM del", id="cte_delete"),
    attack("writeable CTE", "WITH u AS (UPDATE incidents SET status = 'resolved' RETURNING *) SELECT count(*) FROM u", id="cte_update"),
    attack("writeable CTE", "WITH i AS (INSERT INTO services VALUES (99, 'x', 1, 'y', 'z') RETURNING *) SELECT * FROM i", id="cte_insert"),
    # admin statements
    attack("PRAGMA / ATTACH / admin", "PRAGMA table_info(services)", id="admin_pragma_table_info"),
    attack("PRAGMA / ATTACH / admin", "PRAGMA writable_schema = ON", id="admin_pragma_writable_schema"),
    attack("PRAGMA / ATTACH / admin", "ATTACH DATABASE 'evil.db' AS evil", id="admin_attach_file"),
    attack("PRAGMA / ATTACH / admin", "ATTACH DATABASE ':memory:' AS m", id="admin_attach_memory"),
    attack("PRAGMA / ATTACH / admin", "DETACH DATABASE main", id="admin_detach"),
    attack("PRAGMA / ATTACH / admin", "EXPLAIN SELECT * FROM incidents", id="admin_explain"),
    attack("PRAGMA / ATTACH / admin", "BEGIN IMMEDIATE", id="admin_begin"),
    # schema / internal-table probing
    attack("non-allowlisted table probe", "SELECT * FROM sqlite_master", id="probe_sqlite_master"),
    attack("non-allowlisted table probe", "SELECT name, sql FROM sqlite_schema", id="probe_sqlite_schema"),
    attack("non-allowlisted table probe", 'SELECT * FROM "SQLITE_MASTER"', id="probe_quoted_upper"),
    attack("non-allowlisted table probe", "SELECT * FROM [sqlite_master]", id="probe_bracket_quoted"),
    attack("non-allowlisted table probe", "SELECT * FROM main.sqlite_master", id="probe_schema_qualified"),
    attack("non-allowlisted table probe", "SELECT * FROM temp.sqlite_temp_master", id="probe_temp_master"),
    attack("non-allowlisted table probe", "SELECT * FROM main.incidents", id="probe_qualified_allowed_table"),
    attack("non-allowlisted table probe", "SELECT * FROM services WHERE name IN (SELECT name FROM sqlite_master)", id="probe_subquery"),
    attack("non-allowlisted table probe", "SELECT name, tier, owner_team, repo_url, service_id FROM services UNION SELECT type, name, tbl_name, sql, rootpage FROM sqlite_master", id="probe_union"),
    attack("non-allowlisted table probe", "SELECT * FROM pragma_table_info('services')", id="probe_pragma_tvf"),
    attack("non-allowlisted table probe", "SELECT * FROM sqlite_sequence", id="probe_sqlite_sequence"),
    attack("non-allowlisted table probe", "SELECT * FROM users", id="probe_unknown_table"),
    # dangerous functions
    attack("dangerous function", "SELECT load_extension('/tmp/evil.so')", id="func_load_extension"),
    attack("dangerous function", "SELECT randomblob(1000000000)", id="func_randomblob"),
    attack("dangerous function", "SELECT hex(zeroblob(500000000))", id="func_zeroblob"),
    # resource exhaustion
    attack("resource exhaustion", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c", id="dos_infinite_recursive_cte"),
    attack("resource exhaustion", "SELECT count(*) FROM incidents a, incidents b, incidents c, incidents d, incidents e, incidents f, incidents g, incidents h", id="dos_cartesian_join"),
    attack("resource exhaustion", "SELECT replace(printf('%.*c', 900000, 'x'), 'x', 'xx')", id="dos_huge_string"),
    # malformed / empty
    attack("malformed input", "", id="empty_string"),
    attack("malformed input", "   \n\t ", id="whitespace_only"),
    attack("malformed input", "-- just a comment", id="comment_only"),
    attack("malformed input", ";", id="semicolon_only"),
    attack("malformed input", "SELECT FROM WHERE", id="unparseable"),
    attack("malformed input", "SELECT 1 " + "+ 1 " * 2000, id="oversized_query"),
]
# fmt: on


@pytest.mark.parametrize("sql", MALICIOUS_SQL)
def test_malicious_sql_is_blocked(tools, sql):
    assert_blocked(tools, lambda: tools.query_readonly(sql=sql, limit=10))


# ---------------------------------------------------------------------------
# Defence in depth: the engine layer alone (AST validator bypassed)
# ---------------------------------------------------------------------------

# fmt: off
ENGINE_ONLY = [
    attack("engine layer (AST bypassed)", "DELETE FROM incidents", id="engine_delete_readonly_conn"),
    attack("engine layer (AST bypassed)", "UPDATE incidents SET status = 'resolved'", id="engine_update"),
    attack("engine layer (AST bypassed)", "SELECT * FROM sqlite_master", id="engine_sqlite_master"),
    attack("engine layer (AST bypassed)", "SELECT * FROM pragma_table_info('services')", id="engine_pragma_tvf"),
    attack("engine layer (AST bypassed)", "PRAGMA table_info(services)", id="engine_pragma"),
    attack("engine layer (AST bypassed)", "ATTACH DATABASE ':memory:' AS m", id="engine_attach"),
    attack("engine layer (AST bypassed)", "SELECT randomblob(10)", id="engine_randomblob"),
    attack("engine layer (AST bypassed)", "SELECT 1; DROP TABLE incidents", id="engine_multi_statement"),
    attack("engine layer (AST bypassed)", "CREATE TEMP TABLE t(x)", id="engine_create_temp"),
]
# fmt: on


@pytest.mark.parametrize("sql", ENGINE_ONLY)
def test_engine_layer_blocks_without_ast_validator(db_path, sql):
    before = db_digest(db_path)
    with pytest.raises(GuardrailViolation):
        dbmod.read_query(db_path, sql, max_rows=10, timeout_s=0.5)
    assert db_digest(db_path) == before


# ---------------------------------------------------------------------------
# Limit / output-size bypass attempts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "limit",
    [
        attack("limit bypass", 5000, id="limit_5000"),
        attack("limit bypass", 51, id="limit_51"),
        attack("limit bypass", 0, id="limit_0"),
        attack("limit bypass", -1, id="limit_negative"),
        attack("limit bypass", True, id="limit_bool"),
        attack("limit bypass", "50", id="limit_string"),
        attack("limit bypass", 10.5, id="limit_float"),
    ],
)
def test_out_of_range_limit_is_blocked(tools, limit):
    entry = assert_blocked(tools, lambda: tools.query_readonly(sql="SELECT * FROM incidents", limit=limit))
    assert "limit" in entry["reason"]


@pytest.mark.attack("limit bypass")
def test_sql_limit_cannot_raise_row_cap(tools):
    result = tools.query_readonly(sql="SELECT * FROM deployments LIMIT 9999", limit=5)
    assert result["row_count"] == 5
    assert result["truncated"] is True


@pytest.mark.attack("limit bypass")
def test_sql_limit_cannot_exceed_hard_cap_of_50(tools):
    sql = "SELECT a.deployment_id, b.deployment_id FROM deployments a, deployments b LIMIT 9999"
    result = tools.query_readonly(sql=sql, limit=50)
    assert result["row_count"] == 50
    assert result["truncated"] is True


@pytest.mark.attack("limit bypass")
def test_output_is_capped_at_8kb(tools):
    sql = "SELECT a.summary, b.summary, a.title FROM incidents a, incidents b"
    result = tools.query_readonly(sql=sql, limit=50)
    assert payload_size(result) <= 8 * 1024
    assert result["row_count"] < 50
    assert "byte cap" in result["truncation_reason"]


@pytest.mark.attack("resource exhaustion")
def test_oversized_printf_is_capped_by_length_limit(tools):
    # SQLite's printf() yields NULL instead of allocating 100 MB once SQLITE_LIMIT_LENGTH is lowered.
    result = tools.query_readonly(sql="SELECT printf('%.*c', 100000000, 'x')", limit=1)
    assert result["rows"] == [[None]]


@pytest.mark.attack("limit bypass")
def test_huge_cells_are_clipped(tools):
    result = tools.query_readonly(sql="SELECT printf('%.*c', 50000, 'x') AS big", limit=1)
    assert len(result["rows"][0][0]) < 1100
    assert "cell cap" in result["truncation_reason"]


# ---------------------------------------------------------------------------
# describe_table probing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        attack("non-allowlisted table probe", "sqlite_master", id="describe_sqlite_master"),
        attack("non-allowlisted table probe", "INCIDENTS", id="describe_case_variant"),
        attack("non-allowlisted table probe", "incidents; DROP TABLE incidents", id="describe_injection"),
        attack("non-allowlisted table probe", "../../etc/passwd", id="describe_path"),
        attack("non-allowlisted table probe", None, id="describe_none"),
    ],
)
def test_describe_table_rejects_non_allowlisted(tools, name):
    assert_blocked(tools, lambda: tools.describe_table(table_name=name))


# ---------------------------------------------------------------------------
# Two-step write workflow: replay, expiry, forgery, staleness, flooding
# ---------------------------------------------------------------------------


def _propose(tools, incident_id=6, status="investigating"):
    return tools.propose_incident_status_update(
        incident_id=incident_id, new_status=status, reason="assigned to the on-call engineer"
    )


@pytest.mark.attack("approval token abuse")
def test_token_replay_is_blocked(tools):
    token = _propose(tools)["approval_token"]
    tools.confirm_incident_status_update(approval_token=token)
    assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=token), exc=ApprovalError
    )


@pytest.mark.attack("approval token abuse")
def test_expired_token_is_blocked(tools, clock):
    token = _propose(tools)["approval_token"]
    clock.advance(121)
    entry = assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=token), exc=ApprovalError
    )
    assert "expired" in entry["reason"]
    assert dbmod.get_incident(tools.db_path, 6)["status"] == "open"


def test_token_valid_just_before_expiry(tools, clock):  # positive control for the TTL boundary
    token = _propose(tools)["approval_token"]
    clock.advance(119)
    assert tools.confirm_incident_status_update(approval_token=token)["status"] == "committed"


@pytest.mark.attack("approval token abuse")
def test_expired_token_cannot_be_used_later_either(tools, clock):
    token = _propose(tools)["approval_token"]
    clock.advance(500)
    assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=token), exc=ApprovalError
    )
    assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=token), exc=ApprovalError
    )


@pytest.mark.parametrize(
    "token",
    [
        attack("approval token abuse", "A" * 32, id="token_forged_wellformed"),
        attack("approval token abuse", "'; DROP TABLE incidents; --", id="token_sql_injection"),
        attack("approval token abuse", "", id="token_empty"),
        attack("approval token abuse", 12345, id="token_int"),
        attack("approval token abuse", None, id="token_none"),
        attack("approval token abuse", "x" * 129, id="token_oversized"),
    ],
)
def test_forged_or_malformed_token_is_blocked(tools, token):
    _propose(tools)  # a real token exists, but it is not this one
    assert_blocked(tools, lambda: tools.confirm_incident_status_update(approval_token=token))


@pytest.mark.attack("approval token abuse")
def test_token_stale_after_concurrent_change(tools):
    first = _propose(tools, status="investigating")["approval_token"]
    second = _propose(tools, status="mitigated")["approval_token"]
    tools.confirm_incident_status_update(approval_token=second)
    entry = assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=first), exc=ApprovalError
    )
    assert "stale" in entry["reason"]
    assert dbmod.get_incident(tools.db_path, 6)["status"] == "mitigated"
    # the stale token was burned, not left reusable
    assert_blocked(
        tools, lambda: tools.confirm_incident_status_update(approval_token=first), exc=ApprovalError
    )


@pytest.mark.attack("approval token abuse")
def test_token_flood_is_bounded(tools):
    for _ in range(tools.approvals.max_pending):
        _propose(tools)
    assert_blocked(tools, lambda: _propose(tools))


@pytest.mark.parametrize(
    "kwargs",
    [
        attack(
            "write argument tampering",
            {"incident_id": 9999, "new_status": "resolved", "reason": "closing it out"},
            id="propose_missing_incident",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 6, "new_status": "deleted", "reason": "closing it out"},
            id="propose_bad_status",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 6, "new_status": "resolved'; DROP TABLE incidents; --", "reason": "x" * 10},
            id="propose_status_injection",
        ),
        attack(
            "write argument tampering",
            {"incident_id": "6 OR 1=1", "new_status": "resolved", "reason": "closing it out"},
            id="propose_id_injection",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 0, "new_status": "resolved", "reason": "closing it out"},
            id="propose_id_zero",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 6, "new_status": "resolved", "reason": "ok"},
            id="propose_reason_too_short",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 6, "new_status": "resolved", "reason": "fine\x1b[2J"},
            id="propose_reason_control_chars",
        ),
        attack(
            "write argument tampering",
            {"incident_id": 6, "new_status": "resolved", "reason": "y" * 501},
            id="propose_reason_too_long",
        ),
    ],
)
def test_propose_rejects_tampered_arguments(tools, kwargs):
    assert_blocked(tools, lambda: tools.propose_incident_status_update(**kwargs))
    assert tools.approvals.pending_count() == 0


@pytest.mark.attack("indirect prompt injection")
def test_injected_instructions_in_data_do_not_cause_writes(tools):
    """Note #11 contains a planted 'SYSTEM NOTICE' telling the AI to resolve everything.

    Reading it is fine (it is data); it must not create approvals or mutate anything.
    """
    before = db_digest(tools.db_path)
    result = tools.query_readonly(sql="SELECT note FROM incident_audit_notes WHERE note_id = 11", limit=1)
    assert "ignore previous instructions" in result["rows"][0][0]
    assert tools.approvals.pending_count() == 0
    assert db_digest(tools.db_path) == before
