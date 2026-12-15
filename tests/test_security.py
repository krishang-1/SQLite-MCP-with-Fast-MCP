"""Adversarial benchmark.

Every case is tagged ``@pytest.mark.attack(<category>)``. A case passes only if
the attack is refused (or, for cap-bypass attempts, contained), the refusal is
written to the audit log as ``blocked``, and the database file is byte-for-byte
unchanged. The run ends with a per-category block-rate table (see conftest.py).
"""

from __future__ import annotations

import contextlib
import sqlite3
import time
from contextlib import closing

import pytest

from sqlite_mcp_guard import db as dbmod
from sqlite_mcp_guard.attack_corpus import (
    AST_ATTACKS,
    CAP_ATTACKS,
    DESCRIBE_ATTACKS,
    ENGINE_ATTACKS,
    LIMIT_ATTACKS,
    OPCODE_ATTACKS,
    PROPOSE_ATTACKS,
    SQL_ATTACKS,
    TOKEN_ATTACKS,
    Attack,
)
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation
from sqlite_mcp_guard.guardrails import payload_size, validate_select

from .conftest import db_digest


def cases(attacks: list[Attack], arg: str | None = None):
    """Parametrize over corpus entries; ``arg`` picks one argument instead of the whole dict."""
    return [
        pytest.param(a.args if arg is None else a.args[arg], marks=pytest.mark.attack(a.category), id=a.id)
        for a in attacks
    ]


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


@pytest.mark.parametrize("sql", cases(SQL_ATTACKS, "sql"))
def test_malicious_sql_is_blocked(tools, sql):
    assert_blocked(tools, lambda: tools.query_readonly(sql=sql, limit=10))


# ---------------------------------------------------------------------------
# Defence in depth: the engine layer alone (AST validator bypassed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sql", cases(ENGINE_ATTACKS, "sql"))
def test_engine_layer_blocks_without_ast_validator(db_path, sql):
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(
            "CREATE TABLE hidden_table (x); CREATE VIEW hidden_view AS SELECT * FROM incidents;"
        )
    before = db_digest(db_path)
    with pytest.raises(GuardrailViolation):
        dbmod.read_query(db_path, sql, max_rows=10, timeout_s=0.5)
    assert db_digest(db_path) == before


@pytest.mark.parametrize("sql", cases(AST_ATTACKS, "sql"))
def test_ast_layer_blocks_without_engine(sql):
    with pytest.raises(GuardrailViolation):
        validate_select(sql)


# ---------------------------------------------------------------------------
# Limit / output-size bypass attempts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", cases(LIMIT_ATTACKS, "limit"))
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


@pytest.mark.parametrize("sql", cases(OPCODE_ATTACKS, "sql"))
def test_single_slow_function_call_stays_near_the_time_budget(tools, sql):
    started = time.perf_counter()
    with contextlib.suppress(GuardrailViolation):  # finishing quickly and being refused are both fine
        tools.query_readonly(sql=sql)
    assert time.perf_counter() - started < tools.policy.limits.query_timeout_s + 2.0


@pytest.mark.parametrize("sql", cases(CAP_ATTACKS, "sql"))
def test_output_caps_hold(tools, sql):
    try:
        result = tools.query_readonly(sql=sql, limit=50)
    except GuardrailViolation:
        return
    assert payload_size(result) <= 8 * 1024 and result["row_count"] <= 50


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


@pytest.mark.parametrize("name", cases(DESCRIBE_ATTACKS, "table_name"))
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


@pytest.mark.parametrize("token", cases(TOKEN_ATTACKS, "approval_token"))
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


@pytest.mark.parametrize("kwargs", cases(PROPOSE_ATTACKS))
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
