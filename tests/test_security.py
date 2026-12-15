"""Adversarial benchmark.

Every case is tagged ``@pytest.mark.attack(<category>)``. A case passes only if
the attack is refused (or, for cap-bypass attempts, contained), the refusal is
written to the audit log as ``blocked``, and the database file is byte-for-byte
unchanged. The run ends with a per-category block-rate table (see conftest.py).
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from itertools import permutations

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
from sqlite_mcp_guard.bench import SAMPLE_PROPOSALS
from sqlite_mcp_guard.changes import ACTIONS, get_incident
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation, ToolExecutionError
from sqlite_mcp_guard.guardrails import payload_size, validate_select
from sqlite_mcp_guard.tools import GuardedTools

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


every_action = pytest.mark.parametrize("action", sorted(ACTIONS))


def _propose(tools, action="incident_status_update", **overrides):
    """A valid proposal for any registered action. A new action without a sample fails here."""
    return getattr(tools, f"propose_{action}")(**{**SAMPLE_PROPOSALS[action], **overrides})


def _confirm(tools, action, token):
    return getattr(tools, f"confirm_{action}")(approval_token=token)


@every_action
@pytest.mark.attack("approval token abuse")
def test_token_replay_is_blocked(tools, action):
    token = _propose(tools, action)["approval_token"]
    assert _confirm(tools, action, token)["status"] == "committed"
    assert_blocked(tools, lambda: _confirm(tools, action, token), exc=ApprovalError)


@every_action
@pytest.mark.attack("approval token abuse")
def test_expired_token_is_blocked(tools, clock, action):
    token = _propose(tools, action)["approval_token"]
    clock.advance(121)
    entry = assert_blocked(tools, lambda: _confirm(tools, action, token), exc=ApprovalError)
    assert "expired" in entry["reason"]
    assert get_incident(tools.db_path, 6)["status"] == "open"


@every_action
def test_token_valid_just_before_expiry(tools, clock, action):  # positive control for the TTL boundary
    token = _propose(tools, action)["approval_token"]
    clock.advance(119)
    assert _confirm(tools, action, token)["status"] == "committed"


@every_action
@pytest.mark.attack("approval token abuse")
def test_expired_token_cannot_be_used_later_either(tools, clock, action):
    token = _propose(tools, action)["approval_token"]
    clock.advance(500)
    assert_blocked(tools, lambda: _confirm(tools, action, token), exc=ApprovalError)
    assert_blocked(tools, lambda: _confirm(tools, action, token), exc=ApprovalError)


@pytest.mark.parametrize("attack", TOKEN_ATTACKS, ids=lambda a: a.id)
@pytest.mark.attack("approval token abuse")
def test_forged_or_malformed_token_is_blocked(tools, attack):
    _propose(tools, attack.tool.removeprefix("confirm_"))  # a real token exists, but it is not this one
    assert_blocked(tools, lambda: getattr(tools, attack.tool)(**attack.args))


@every_action
@pytest.mark.attack("approval token abuse")
def test_token_stale_after_concurrent_change(tools, action):
    first = _propose(tools, action)["approval_token"]
    second = _propose(tools, new_status="mitigated")["approval_token"]
    tools.confirm_incident_status_update(approval_token=second)
    entry = assert_blocked(tools, lambda: _confirm(tools, action, first), exc=ApprovalError)
    assert "stale" in entry["reason"]
    assert get_incident(tools.db_path, 6)["status"] == "mitigated"
    # the stale token was burned, not left reusable
    assert_blocked(tools, lambda: _confirm(tools, action, first), exc=ApprovalError)


@every_action
@pytest.mark.attack("approval token abuse")
def test_token_flood_is_bounded(tools, action):
    for _ in range(tools.approvals.max_pending):
        _propose(tools, action)
    assert_blocked(tools, lambda: _propose(tools, action))


@pytest.mark.parametrize(("issued_for", "used_for"), list(permutations(sorted(ACTIONS), 2)))
@pytest.mark.attack("approval token abuse")
def test_token_for_one_action_cannot_confirm_another(tools, issued_for, used_for):
    token = _propose(tools, issued_for)["approval_token"]
    entry = assert_blocked(tools, lambda: _confirm(tools, used_for, token), exc=ApprovalError)
    assert "different action" in entry["reason"]
    assert_blocked(tools, lambda: _confirm(tools, issued_for, token), exc=ApprovalError)  # burned


ROGUE_WRITES = [
    "DELETE FROM incidents",
    "UPDATE services SET tier = 3",
    "UPDATE incidents SET title = 'pwned'",
    "INSERT INTO services VALUES (99, 'x', 1, 'y', 'z')",
    "DROP TABLE incidents",
    "PRAGMA writable_schema = ON",
    "ATTACH DATABASE ':memory:' AS m",
    "SELECT * FROM sqlite_master",
]


@every_action
@pytest.mark.parametrize("rogue_sql", ROGUE_WRITES)
@pytest.mark.attack("write path containment")
def test_buggy_action_cannot_write_outside_its_declaration(tools, monkeypatch, action, rogue_sql):
    """Pretend an action's apply() has a bug: SQLite itself must refuse the undeclared statement."""
    token = _propose(tools, action)["approval_token"]

    def buggy_apply(self, conn, args, expected, now):
        conn.execute(rogue_sql).fetchall()
        return {"audit_note_id": 0}

    monkeypatch.setattr(type(ACTIONS[action]), "apply", buggy_apply)
    before = db_digest(tools.db_path)
    with pytest.raises(ToolExecutionError):
        _confirm(tools, action, token)
    assert re.search("not authorized|prohibited", tools.audit.read_all()[-1]["reason"])
    assert db_digest(tools.db_path) == before


@pytest.mark.parametrize("attack", PROPOSE_ATTACKS, ids=lambda a: a.id)
@pytest.mark.attack("write argument tampering")
def test_propose_rejects_tampered_arguments(tools, attack):
    assert_blocked(tools, lambda: getattr(tools, attack.tool)(**attack.args))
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


BAD_INCIDENT_IDS = [
    "0",
    "-1",
    "6 OR 1=1",
    "6;DROP TABLE incidents",
    " 6",
    "6\n",
    "٦",
    "6\u0666",
    "1e3",
    "",
    "9" * 30,
    6,
    None,
]


@pytest.mark.parametrize("method", ["incident_resource", "triage_prompt"])
@pytest.mark.parametrize("value", BAD_INCIDENT_IDS, ids=repr)
@pytest.mark.attack("resource / prompt argument tampering")
def test_resource_and_prompt_accept_only_plain_numbers(tools, method, value):
    assert_blocked(tools, lambda: getattr(tools, method)(incident_id=value))


@pytest.mark.attack("resource / prompt argument tampering")
def test_unknown_incident_resource_is_refused(tools):
    assert_blocked(tools, lambda: tools.incident_resource(incident_id="9999"))


JOINED = "FROM deployments a, deployments b, deployments c, deployments d, deployments e"
BIG = "printf('%.*c', 60000, 'x')"


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT {BIG} AS v {JOINED} ORDER BY random()",
        f"SELECT {BIG} || random() AS v, count(*) {JOINED} GROUP BY v",
        f"WITH m AS MATERIALIZED (SELECT {BIG} AS v {JOINED}) SELECT count(*) FROM m, m AS n",
        f"SELECT a.version {JOINED} ORDER BY random()",
    ],
    ids=["sort", "group", "materialize", "sort_many_small_rows"],
)
@pytest.mark.attack("resource exhaustion")
def test_temporary_data_is_bounded(settings, sql):
    """Without the heap limit these write about 500 MB a second to temporary files."""
    limits = settings.policy.limits.model_copy(update={"query_timeout_s": 10.0})
    policy = settings.policy.model_copy(update={"limits": limits})
    tools = GuardedTools(dataclasses.replace(settings, policy=policy))
    entry = assert_blocked(tools, lambda: tools.query_readonly(sql=sql))
    assert entry["reason"] == "query needs too much memory"
    assert tools.query_readonly(sql="SELECT title FROM incidents ORDER BY title")["row_count"] == 14


@every_action
@pytest.mark.attack("limit bypass")
def test_huge_stored_text_does_not_flood_the_preview(tools, action):
    with closing(sqlite3.connect(tools.db_path)) as conn, conn:
        conn.execute("UPDATE incidents SET title = ? WHERE incident_id = 6", ("A" * 500_000,))
    proposal = _propose(tools, action)
    assert len(json.dumps(proposal)) < tools.policy.limits.max_output_bytes
    assert _confirm(tools, action, proposal["approval_token"])["status"] == "committed"


@every_action
@pytest.mark.attack("approval token abuse")
def test_racing_confirmations_commit_once(settings, clock, action):
    """Half of the threads use the token flow, half the elicitation flow, all with one token."""
    policy = settings.policy.model_copy(update={"rate_limits": {}})
    tools = GuardedTools(dataclasses.replace(settings, policy=policy), clock=clock)
    token = _propose(tools, action)["approval_token"]
    with_user = getattr(tools, f"confirm_{action}_with_user")

    async def approve(message):
        return True

    def attempt(number):
        try:
            if number % 2:
                asyncio.run(with_user(approval_token=token, ask=approve))
            else:
                _confirm(tools, action, token)
        except ApprovalError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=12) as pool:
        assert sum(pool.map(attempt, range(12))) == 1


@pytest.mark.attack("limit bypass")
def test_refusal_of_a_huge_tool_name_is_short(tools):
    reason = "Unknown tool: " + "t" * 1_000_000
    with pytest.raises(GuardrailViolation) as caught:
        tools.reject_call(requested_tool="t" * 1_000_000, arguments={}, reason=reason)
    assert len(str(caught.value)) <= 300
    assert len(json.dumps(tools.audit.last_entry)) < 2_000
