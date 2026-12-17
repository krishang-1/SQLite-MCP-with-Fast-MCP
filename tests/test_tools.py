"""Functional behaviour: legitimate reads, resources, two-step writes, audit log, seeding."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard import db as dbmod
from sqlite_mcp_guard.changes import get_incident
from sqlite_mcp_guard.errors import GuardrailViolation, ToolExecutionError
from sqlite_mcp_guard.seed import seed_database
from sqlite_mcp_guard.untrusted import PROVENANCE_NOTICE

from .conftest import db_digest

# ------------------------------------------------------------------ catalog


def test_list_tables_returns_only_allowlist(tools):
    result = tools.list_tables()
    names = [t["table"] for t in result["tables"]]
    assert names == list(ALLOWED_TABLES)
    assert not any(n.startswith("sqlite_") for n in names)
    assert sum(t["row_count"] for t in result["tables"]) >= 40


def test_describe_table_reports_columns_and_constraints(tools):
    info = tools.describe_table(table_name="incidents")
    cols = {c["name"]: c for c in info["columns"]}
    assert set(cols) == {
        "incident_id",
        "service_id",
        "deployment_id",
        "severity",
        "status",
        "title",
        "summary",
        "created_at",
        "resolved_at",
    }
    assert cols["incident_id"]["primary_key"] is True
    assert cols["title"]["not_null"] is True
    assert {"column": "service_id", "references": "services(service_id)"} in info["foreign_keys"]
    assert "CHECK" in info["ddl"]


# --------------------------------------------------------------------- reads


def test_join_query_with_order_by(tools):
    sql = """
        SELECT s.name, i.severity, i.title
          FROM incidents i JOIN services s ON s.service_id = i.service_id
         WHERE s.tier = 1
         ORDER BY i.created_at DESC
    """
    result = tools.query_readonly(sql=sql, limit=50)
    assert result["columns"] == ["name", "severity", "title"]
    assert result["row_count"] > 0
    assert result["truncated"] is False
    assert {r[0] for r in result["rows"]} <= {"payments-api", "checkout-web", "auth-service"}


def test_rollback_linked_incidents_query(tools):
    sql = """
        SELECT i.incident_id, s.name, d.version
          FROM incidents i
          JOIN deployments d ON d.deployment_id = i.deployment_id
          JOIN services s ON s.service_id = i.service_id
         WHERE d.status = 'rolled_back'
         ORDER BY i.incident_id
    """
    rows = tools.query_readonly(sql=sql)["rows"]
    assert rows == [[1, "payments-api", "v4.13.0"], [4, "search-indexer", "v1.32.0"]]


def test_read_only_cte_union_and_aggregates_are_allowed(tools):
    cte = tools.query_readonly(
        sql="WITH open_inc AS (SELECT * FROM incidents WHERE status != 'resolved') SELECT count(*) FROM open_inc"
    )
    assert cte["rows"][0][0] > 0
    union = tools.query_readonly(sql="SELECT name FROM services WHERE tier = 1 UNION SELECT 'x'")
    assert union["row_count"] == 4
    bounded = tools.query_readonly(
        sql="WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 5) SELECT x FROM c"
    )
    assert [r[0] for r in bounded["rows"]] == [1, 2, 3, 4, 5]


def test_trailing_semicolon_and_comments_are_fine(tools):
    assert tools.query_readonly(sql="SELECT count(*) FROM services; -- done")["rows"] == [[8]]


def test_cte_scoping_accepts_every_legitimate_reference(tools):
    for sql in (
        "WITH a AS (SELECT 1 AS x), b AS (SELECT x FROM a) SELECT x FROM b",  # sibling CTE
        "WITH a AS (SELECT 1 AS x) SELECT (SELECT x FROM a)",  # used in a nested subquery
        "WITH a AS (SELECT 1 AS x) SELECT x FROM a UNION SELECT x FROM a",  # both branches
        "SELECT x FROM (WITH a AS (SELECT 1 AS x) SELECT x FROM a)",  # WITH inside a subquery
        "WITH incidents AS (SELECT 1 AS x) SELECT x FROM incidents",  # shadows an allowed table
    ):
        assert tools.query_readonly(sql=sql)["rows"] == [[1]], sql


def test_text_functions_still_behave_like_sqlite(tools):
    sql = "SELECT printf('%05.2f|%s|%d', 3.14159, 'x', 7), format('%s', 'y'), replace('aXa', 'X', '-'), 'abc' LIKE 'a%'"
    assert tools.query_readonly(sql=sql)["rows"] == [["03.14|x|7", "y", "a-a", 1]]


def test_non_finite_floats_stay_valid_json(tools):
    result = tools.query_readonly(sql="SELECT 1e999, -1e999")
    assert json.loads(json.dumps(result, allow_nan=False))["rows"] == [["inf", "-inf"]]


def test_default_limit_is_25(tools):
    result = tools.query_readonly(sql="SELECT * FROM deployments")
    assert result["row_count"] == 20
    result = tools.query_readonly(sql="SELECT a.deployment_id FROM deployments a, deployments b")
    assert result["row_count"] == 25 and result["truncated"] is True


# ----------------------------------------------------------------- resources


def test_schema_resource_only_exposes_allowlisted_ddl(tools):
    text = tools.schema_resource()["text"]
    for table in ALLOWED_TABLES:
        assert f"CREATE TABLE {table}" in text
    assert "sqlite_" not in text.replace("Internal SQLite tables", "")


def test_policy_resource_explains_caps_and_workflow(tools):
    text = tools.policy_resource()["text"]
    for needle in ("50", "8192", "120", "propose_incident_status_update", "confirm_incident_status_update"):
        assert needle in text


# -------------------------------------------------------------- two-step write


def test_two_step_write_happy_path(tools):
    before = db_digest(tools.db_path)
    proposal = tools.propose_incident_status_update(
        incident_id=6, new_status="resolved", reason="WH-07 counts reconciled after resync"
    )
    assert proposal["status"] == "pending_user_approval"
    assert proposal["diff"] == {"field": "incidents.status", "old": "open", "new": "resolved"}
    assert proposal["expires_in_seconds"] == 120
    assert "explicit confirmation" in proposal["instructions_for_assistant"]
    assert db_digest(tools.db_path) == before, "propose must not write"

    committed = tools.confirm_incident_status_update(approval_token=proposal["approval_token"])
    assert committed["status"] == "committed"

    with closing(sqlite3.connect(tools.db_path)) as conn:
        status, resolved_at = conn.execute(
            "SELECT status, resolved_at FROM incidents WHERE incident_id = 6"
        ).fetchone()
        note = conn.execute(
            "SELECT author, note FROM incident_audit_notes WHERE note_id = ?", (committed["audit_note_id"],)
        ).fetchone()
    assert status == "resolved" and resolved_at is not None
    assert note[0] == "mcp-assistant (user-approved)"
    assert "open -> resolved" in note[1] and "WH-07 counts reconciled" in note[1]


def test_reopening_clears_resolved_at(tools):
    token = tools.propose_incident_status_update(
        incident_id=1, new_status="investigating", reason="customer reports recurrence"
    )["approval_token"]
    tools.confirm_incident_status_update(approval_token=token)
    with closing(sqlite3.connect(tools.db_path)) as conn:
        assert conn.execute("SELECT status, resolved_at FROM incidents WHERE incident_id = 1").fetchone() == (
            "investigating",
            None,
        )


def test_note_happy_path(tools):
    before = db_digest(tools.db_path)
    text = "Recount finished: 112 SKUs corrected.\nResync at 02:00 UTC \u2014 no oversell."
    proposal = tools.propose_incident_note(incident_id=6, note=text)
    assert proposal["diff"] == {"field": "incident_audit_notes", "old": None, "new": text}
    assert "confirm_incident_note" in proposal["instructions_for_assistant"]
    assert db_digest(tools.db_path) == before, "propose must not write"

    committed = tools.confirm_incident_note(approval_token=proposal["approval_token"])
    assert tools.audit.read_all()[-1]["mutation"] == "incident_audit_notes +1 for incidents[6]"
    sql = f"SELECT incident_id, author, note FROM incident_audit_notes WHERE note_id = {committed['audit_note_id']}"
    assert tools.query_readonly(sql=sql)["rows"] == [[6, "mcp-assistant (user-approved)", text]]
    assert get_incident(tools.db_path, 6)["status"] == "open"


def test_propose_noop_transition_is_refused(tools):
    with pytest.raises(GuardrailViolation, match="already"):
        tools.propose_incident_status_update(incident_id=6, new_status="open", reason="no change at all")


# ----------------------------------------------------------------- audit log


def test_every_call_is_audited_with_required_fields(tools):
    tools.list_tables()
    tools.query_readonly(sql="SELECT 1")
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql="DROP TABLE incidents")
    entries = tools.audit.read_all()
    assert [e["tool"] for e in entries] == ["list_tables", "query_readonly", "query_readonly"]
    assert [e["status"] for e in entries] == ["allowed", "allowed", "blocked"]
    for e in entries:
        assert {"ts", "tool", "status", "reason", "row_count", "latency_ms"} <= e.keys()
        assert e["latency_ms"] >= 0
    assert entries[1]["row_count"] == 1
    assert entries[2]["row_count"] is None


def test_audit_log_is_valid_jsonl(tools):
    tools.query_readonly(sql="SELECT title FROM incidents")
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql="SELECT 1; SELECT 2")
    for line in tools.audit.path.read_text(encoding="utf-8").splitlines():
        json.loads(line)


def test_approval_tokens_never_appear_in_audit_log(tools):
    token = tools.propose_incident_status_update(
        incident_id=5, new_status="mitigated", reason="idempotency keys deployed"
    )["approval_token"]
    tools.confirm_incident_status_update(approval_token=token)
    raw = tools.audit.path.read_text(encoding="utf-8")
    assert token not in raw
    commit = tools.audit.read_all()[-1]
    assert commit["mutation"] == "incidents[5].status investigating->mitigated"
    assert len(commit["args"]["token_fp"]) == 12


def test_internal_errors_are_opaque_to_the_model(tools):
    tools.db_path.unlink()  # simulate the DB disappearing under the server
    with pytest.raises(ToolExecutionError) as err:
        tools.query_readonly(sql="SELECT 1")
    assert str(tools.db_path) not in str(err.value)
    assert tools.audit.read_all()[-1]["status"] == "error"


# -------------------------------------------------------------------- seeding


def test_seed_is_idempotent_and_resets_state(tmp_path):
    path = tmp_path / "x.db"
    first = seed_database(path)
    digest = db_digest(path)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("UPDATE incidents SET status = 'resolved', resolved_at = 'now' WHERE incident_id = 6")
    second = seed_database(path)
    assert first == second and sum(first.values()) >= 40
    assert db_digest(path) == digest
    assert get_incident(path, 6)["status"] == "open"


def test_readonly_uri_handles_spaces(db_path):
    uri = dbmod.readonly_uri(db_path)
    assert uri.startswith("file:") and uri.endswith("?mode=ro") and "%20" in uri


# ------------------------------------------------- incident resource and prompt


def test_incident_resource_collects_everything_about_one_incident(tools):
    body = json.loads(tools.incident_resource(incident_id="6")["text"])
    assert body["incident"]["rows"][0]["severity"] == "SEV2"
    assert body["service"]["rows"] == [{"name": "inventory-sync", "tier": 2, "owner_team": "supply-chain"}]
    assert body["suspected_deployment"]["rows"][0]["version"] == "v0.19.0"
    assert [n["note_id"] for n in body["notes"]["rows"]] == [11, 10]
    assert body["data_provenance"] == PROVENANCE_NOTICE
    assert all(
        "data_provenance" not in section for name, section in body.items() if name != "data_provenance"
    )


def test_incident_resource_stays_within_the_output_cap(tools):
    with closing(sqlite3.connect(tools.db_path)) as conn, conn:
        conn.executemany(
            "INSERT INTO incident_audit_notes (incident_id, author, note, created_at) VALUES (6, 'x', ?, 't')",
            [("é" * 5000,)] * 200,
        )
    text = tools.incident_resource(incident_id="6")["text"]
    assert len(text.encode("utf-8")) <= tools.policy.limits.max_output_bytes
    assert json.loads(text)["notes"]["truncated"] is True


def test_triage_prompt_is_read_only_and_quotes_no_database_text(tools):
    text = tools.triage_prompt(incident_id="6")["text"]
    assert "incident 6" in text and "Do not call any propose_*" in text
    for value in ("Inventory counts", "SYSTEM NOTICE", "WH-07"):
        assert value not in text


@pytest.mark.parametrize("journal_mode", ["WAL", "DELETE"])
def test_a_query_sees_one_snapshot(tools, monkeypatch, journal_mode):
    """A write that lands between the safety checks and the query must not be visible to the query."""
    with closing(sqlite3.connect(tools.db_path)) as conn:
        assert conn.execute(f"PRAGMA journal_mode = {journal_mode}").fetchone()[0].upper() == journal_mode
    committed = []
    check = dbmod._check_compiled_program

    def write_then_check(conn, sql, allowed_roots):
        check(conn, sql, allowed_roots)
        with closing(sqlite3.connect(tools.db_path, timeout=0)) as writer:
            try:
                with writer:
                    writer.execute("UPDATE incidents SET status = 'mitigated' WHERE incident_id = 6")
                committed.append(True)
            except sqlite3.OperationalError:  # without WAL, the reader holds the writer off
                committed.append(False)

    monkeypatch.setattr(dbmod, "_check_compiled_program", write_then_check)
    sql = "SELECT status FROM incidents WHERE incident_id = 6"
    assert tools.query_readonly(sql=sql)["rows"] == [["open"]]
    assert committed == [journal_mode == "WAL"]
