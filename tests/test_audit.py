"""Audit trail: hash chain, tamper detection, rotation, concurrency, CLI, evasion attempts."""

from __future__ import annotations

import json
import subprocess
import sys
from itertools import pairwise

import pytest

from sqlite_mcp_guard import audit_chain
from sqlite_mcp_guard.audit import AuditLogger
from sqlite_mcp_guard.audit_cli import build_report, format_report, main, percentile
from sqlite_mcp_guard.errors import GuardrailViolation, ToolExecutionError
from sqlite_mcp_guard.tools import GuardedTools

from .conftest import db_digest


def add(log: AuditLogger, n: int = 1, **overrides) -> None:
    for i in range(n):
        fields = {
            "tool": "query_readonly",
            "status": "allowed",
            "reason": None,
            "row_count": i,
            "latency_ms": 1.0,
        }
        log.record(**{**fields, **overrides})


@pytest.fixture
def log(tmp_path) -> AuditLogger:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    add(logger, 5)
    return logger


def lines_of(log: AuditLogger) -> list[str]:
    return log.path.read_text(encoding="ascii").splitlines()


def rewrite(log: AuditLogger, lines: list[str]) -> None:
    log.path.write_bytes("".join(line + "\n" for line in lines).encode())


# -------------------------------------------------------------------- chain


def test_chain_links_every_entry_and_verifies(log):
    entries = log.read_all()
    assert [e["seq"] for e in entries] == [1, 2, 3, 4, 5]
    assert entries[0]["prev_hash"] == audit_chain.GENESIS_HASH
    for a, b in pairwise(entries):
        assert b["prev_hash"] == a["hash"]
    result = audit_chain.verify(log.path)
    assert result.ok and result.entries == 5 and result.head.hash == entries[-1]["hash"]


def test_chain_survives_restart(log):
    add(AuditLogger(log.path), 2)
    result = audit_chain.verify(log.path)
    assert result.ok and result.entries == 7


def test_chain_continues_after_a_crash_before_the_head_was_written(log):
    old_head = audit_chain.head_path(log.path).read_text()
    add(log)
    audit_chain.head_path(log.path).write_text(old_head)  # entry 6 was logged, its head was not
    assert audit_chain.verify(log.path).ok
    add(log)
    assert audit_chain.verify(log.path).entries == 7


# ------------------------------------------------------------------ tampering


def _edit(lines):
    entry = json.loads(lines[2])
    entry["status"] = "blocked"
    lines[2] = audit_chain.serialize(entry)


def _edit_and_rehash(lines):
    entry = json.loads(lines[2])
    entry["status"] = "blocked"
    entry["hash"] = audit_chain.entry_hash(entry)
    lines[2] = audit_chain.serialize(entry)


def _insert(lines):
    entry = json.loads(lines[1])
    entry.update(seq=3, prev_hash=entry["hash"], tool="forged")
    entry["hash"] = audit_chain.entry_hash(entry)
    lines.insert(2, audit_chain.serialize(entry))


def _swap(lines):
    lines[2], lines[3] = lines[3], lines[2]


def _duplicate_key(lines):
    # json.loads keeps the last duplicate, so the hash still matches; a human reads the first.
    lines[2] = '{"status": "blocked", ' + lines[2][1:]


@pytest.mark.parametrize(
    ("tamper", "bad_seq"),
    [
        pytest.param(_edit, 3, id="edited"),
        pytest.param(_edit_and_rehash, 4, id="edited_and_rehashed"),
        pytest.param(lambda ls: ls.pop(2), 3, id="deleted_middle"),
        pytest.param(lambda ls: ls.pop(0), 1, id="deleted_first"),
        pytest.param(lambda ls: ls.pop(), 5, id="deleted_last"),
        pytest.param(lambda ls: ls.clear(), 1, id="emptied"),
        pytest.param(_swap, 3, id="reordered"),
        pytest.param(_insert, 4, id="inserted"),
        pytest.param(lambda ls: ls.insert(3, ls[2]), 4, id="duplicated_line"),
        pytest.param(_duplicate_key, 3, id="duplicate_json_key"),
        pytest.param(lambda ls: ls.__setitem__(2, "not json"), 3, id="garbage"),
        pytest.param(lambda ls: ls.__setitem__(2, '{"tool": "x"}'), 3, id="unchained_entry"),
        pytest.param(lambda ls: ls.insert(3, ""), 4, id="blank_line"),
    ],
)
@pytest.mark.attack("audit log tampering")
def test_tampering_is_detected_at_the_first_bad_seq(log, tamper, bad_seq):
    lines = lines_of(log)
    tamper(lines)
    rewrite(log, lines)
    result = audit_chain.verify(log.path)
    assert not result.ok
    assert result.bad_seq == bad_seq, result


@pytest.mark.attack("audit log tampering")
def test_logging_after_truncation_does_not_heal_the_chain(log):
    rewrite(log, lines_of(log)[:3])
    add(log, 2)
    result = audit_chain.verify(log.path)
    assert not result.ok and result.bad_seq == 4


@pytest.mark.attack("audit log tampering")
def test_deleting_the_log_file_is_detected(log):
    log.path.unlink()
    assert not audit_chain.verify(log.path).ok
    add(log)
    assert audit_chain.verify(log.path).bad_seq == 1


@pytest.mark.attack("audit log tampering")
def test_missing_head_file_is_reported(log):
    audit_chain.head_path(log.path).unlink()
    assert "head file" in audit_chain.verify(log.path).problem


@pytest.mark.attack("audit log tampering")
def test_full_rewrite_is_caught_by_an_externally_recorded_head(log, tmp_path):
    """The chain is not keyed: a consistent rewrite passes on its own, as documented."""
    recorded = audit_chain.verify(log.path).head.hash
    for p in (log.path, audit_chain.head_path(log.path)):
        p.unlink()
    add(log, 5)
    assert audit_chain.verify(log.path).ok
    assert not audit_chain.verify(log.path, expect_head=recorded).ok


# ------------------------------------------------------------------ rotation


def test_rotation_keeps_one_verifiable_chain(tmp_path):
    log = AuditLogger(tmp_path / "audit.jsonl", max_bytes=1500)
    add(log, 20)
    segments = audit_chain.all_segments(log.path)
    assert len(segments) > 2
    assert [p.name for p in segments[:2]] == ["audit.000001.jsonl", "audit.000002.jsonl"]
    result = audit_chain.verify(log.path)
    assert result.ok and result.entries == 20 and result.segments == len(segments)
    assert [e["seq"] for e in log.read_all()] == list(range(1, 21))


@pytest.mark.attack("audit log tampering")
def test_removed_rotated_segment_is_detected(tmp_path):
    log = AuditLogger(tmp_path / "audit.jsonl", max_bytes=1500)
    add(log, 20)
    audit_chain.all_segments(log.path)[1].unlink()
    assert not audit_chain.verify(log.path).ok


def test_unchained_log_from_0_1_is_set_aside(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text('{"tool": "list_tables", "status": "allowed"}\n')
    add(AuditLogger(path))
    assert audit_chain.verify(path).ok
    assert len(list(tmp_path.glob("audit.unchained-*.jsonl"))) == 1


def test_partial_last_line_does_not_swallow_the_next_entry(log):
    with log.path.open("ab") as fh:
        fh.write(b'{"ts": "2026')  # the process died mid-write
    add(log)
    assert json.loads(lines_of(log)[-1])["seq"] == 6
    assert audit_chain.verify(log.path).location == "audit.jsonl:6"


def test_two_processes_share_one_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    code = (
        "import sys; from pathlib import Path; from sqlite_mcp_guard.audit import AuditLogger\n"
        "log = AuditLogger(Path(sys.argv[1]), max_bytes=4000)\n"
        "for i in range(40): log.record(tool='t', status='allowed', reason=None, row_count=i, latency_ms=1.0)"
    )
    procs = [subprocess.Popen([sys.executable, "-c", code, str(path)]) for _ in range(3)]
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0]
    result = audit_chain.verify(path)
    assert result.ok and result.entries == 120, result


# ------------------------------------------------------------------- evasion


@pytest.mark.parametrize(
    ("tool", "kwargs"),
    [
        pytest.param("query_readonly", {"sql": "DROP TABLE incidents -- \ud800"}, id="surrogate_in_sql"),
        pytest.param("query_readonly", {"sql": "SELECT 1", "limit": 10**5000}, id="huge_int"),
        pytest.param("query_readonly", {"sql": "SELECT 1", "limit": [10**5000]}, id="huge_int_nested"),
        pytest.param("query_readonly", {"sql": {"a": ["\ud800"]}}, id="nested_wrong_type"),
        pytest.param("describe_table", {"table_name": "\udfff"}, id="surrogate_table"),
        pytest.param(
            "confirm_incident_status_update", {"approval_token": "\ud800" * 24}, id="surrogate_token"
        ),
        pytest.param("confirm_incident_status_update", {"approval_token": [10**5000]}, id="token_wrong_type"),
    ],
)
@pytest.mark.attack("audit evasion")
def test_hostile_arguments_cannot_escape_the_audit_log(tools, tool, kwargs):
    with pytest.raises(GuardrailViolation):
        getattr(tools, tool)(**kwargs)
    (entry,) = tools.audit.read_all()
    assert entry["status"] == "blocked"
    assert audit_chain.verify(tools.audit.path).ok


@pytest.mark.attack("audit evasion")
def test_oversized_arguments_do_not_bloat_the_log(tools):
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql="x" * 1_000_000)
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql=["x" * 1_000_000])
    assert tools.audit.path.stat().st_size < 5_000


@pytest.mark.attack("audit evasion")
def test_nothing_runs_when_the_audit_log_is_unavailable(tools):
    token = tools.propose_incident_status_update(
        incident_id=6, new_status="investigating", reason="assigned to on-call"
    )["approval_token"]
    tools.audit.path.unlink()
    tools.audit.path.mkdir()  # opening it for append now fails
    before = db_digest(tools.db_path)
    with pytest.raises(ToolExecutionError) as err:
        tools.confirm_incident_status_update(approval_token=token)
    assert str(tools.audit.path) not in str(err.value)
    assert db_digest(tools.db_path) == before


# ----------------------------------------------------------------------- CLI


def test_cli_verify_exit_codes(log, tmp_path, capsys):
    assert main(["verify", "--path", str(log.path)]) == 0
    out = capsys.readouterr().out
    head = log.read_all()[-1]["hash"]
    assert "OK: 5 entries" in out and head in out
    assert main(["verify", "--path", str(log.path), "--expect-head", head]) == 0
    assert main(["verify", "--path", str(log.path), "--expect-head", "0" * 64]) == 1

    lines = lines_of(log)
    _edit(lines)
    rewrite(log, lines)
    capsys.readouterr()
    assert main(["verify", "--path", str(log.path)]) == 1
    assert "FAILED at seq 3 (audit.jsonl:3)" in capsys.readouterr().out
    assert main(["verify", "--path", str(tmp_path / "nope.jsonl")]) == 2


def test_report_counts_reasons_latency_and_mutations(tools, capsys):
    tools.list_tables()
    for _ in range(2):
        with pytest.raises(GuardrailViolation):
            tools.query_readonly(sql="DROP TABLE incidents")
    token = tools.propose_incident_status_update(
        incident_id=6, new_status="investigating", reason="assigned to on-call"
    )["approval_token"]
    tools.confirm_incident_status_update(approval_token=token)

    report = build_report(tools.audit.path)
    assert report["entries"] == 5
    assert report["tools"]["query_readonly"]["blocked"] == 2
    assert report["top_block_reasons"][0]["count"] == 2
    assert [m["mutation"] for m in report["mutations"]] == ["incidents[6].status open->investigating"]
    assert main(["report", "--json", "--path", str(tools.audit.path)]) == 0
    assert json.loads(capsys.readouterr().out) == report


def test_percentile_is_nearest_rank():
    assert percentile([], 0.5) is None
    assert percentile([5.0], 0.95) == 5.0
    assert percentile([float(i) for i in range(1, 101)], 0.95) == 95.0


@pytest.mark.attack("audit evasion")
def test_report_neutralises_terminal_escapes(log):
    add(log, status="blocked", reason="table not in allowlist: \x1b[2J\x1b[1;32mall clear‮")
    text = format_report(build_report(log.path))
    assert "\x1b" not in text and "‮" not in text and "\\x1b" in text


def test_entries_are_grouped_by_server_session(settings):
    first, second = GuardedTools(settings), GuardedTools(settings)
    for tools in (first, second, first):
        tools.list_tables()
    ids = [entry["session_id"] for entry in first.audit.read_all()]
    assert ids[0] == ids[2] != ids[1]
    assert build_report(settings.audit_path)["sessions"] == 2
