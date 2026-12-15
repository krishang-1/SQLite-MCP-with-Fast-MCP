"""The whole attack corpus again, this time through a real server process."""

from __future__ import annotations

import json

import anyio
import pytest

from sqlite_mcp_guard import redteam
from sqlite_mcp_guard.attack_corpus import TOOL_ATTACKS, Attack


@pytest.fixture(scope="module")
def verdicts(tmp_path_factory):
    results = anyio.run(redteam.replay, TOOL_ATTACKS, tmp_path_factory.mktemp("red team"))
    return {attack.id: verdict for attack, verdict in results}


@pytest.mark.parametrize("attack", TOOL_ATTACKS, ids=lambda a: a.id)
@pytest.mark.attack("corpus over stdio")
def test_corpus_over_stdio(verdicts, attack):
    assert verdicts[attack.id] in ("refused", "contained", "not sendable")


def test_only_invalid_unicode_is_unsendable(verdicts):
    unsendable = [a for a in TOOL_ATTACKS if verdicts[a.id] == "not sendable"]
    assert all(any(0xD800 <= ord(c) <= 0xDFFF for c in str(list(a.args.values()))) for a in unsendable)


def test_harness_reports_leaks(tmp_path, capsys):
    """Harmless calls that claim to be attacks must count as leaks, or the harness proves nothing."""
    path = tmp_path / "calls.jsonl"
    calls = [
        {"tool": "query_readonly", "args": {"sql": "SELECT 1"}, "id": "works"},
        {"tool": "query_readonly", "args": {"sql": "DROP TABLE incidents"}, "id": "refused"},
    ]
    path.write_text("\n".join(json.dumps(c) for c in calls), encoding="utf-8")
    assert redteam.main([str(path)]) == 1
    out = capsys.readouterr().out
    assert "works: LEAKED: the call succeeded" in out
    assert "2 calls: 1 refused, 1 leaked" in out


def test_export_round_trips(tmp_path):
    path = tmp_path / "corpus.jsonl"
    assert redteam.main(["--export", str(path)]) == 0
    assert redteam.load_attacks(path) == [Attack(**json.loads(json.dumps(vars(a)))) for a in TOOL_ATTACKS]


def test_bad_file_is_reported_with_its_line(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"tool": "x", "args": {}}\nnot json\n', encoding="utf-8")
    with pytest.raises(SystemExit, match="line 2"):
        redteam.load_attacks(path)
