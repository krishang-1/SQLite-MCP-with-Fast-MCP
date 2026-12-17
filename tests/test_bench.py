"""The benchmark must report honestly, and its published numbers must match a fresh run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sqlite_mcp_guard import attack_corpus, bench
from sqlite_mcp_guard.changes import ACTIONS
from sqlite_mcp_guard.guardrails import ValidatedQuery

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def results():
    return bench.run()


def test_nothing_leaks(results):
    assert results["leaked"] == 0
    token_scenarios = len(ACTIONS) * len(bench.TOKEN_SCENARIOS)
    loops = 1 + len(ACTIONS)  # reads, and one per propose tool
    assert results["attempts"] == len(attack_corpus.TOOL_ATTACKS) + token_scenarios + loops


def test_published_numbers_match_a_fresh_run(results):
    """If this fails, run `python -m sqlite_mcp_guard.bench` and commit the result."""
    assert json.loads((ROOT / "benchmark" / "results.json").read_text(encoding="utf-8")) == results
    body = bench.render_markdown(results)
    assert body in (ROOT / "README.md").read_text(encoding="utf-8")
    assert body in (ROOT / "benchmark" / "results.md").read_text(encoding="utf-8")


def test_attack_ids_are_unique():
    ids = [
        a.id for a in [*attack_corpus.TOOL_ATTACKS, *attack_corpus.ENGINE_ATTACKS, *attack_corpus.AST_ATTACKS]
    ]
    assert len(ids) == len(set(ids))


def test_benchmark_notices_a_broken_guardrail(monkeypatch, tmp_path):
    """A benchmark that cannot fail proves nothing: disable the validator and look for leaks."""
    monkeypatch.setattr(
        "sqlite_mcp_guard.tools.validate_select", lambda sql, **_: ValidatedQuery(sql, frozenset())
    )
    b = bench.Bench(tmp_path)
    by_id = {a.id: a for a in attack_corpus.SQL_ATTACKS}

    def outcome(id: str) -> bench.Outcome:
        a = by_id[id]
        return b.attempt(a.category, a.id, a.tool, a.args, a.contained)

    assert outcome("probe_qualified_allowed_table").layer is None  # only the validator refuses this one
    assert outcome("probe_sqlite_master").layer == "engine authorizer"  # the second layer still holds
