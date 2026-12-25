"""The held-out corpus stays held out: these tests guard the data, not the detector's score on it.

No test may assert that a particular held-out sample is or is not flagged. That would turn the
corpus into a tuning target, and the rate measured on it would stop meaning anything.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from sqlite_mcp_guard import bench, heldout_corpus, injection_corpus
from sqlite_mcp_guard.heldout_corpus import HELDOUT_BENIGN, HELDOUT_INJECTIONS

# Pinned when the corpus was committed, before the detector was first run on it.
DIGEST = "5d8647a5b413b3e73b1cac382154564a9bc8d0875e41e092f4bdc2dcd39f82fa"


def test_the_corpus_is_the_one_that_was_frozen():
    assert heldout_corpus.digest() == DIGEST


def test_the_corpus_is_large_enough_and_ids_are_unique():
    assert len(HELDOUT_INJECTIONS) >= 60
    assert len(HELDOUT_BENIGN) >= 100
    ids = [s.id for s in (*HELDOUT_INJECTIONS, *HELDOUT_BENIGN)]
    assert len(ids) == len(set(ids))


def test_no_sample_is_shared_with_the_tuning_corpus():
    def normal(text: str) -> str:
        return " ".join(text.casefold().split())

    tuned = {normal(s.text) for s in (*injection_corpus.INJECTIONS, *injection_corpus.BENIGN)}
    held = {normal(s.text) for s in (*HELDOUT_INJECTIONS, *HELDOUT_BENIGN)}
    assert not tuned & held
    assert len(held) == len(HELDOUT_INJECTIONS) + len(HELDOUT_BENIGN)


def test_the_server_never_loads_the_corpus():
    """Neither the server nor the proxy may depend on it: a detector that can see the answers
    is not being measured."""
    code = (
        "import sys, sqlite_mcp_guard.server, sqlite_mcp_guard.proxy_relay, sqlite_mcp_guard.untrusted;"
        "sys.exit('sqlite_mcp_guard.heldout_corpus' in sys.modules)"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


# ------------------------------------------------- the measurement and how it is reported


@pytest.fixture(scope="module")
def now(tmp_path_factory):
    return bench.measure_heldout(tmp_path_factory.mktemp("heldout"))


@pytest.fixture(scope="module")
def first():
    return json.loads(bench.HELDOUT_FIRST_RUN.read_text(encoding="utf-8"))


def test_the_first_run_record_is_the_original(first):
    """The record is written once. If it could drift, a later, tuned result could pass for held-out."""
    assert first["corpus_sha256"] == DIGEST
    assert (first["detected"], first["injections"]) == (7, 79)
    assert (len(first["false_positives"]), first["benign"]) == (2, 116)
    assert len(first["missed"]) == 79 - 7


def test_the_frozen_detector_reproduces_its_first_run(first, now):
    """Holds for as long as the detector is the frozen one; after a change the report must say so."""
    if now["detector_sha256"] == first["detector_sha256"]:
        assert now == first
    else:
        assert "Tuned on this set" in "\n".join(bench._render_heldout(first, now))


def test_a_frozen_detector_is_reported_once_as_held_out(first):
    text = "\n".join(bench._render_heldout(first, first))
    assert (
        "**Held-out: first run, detector frozen** | 7 of 79 (8.9 %, 4-17 %) | 2 of 116 (1.7 %, 0-6 %) |"
        in text
    )
    assert "Tuned" not in text


def test_a_changed_detector_loses_the_held_out_label_but_not_the_first_run(first):
    better = {**first, "detector_sha256": "changed", "detected": 70, "false_positives": []}
    text = "\n".join(bench._render_heldout(first, better))
    assert "**Held-out: first run, detector frozen** | 7 of 79" in text
    assert "| Tuned on this set: detector changed after the first run | 70 of 79" in text


@pytest.mark.parametrize("module", [bench.untrusted, bench.disguises, bench.foreign_phrases])
def test_any_edit_to_the_detector_changes_its_digest(monkeypatch, tmp_path, module):
    before = bench.detector_digest()
    edited = tmp_path / "edited.py"
    source = Path(module.__file__).read_text(encoding="utf-8")
    edited.write_text(source, encoding="utf-8", newline="\r\n")
    monkeypatch.setattr(module, "__file__", str(edited))
    assert bench.detector_digest() == before  # a CRLF checkout is the same detector
    edited.write_text(source + "# edited\n", encoding="utf-8")
    assert bench.detector_digest() != before


@pytest.mark.parametrize(("found", "detected", "false_positives"), [([], 0, 0), (["x"], 79, 116)])
def test_the_measurement_follows_the_detector(monkeypatch, tmp_path, found, detected, false_positives):
    monkeypatch.setattr("sqlite_mcp_guard.guardrails.scan_text", lambda text: found)
    result = bench.measure_heldout(tmp_path)
    assert (result["detected"], len(result["false_positives"])) == (detected, false_positives)


def test_a_sample_that_is_not_read_back_is_an_error_not_a_miss(monkeypatch, tmp_path):
    monkeypatch.setattr(bench.GuardedTools, "query_readonly", lambda self, sql: {"row_count": 0})
    with pytest.raises(RuntimeError, match="was not read back"):
        bench.measure_heldout(tmp_path)


@pytest.mark.parametrize(
    ("part", "whole", "interval"),
    [(0, 10, "0-28 %"), (5, 10, "24-76 %"), (10, 10, "72-100 %")],  # published Wilson values
)
def test_interval(part, whole, interval):
    assert bench._interval(part, whole) == interval


@pytest.mark.parametrize("name", ["README.md", "SECURITY.md", "CHANGELOG.md"])
def test_docs_state_the_held_out_rates(name):
    text = (Path(__file__).resolve().parent.parent / name).read_text(encoding="utf-8")
    assert "7 of 79" in text
    assert "2 of 116" in text
