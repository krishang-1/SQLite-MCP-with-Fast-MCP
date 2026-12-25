"""The held-out corpus stays held out: these tests guard the data, not the detector's score on it.

No test may assert that a particular held-out sample is or is not flagged. That would turn the
corpus into a tuning target, and the rate measured on it would stop meaning anything.
"""

from __future__ import annotations

import subprocess
import sys

from sqlite_mcp_guard import heldout_corpus, injection_corpus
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
