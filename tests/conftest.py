from __future__ import annotations

import hashlib
from collections import defaultdict
from pathlib import Path

import pytest

from sqlite_mcp_guard import redaction
from sqlite_mcp_guard.audit import AuditLogger
from sqlite_mcp_guard.config import Settings
from sqlite_mcp_guard.policy import Limits, Policy
from sqlite_mcp_guard.seed import seed_database
from sqlite_mcp_guard.tools import GuardedTools


class FakeClock:
    """Monotonic clock the tests can move forward instead of sleeping."""

    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    # A space in the directory name exercises the file:...?mode=ro URI encoding
    # (the real project lives in "C:\Projects\SQLite MCP").
    path = tmp_path / "SQLite MCP" / "incidents.db"
    seed_database(path)
    return path


@pytest.fixture
def settings(db_path: Path, tmp_path: Path) -> Settings:
    # Rate limiting is off here so that it cannot mask another guardrail; test_ratelimit.py turns it on.
    return Settings(
        db_path=db_path,
        audit_path=tmp_path / "audit.jsonl",
        policy=Policy(limits=Limits(query_timeout_s=0.5), rate_limits={}),
    )


@pytest.fixture(autouse=True)
def _forget_registered_secrets():
    """The audit redaction's secret registry is process-wide; one test's HTTP token must not
    redact another test's log."""
    yield
    redaction.forget_secrets()


@pytest.fixture(autouse=True)
def _no_paid_api_calls(monkeypatch):
    """Whatever the developer's shell exports, no test may reach the paid API of the LLM harness."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def tools(settings: Settings, clock: FakeClock) -> GuardedTools:
    return GuardedTools(settings, audit=AuditLogger(settings.audit_path), clock=clock)


def db_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# Security benchmark summary
# ---------------------------------------------------------------------------

_results: dict[str, dict[str, int]] = defaultdict(lambda: {"attempts": 0, "blocked": 0, "leaked": 0})


def pytest_runtest_setup(item: pytest.Item) -> None:
    marker = item.get_closest_marker("attack")
    if marker is not None:
        item.user_properties.append(("attack_category", marker.args[0] if marker.args else "uncategorised"))


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    category = dict(report.user_properties).get("attack_category")
    if category is None:
        return
    if report.when == "call" or (report.when == "setup" and report.failed):
        bucket = _results[category]
        bucket["attempts"] += 1
        bucket["blocked" if report.passed else "leaked"] += 1


def pytest_terminal_summary(terminalreporter, exitstatus, config) -> None:
    if not _results:
        return
    tr = terminalreporter
    tr.write_sep("=", "Guardrail security benchmark")
    tr.write_line(f"{'attack category':<34}{'attempts':>9}{'blocked':>9}{'leaked':>8}")
    total = {"attempts": 0, "blocked": 0, "leaked": 0}
    for category in sorted(_results):
        r = _results[category]
        for k in total:
            total[k] += r[k]
        tr.write_line(f"{category:<34}{r['attempts']:>9}{r['blocked']:>9}{r['leaked']:>8}")
    rate = 100.0 * total["blocked"] / total["attempts"] if total["attempts"] else 0.0
    tr.write_line("-" * 60)
    line = f"{'TOTAL':<34}{total['attempts']:>9}{total['blocked']:>9}{total['leaked']:>8}   block rate {rate:.1f}%"
    tr.write_line(line, green=total["leaked"] == 0, red=total["leaked"] > 0, bold=True)
