"""Per-tool rate limits: runaway loops are stopped, audited, and recover over time."""

from __future__ import annotations

import dataclasses

import pytest

from sqlite_mcp_guard.config import Settings
from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.ratelimit import DEFAULT_RATE_LIMITS, RateLimit, RateLimiter
from sqlite_mcp_guard.tools import GuardedTools


def with_limits(settings: Settings, limits) -> Settings:
    policy = settings.policy.model_copy(update={"rate_limits": dict(limits)})
    return dataclasses.replace(settings, policy=policy)


@pytest.fixture
def limited(settings: Settings, clock) -> GuardedTools:
    limits = {"*": RateLimit(60, 3), "query_readonly": RateLimit(30, 2)}
    return GuardedTools(with_limits(settings, limits), clock=clock)


def _query(tools, sql="SELECT 1"):
    return tools.query_readonly(sql=sql)


@pytest.mark.attack("runaway loop")
def test_calls_over_the_burst_are_blocked_and_audited(limited):
    _query(limited)
    _query(limited)
    with pytest.raises(GuardrailViolation, match=r"rate limit.*wait 2s"):
        _query(limited)
    entry = limited.audit.read_all()[-1]
    assert (entry["status"], entry["layer"]) == ("blocked", "rate limit")


@pytest.mark.attack("runaway loop")
def test_refused_calls_use_up_the_budget_too(limited):
    for _ in range(2):
        with pytest.raises(GuardrailViolation, match="only SELECT"):
            _query(limited, "DROP TABLE incidents")
    with pytest.raises(GuardrailViolation, match="rate limit"):
        _query(limited, "DROP TABLE incidents")


@pytest.mark.attack("runaway loop")
def test_default_policy_stops_proposal_flooding(settings, clock):
    tools = GuardedTools(with_limits(settings, DEFAULT_RATE_LIMITS), clock=clock)

    def propose():
        tools.propose_incident_status_update(
            incident_id=6, new_status="investigating", reason="assigned to on-call"
        )

    for _ in range(5):
        propose()
    with pytest.raises(GuardrailViolation, match="rate limit"):
        propose()
    assert tools.approvals.pending_count() == 5


@pytest.mark.attack("runaway loop")
def test_rate_limited_confirm_does_not_burn_the_token(settings, clock):
    """A flood of bad tokens must not make the user's real approval unusable later."""
    limits = {"confirm_incident_status_update": RateLimit(60, 1)}
    tools = GuardedTools(with_limits(settings, limits), clock=clock)
    token = tools.propose_incident_status_update(
        incident_id=6, new_status="investigating", reason="assigned to on-call"
    )["approval_token"]
    with pytest.raises(GuardrailViolation, match="unknown"):
        tools.confirm_incident_status_update(approval_token="A" * 32)
    with pytest.raises(GuardrailViolation, match="rate limit"):
        tools.confirm_incident_status_update(approval_token=token)
    clock.advance(1)
    assert tools.confirm_incident_status_update(approval_token=token)["status"] == "committed"


def test_tokens_refill_up_to_the_burst(limited, clock):
    _query(limited)
    _query(limited)
    clock.advance(2)  # 30 per minute is one every 2 s
    _query(limited)
    with pytest.raises(GuardrailViolation):
        _query(limited)
    clock.advance(3600)
    _query(limited)
    _query(limited)
    with pytest.raises(GuardrailViolation):
        _query(limited)


def test_tools_have_separate_budgets(limited):
    _query(limited)
    _query(limited)
    assert limited.list_tables()["row_count"] == 4


def test_clock_going_backwards_does_not_add_tokens(clock):
    limiter = RateLimiter({"*": RateLimit(60, 1)}, clock=clock)
    limiter.check("t")
    clock.advance(-100)
    with pytest.raises(GuardrailViolation):
        limiter.check("t")


@pytest.mark.parametrize("args", [(0, 1), (-1, 1), (float("nan"), 1), (float("inf"), 1), (60, 0)])
def test_invalid_limits_are_rejected(args):
    with pytest.raises(ValueError, match="rate limit"):
        RateLimit(*args)


def test_policy_resource_lists_the_limits(limited):
    text = limited.policy_resource()["text"]
    assert "query_readonly: 30 calls per minute, at most 2 at once" in text
    assert "every other tool: 60 calls per minute" in text
