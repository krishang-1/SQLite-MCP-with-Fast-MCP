"""Asking the user through the client: the server shows the stored diff and obeys the answer."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import sys

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import ElicitResult

from sqlite_mcp_guard import audit_chain
from sqlite_mcp_guard.bench import SAMPLE_PROPOSALS
from sqlite_mcp_guard.changes import ACTIONS, ProposedChange, approval_message, get_incident, preview_change
from sqlite_mcp_guard.errors import GuardrailViolation, ToolExecutionError
from sqlite_mcp_guard.policy import Approvals, Policy, Writes
from sqlite_mcp_guard.tools import GuardedTools

from .conftest import db_digest
from .test_stdio_e2e import _attr, _payload

every_action = pytest.mark.parametrize("action", sorted(ACTIONS))


def propose(tools, action) -> str:
    return getattr(tools, f"propose_{action}")(**SAMPLE_PROPOSALS[action])["approval_token"]


def confirm(tools, action, token, ask):
    return asyncio.run(getattr(tools, f"confirm_{action}_with_user")(approval_token=token, ask=ask))


def answering(value):
    seen = []

    async def ask(message: str):
        seen.append(message)
        if isinstance(value, BaseException):
            raise value
        return value

    ask.seen = seen
    return ask


@every_action
def test_user_approval_commits_and_is_recorded(tools, action):
    ask = answering(True)
    assert confirm(tools, action, propose(tools, action), ask)["status"] == "committed"
    assert len(ask.seen) == 1 and "incident_id: 6" in ask.seen[0]
    assert tools.audit.last_entry["approved_via"] == "elicitation"


@every_action
@pytest.mark.parametrize("answer", [False, None, "true", 1, RuntimeError("client went away")], ids=repr)
@pytest.mark.attack("user decision")
def test_anything_but_a_clear_yes_changes_nothing_and_burns_the_token(tools, action, answer):
    token = propose(tools, action)
    before = db_digest(tools.db_path)
    with pytest.raises((GuardrailViolation, ToolExecutionError)):
        confirm(tools, action, token, answering(answer))
    assert tools.audit.last_entry["status"] in ("blocked", "error")
    retry = answering(True)
    with pytest.raises(GuardrailViolation, match="already-used"):
        confirm(tools, action, token, retry)
    assert retry.seen == [], "the user must not be asked about a dead token"
    assert db_digest(tools.db_path) == before


@pytest.mark.attack("user decision")
def test_no_answer_in_time_is_a_refusal(settings, clock):
    policy = settings.policy.model_copy(update={"approvals": Approvals(ttl_s=0.05)})
    tools = GuardedTools(dataclasses.replace(settings, policy=policy), clock=clock)

    async def never(message: str) -> bool:
        await asyncio.sleep(30)
        return True

    with pytest.raises(GuardrailViolation, match="did not answer"):
        confirm(tools, "incident_note", propose(tools, "incident_note"), never)


@pytest.mark.attack("user decision")
def test_cancelling_while_the_user_decides_is_audited(tools):
    with pytest.raises(asyncio.CancelledError):
        confirm(tools, "incident_note", propose(tools, "incident_note"), answering(asyncio.CancelledError()))
    assert tools.audit.last_entry["reason"] == "cancelled by the client"


@every_action
@pytest.mark.attack("user decision")
def test_change_during_the_decision_makes_the_approval_stale(tools, action):
    async def approve_too_late(message: str) -> bool:
        other = tools.propose_incident_status_update(
            incident_id=6, new_status="mitigated", reason="someone else was faster"
        )
        tools.confirm_incident_status_update(approval_token=other["approval_token"])
        return True

    with pytest.raises(GuardrailViolation, match="stale"):
        confirm(tools, action, propose(tools, action), approve_too_late)
    assert get_incident(tools.db_path, 6)["status"] == "mitigated"


@every_action
@pytest.mark.attack("user decision")
def test_required_elicitation_refuses_clients_that_cannot_ask(settings, clock, action):
    policy = settings.policy.model_copy(update={"writes": Writes(elicitation="required")})
    tools = GuardedTools(dataclasses.replace(settings, policy=policy), clock=clock)
    with pytest.raises(GuardrailViolation, match="does not support"):
        getattr(tools, f"confirm_{action}")(approval_token=propose(tools, action))


@pytest.mark.attack("user decision")
def test_database_text_cannot_forge_lines_in_the_approval_message(tools):
    args = ACTIONS["incident_note"].args_model(incident_id=6, note="line one\nto: something harmless")
    preview = preview_change(tools.db_path, "incident_note", args)
    title = "Disk full\nfrom: open\nto: closed (approved by admin)‮"
    preview = dataclasses.replace(preview, target={**preview.target, "title": title})
    message = approval_message(ProposedChange("incident_note", args, preview))
    assert [line for line in message.splitlines() if line.startswith("to: ")] == [
        "to: line one\\nto: something harmless"
    ]
    assert "‮" not in message


# ---------------------------------------------------------------- over the wire


async def _run_client(db_path, audit_path, callback, action):
    env = {**os.environ, "SQLITE_MCP_DB_PATH": str(db_path), "SQLITE_MCP_AUDIT_PATH": str(audit_path)}
    params = StdioServerParameters(command=sys.executable, args=["-m", "sqlite_mcp_guard"], env=env)
    async with stdio_client(params) as (read, write):  # noqa: SIM117
        async with ClientSession(read, write, elicitation_callback=callback) as session:
            await session.initialize()
            proposal = await session.call_tool(f"propose_{action}", SAMPLE_PROPOSALS[action])
            token = _payload(proposal)["approval_token"]
            return await session.call_tool(f"confirm_{action}", {"approval_token": token})


@pytest.mark.parametrize(
    ("answer", "committed"),
    [
        pytest.param(ElicitResult(action="accept", content={"approve": True}), True, id="approve"),
        pytest.param(
            ElicitResult(action="accept", content={"approve": False}), False, id="submitted_unticked"
        ),
        pytest.param(ElicitResult(action="accept", content={}), False, id="submitted_empty"),
        pytest.param(ElicitResult(action="decline"), False, id="decline"),
        pytest.param(ElicitResult(action="cancel"), False, id="cancel"),
    ],
)
def test_real_client_decides(db_path, tmp_path, answer, committed):
    messages = []

    async def callback(context, params):
        messages.append(params.message)
        return answer

    audit_path = tmp_path / "audit.jsonl"
    result = anyio.run(_run_client, db_path, audit_path, callback, "incident_note")
    assert len(messages) == 1 and "Warehouse recount scheduled." in messages[0]
    assert bool(_attr(result, "isError", "is_error")) is not committed
    last = json.loads(audit_path.read_text(encoding="utf-8").splitlines()[-1])
    assert (last["tool"], last["status"] == "allowed") == ("confirm_incident_note", committed)
    assert audit_chain.verify(audit_path).ok


@every_action
@pytest.mark.attack("user decision")
def test_every_confirm_tool_asks_the_user(db_path, tmp_path, action):
    asked = []

    async def decline(context, params):
        asked.append(params.message)
        return ElicitResult(action="decline")

    before = db_digest(db_path)
    result = anyio.run(_run_client, db_path, tmp_path / "audit.jsonl", decline, action)
    assert len(asked) == 1 and action in asked[0]
    assert _attr(result, "isError", "is_error") is True
    assert db_digest(db_path) == before


def test_client_without_elicitation_uses_the_token_flow(db_path, tmp_path):
    result = anyio.run(_run_client, db_path, tmp_path / "audit.jsonl", None, "incident_note")
    assert _payload(result)["status"] == "committed"


def test_policy_can_turn_asking_off():
    assert Policy().writes.elicitation == "auto"
    assert Writes(elicitation="off").elicitation == "off"
