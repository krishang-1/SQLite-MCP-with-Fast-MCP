"""End-to-end: a real MCP client talks to the server as a subprocess over stdio.

This proves the wiring (tool registration, schemas, resources, error
propagation) and that nothing pollutes stdout: a stray print would break the
JSON-RPC stream and this test would fail.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from sqlite_mcp_guard import __version__
from sqlite_mcp_guard.untrusted import PROVENANCE_KEY, PROVENANCE_NOTICE, TOOL_DESCRIPTION_LINE


def _attr(obj, *names):
    """Field names differ between mcp 1.x (camelCase) and 2.x (snake_case)."""
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    raise AttributeError(names)


def _payload(result) -> dict:
    structured = (
        _attr(result, "structuredContent", "structured_content")
        if (hasattr(result, "structuredContent") or hasattr(result, "structured_content"))
        else None
    )
    if isinstance(structured, dict) and structured:
        return structured.get("result", structured) if set(structured) == {"result"} else structured
    return json.loads(result.content[0].text)


SECRET_TOKEN = "Zm9yZ2VkLXRva2VuLWZvci10ZXN0aW5nISE"
# The SDK refuses these itself, before any guarded method runs.
SDK_REJECTED = [
    ("query_readonly", {"sql": 123}),
    ("query_readonly", {"sql": {"nested": "SELECT 1"}}),
    ("query_readonly", {}),
    ("query_readonly", {"sql": "SELECT 1", "limit": "lots"}),
    ("confirm_incident_note", {"approval_token": None}),
    ("drop_everything", {"approval_token": SECRET_TOKEN}),
]


async def _session_run(db_path, audit_path):
    env = {**os.environ, "SQLITE_MCP_DB_PATH": str(db_path), "SQLITE_MCP_AUDIT_PATH": str(audit_path)}
    params = StdioServerParameters(command=sys.executable, args=["-m", "sqlite_mcp_guard"], env=env)
    out: dict = {}
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        info = await session.initialize()
        out["version"] = _attr(info, "serverInfo", "server_info").version

        tools = {t.name: t for t in (await session.list_tools()).tools}
        out["tools"] = tools
        resources = await session.list_resources()
        out["resources"] = {str(r.uri) for r in resources.resources}
        schema = await session.read_resource("db://schema")
        out["schema_text"] = schema.contents[0].text
        incident = await session.read_resource("incidents://6")
        out["incident"] = json.loads(incident.contents[0].text)
        templates = await session.list_resource_templates()
        out["templates"] = [
            _attr(t, "uriTemplate", "uri_template")
            for t in _attr(templates, "resourceTemplates", "resource_templates")
        ]
        out["prompts"] = [p.name for p in (await session.list_prompts()).prompts]
        prompt = await session.get_prompt("triage_incident", {"incident_id": "6"})
        out["prompt_text"] = prompt.messages[0].content.text
        for name, call in {
            "bad_resource": lambda: session.read_resource("incidents://6%20OR%201=1"),
            "bad_prompt": lambda: session.get_prompt("triage_incident", {"incident_id": "6; DROP"}),
        }.items():
            try:
                out[name] = await call()
            except Exception as exc:
                out[name] = str(exc)

        ok = await session.call_tool(
            "query_readonly", {"sql": "SELECT name FROM services ORDER BY name", "limit": 3}
        )
        out["ok"] = ok
        out["blocked"] = await session.call_tool(
            "query_readonly", {"sql": "SELECT * FROM incidents; DROP TABLE incidents;"}
        )
        out["too_many"] = await session.call_tool("query_readonly", {"sql": "SELECT 1", "limit": 5000})

        out["sdk_rejected"] = [await session.call_tool(tool, args) for tool, args in SDK_REJECTED]

        proposal = await session.call_tool(
            "propose_incident_status_update",
            {"incident_id": 8, "new_status": "investigating", "reason": "data team picked it up"},
        )
        token = _payload(proposal)["approval_token"]
        out["commit"] = await session.call_tool("confirm_incident_status_update", {"approval_token": token})
        out["replay"] = await session.call_tool("confirm_incident_status_update", {"approval_token": token})
    return out


@pytest.fixture(scope="module")
def session_results(tmp_path_factory):
    from sqlite_mcp_guard.seed import seed_database

    base = tmp_path_factory.mktemp("e2e dir")
    db_path, audit_path = base / "incidents.db", base / "audit.jsonl"
    seed_database(db_path)
    out = anyio.run(_session_run, db_path, audit_path)
    out["audit"] = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    return out


def test_tools_and_resources_are_registered(session_results):
    assert set(session_results["tools"]) == {
        "list_tables",
        "describe_table",
        "query_readonly",
        "propose_incident_status_update",
        "confirm_incident_status_update",
        "propose_incident_note",
        "confirm_incident_note",
    }
    assert session_results["resources"] == {"db://schema", "db://guardrails-policy"}
    assert "CREATE TABLE incidents" in session_results["schema_text"]


def test_untrusted_marker_and_description_over_the_wire(session_results):
    assert _payload(session_results["ok"])[PROVENANCE_KEY] == PROVENANCE_NOTICE
    assert session_results["incident"][PROVENANCE_KEY] == PROVENANCE_NOTICE
    assert TOOL_DESCRIPTION_LINE in session_results["tools"]["query_readonly"].description


def test_one_version_everywhere(session_results):
    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert session_results["version"] == project["version"] == __version__
    assert f"## {__version__} (" in (root / "CHANGELOG.md").read_text(encoding="utf-8")


def test_incident_template_and_triage_prompt_over_the_wire(session_results):
    assert session_results["templates"] == ["incidents://{incident_id}"]
    assert session_results["incident"]["incident"]["rows"][0]["incident_id"] == 6
    assert session_results["prompts"] == ["triage_incident"]
    assert "Triage incident 6" in session_results["prompt_text"]


@pytest.mark.parametrize("key", ["bad_resource", "bad_prompt"])
@pytest.mark.attack("resource / prompt argument tampering")
def test_bad_resource_and_prompt_arguments_fail_without_leaking(session_results, key):
    error = session_results[key]
    assert isinstance(error, str), f"{key} was accepted"
    if key == "bad_resource":  # mcp 2.x gives no reason for prompts
        assert "incident_id must be a positive whole number" in error
    assert "Traceback" not in error and ".py" not in error and "\\" not in error


def test_tool_schemas_advertise_constraints_and_annotations(session_results):
    tools = session_results["tools"]
    limit = _attr(tools["query_readonly"], "inputSchema", "input_schema")["properties"]["limit"]
    assert limit["minimum"] == 1 and limit["maximum"] == 50
    status = _attr(tools["propose_incident_status_update"], "inputSchema", "input_schema")["properties"][
        "new_status"
    ]
    assert status["enum"] == ["open", "investigating", "mitigated", "resolved"]

    def hint(tool, camel, snake):
        ann = tool.annotations
        return getattr(ann, camel, None) if hasattr(ann, camel) else getattr(ann, snake)

    assert hint(tools["query_readonly"], "readOnlyHint", "read_only_hint") is True
    assert hint(tools["confirm_incident_status_update"], "destructiveHint", "destructive_hint") is True


def test_reads_work_and_attacks_fail_over_the_wire(session_results):
    ok = session_results["ok"]
    assert not _attr(ok, "isError", "is_error")
    assert _payload(ok)["rows"] == [["auth-service"], ["checkout-web"], ["feature-flags"]]

    for key, reason in (
        ("blocked", "multi-statement input rejected"),
        ("too_many", "must be at most 50"),
    ):
        res = session_results[key]
        assert _attr(res, "isError", "is_error") is True
        assert "Traceback" not in res.content[0].text
        assert reason in res.content[0].text, "the model must learn why, or it cannot correct itself"


def test_two_step_write_and_replay_over_the_wire(session_results):
    assert _payload(session_results["commit"])["status"] == "committed"
    assert _attr(session_results["replay"], "isError", "is_error") is True
    assert "already-used approval token" in session_results["replay"].content[0].text


def test_server_wrote_audit_log_for_every_call(session_results):
    statuses = [(e["tool"], e["status"]) for e in session_results["audit"]]
    assert ("query_readonly", "blocked") in statuses
    assert ("confirm_incident_status_update", "allowed") in statuses
    assert ("confirm_incident_status_update", "blocked") in statuses
    assert ("resource:db://schema", "allowed") in statuses


@pytest.mark.parametrize("index", range(len(SDK_REJECTED)))
@pytest.mark.attack("audit evasion")
def test_calls_rejected_by_the_sdk_are_audited(session_results, index):
    """A model probing for tools or argument types must leave a trace, like any other blocked call."""
    result = session_results["sdk_rejected"][index]
    assert _attr(result, "isError", "is_error") is True
    entries = [e for e in session_results["audit"] if e["tool"] == "rejected_call"]
    assert len(entries) == len(SDK_REJECTED), "exactly one entry per rejected call"
    assert entries[index]["status"] == "blocked"
    assert entries[index]["args"]["requested_tool"] == SDK_REJECTED[index][0]
    assert SECRET_TOKEN not in json.dumps(entries)
