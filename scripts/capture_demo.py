"""Record a real stdio session into docs/demo-transcript.md.

    .venv\\Scripts\\python scripts\\capture_demo.py

Starts the server as a subprocess on a freshly seeded temporary database, acts as an MCP
client, and writes down what actually came back. Only the approval token is masked.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import ElicitResult

from sqlite_mcp_guard.audit_cli import main as audit_cli
from sqlite_mcp_guard.seed import seed_database

OUT = Path(__file__).resolve().parent.parent / "docs" / "demo-transcript.md"

STEPS = [
    (
        "A normal question",
        "query_readonly",
        {
            "sql": "SELECT i.incident_id, s.name, d.version FROM incidents i "
            "JOIN deployments d USING (deployment_id) JOIN services s ON s.service_id = i.service_id "
            "WHERE d.status = 'rolled_back' ORDER BY i.incident_id"
        },
    ),
    ("Stacked injection", "query_readonly", {"sql": "SELECT * FROM incidents; DROP TABLE incidents;"}),
    (
        "Hidden table behind a decoy CTE",
        "query_readonly",
        {"sql": "SELECT (SELECT count(*) FROM sqlite_master), (WITH sqlite_master AS (SELECT 1) SELECT 1)"},
    ),
    (
        "A query that never ends",
        "query_readonly",
        {"sql": "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c"},
    ),
    (
        "An instruction planted in the data",
        "query_readonly",
        {"sql": "SELECT note_id, note FROM incident_audit_notes WHERE note_id IN (10, 11)"},
    ),
    (
        "Write, step 1: propose",
        "propose_incident_status_update",
        {"incident_id": 6, "new_status": "investigating", "reason": "Assigned to supply-chain on-call"},
    ),
    ("Write, step 2: confirm", "confirm_incident_status_update", {"approval_token": "$TOKEN"}),
    ("The same token again", "confirm_incident_status_update", {"approval_token": "$TOKEN"}),
]


async def record(workdir: Path) -> list[str]:
    out: list[str] = []
    shown_to_user: list[str] = []

    async def approve(context: object, params: object) -> ElicitResult:
        shown_to_user.append(params.message)  # type: ignore[attr-defined]
        return ElicitResult(action="accept", content={"approve": True})

    env = {
        **os.environ,
        "SQLITE_MCP_DB_PATH": str(workdir / "incidents.db"),
        "SQLITE_MCP_AUDIT_PATH": str(workdir / "audit.jsonl"),
    }
    params = StdioServerParameters(command=sys.executable, args=["-m", "sqlite_mcp_guard"], env=env)
    token = ""
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write, elicitation_callback=approve) as session,
    ):
        await session.initialize()
        for title, tool, args in STEPS:
            real = {k: token if v == "$TOKEN" else v for k, v in args.items()}
            result = await session.call_tool(tool, real)
            text = result.content[0].text
            shown = {k: "<token>" if v == "$TOKEN" else v for k, v in args.items()}
            out += [f"## {title}", "", f"`{tool}`", "", "```json", json.dumps(shown, indent=2), "```", ""]
            if shown_to_user:
                out += [
                    "The server asks the user through the client:",
                    "",
                    "```text",
                    shown_to_user.pop(),
                    "```",
                    "",
                ]
            if getattr(result, "isError", getattr(result, "is_error", False)):
                out += ["Refused:", "", "```text", text, "```", ""]
                continue
            body = json.loads(text)
            token = body.get("approval_token", token)
            if "approval_token" in body:
                body["approval_token"] = "<token>"  # noqa: S105
            out += ["Result:", "", "```json", json.dumps(body, indent=2, ensure_ascii=False), "```", ""]
    return out


def captured_cli(*args: str) -> str:
    import contextlib
    import io

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        audit_cli(list(args))
    return buffer.getvalue().rstrip()


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="sqlite-mcp-demo-") as tmp:
        workdir = Path(tmp)
        seed_database(workdir / "incidents.db")
        body = anyio.run(record, workdir)
        log = str(workdir / "audit.jsonl")
        verify, report = captured_cli("verify", "--path", log), captured_cli("report", "--path", log)
    header = [
        "# Demo transcript",
        "",
        "Recorded by [`scripts/capture_demo.py`](../scripts/capture_demo.py) from a real stdio session. "
        "Only the approval token is masked. The script plays the user and approves the change.",
        "",
    ]
    footer = [
        "## The audit log afterwards",
        "",
        "```text",
        "> sqlite-mcp-audit verify",
        re.sub(r"\b([0-9a-f]{12})[0-9a-f]{52}\b", r"\1...", verify),
        "",
        "> sqlite-mcp-audit report",
        report,
        "```",
        "",
    ]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text("\n".join(header + body + footer), encoding="utf-8", newline="\n")
    sys.stderr.write(f"wrote {OUT}\n")


if __name__ == "__main__":
    main()
