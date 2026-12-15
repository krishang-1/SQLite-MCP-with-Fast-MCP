"""MCP adapter: exposes ``GuardedTools`` over stdio.

Compatible with both generations of the official ``mcp`` Python SDK:
1.x ships ``FastMCP``; 2.x renamed it ``MCPServer`` with the same decorators.

stdout is reserved for JSON-RPC frames. Logging goes to stderr and the audit
trail goes to audit.jsonl; there is no ``print`` anywhere in this package.
"""

import logging
import sys
from typing import Annotated, Any

from pydantic import Field

try:  # mcp >= 2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from mcp.types import ToolAnnotations

from sqlite_mcp_guard import ALLOWED_TABLES, __version__
from sqlite_mcp_guard.config import Settings
from sqlite_mcp_guard.tools import INCIDENT_STATUSES, GuardedTools

log = logging.getLogger("sqlite_mcp_guard")

SERVER_INSTRUCTIONS = (
    "Read-only access to a DevOps incident & deployment tracker (SQLite). "
    "Read db://guardrails-policy and db://schema first. Use query_readonly for SELECTs only. "
    "Incident status changes are two-step: propose_incident_status_update returns a diff and token; "
    "show the diff to the user and call confirm_incident_status_update only after they explicitly approve."
)

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
PROPOSE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
COMMIT = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

# Constraints are advertised in the JSON schema via json_schema_extra but
# enforced inside GuardedTools, so out-of-range calls are audited as blocked
# instead of being rejected silently by the framework.
TableNameParam = Annotated[
    str, Field(description="One of the allowlisted tables.", json_schema_extra={"enum": list(ALLOWED_TABLES)})
]
SqlParam = Annotated[
    str, Field(description="A single SQLite SELECT statement over the allowlisted tables.",
               json_schema_extra={"maxLength": 4000})
]
LimitParam = Annotated[
    int, Field(description="Max rows to return (1-50). A LIMIT in the SQL cannot exceed this.",
               json_schema_extra={"minimum": 1, "maximum": 50})
]
IncidentIdParam = Annotated[int, Field(description="incidents.incident_id", json_schema_extra={"minimum": 1})]
StatusParam = Annotated[
    str, Field(description="Target status.", json_schema_extra={"enum": list(INCIDENT_STATUSES)})
]
ReasonParam = Annotated[
    str, Field(description="Why the status should change (5-500 chars); stored in the audit note.",
               json_schema_extra={"minLength": 5, "maxLength": 500})
]
TokenParam = Annotated[str, Field(description="approval_token returned by propose_incident_status_update.")]


def build_server(tools: GuardedTools) -> Any:
    mcp = _Server(name="sqlite-mcp-guard", instructions=SERVER_INSTRUCTIONS)

    # ---------------------------------------------------------------- resources
    @mcp.resource("db://schema", name="schema", description="DDL and descriptions of the allowlisted tables.",
                  mime_type="text/plain")
    def schema() -> str:
        return tools.schema_resource()["text"]

    @mcp.resource("db://guardrails-policy", name="guardrails-policy",
                  description="Row caps, read-only defaults and the two-step write workflow.",
                  mime_type="text/markdown")
    def guardrails_policy() -> str:
        return tools.policy_resource()["text"]

    # ------------------------------------------------------------------- reads
    @mcp.tool(annotations=READ_ONLY)
    def list_tables() -> dict:
        """List the domain tables you are allowed to query, with descriptions and row counts."""
        return tools.list_tables()

    @mcp.tool(annotations=READ_ONLY)
    def describe_table(table_name: TableNameParam) -> dict:
        """Columns, types, constraints, foreign keys and DDL for one allowlisted table."""
        return tools.describe_table(table_name=table_name)

    @mcp.tool(annotations=READ_ONLY)
    def query_readonly(sql: SqlParam, limit: LimitParam = 25) -> dict:
        """Run ONE read-only SELECT against the incident tracker.

        Returns columns, rows (as lists), row_count and truncation info. Results are capped
        at 50 rows and 8 KB. Writes, PRAGMA, ATTACH and internal tables are refused.
        """
        return tools.query_readonly(sql=sql, limit=limit)

    # ------------------------------------------------------------------ writes
    @mcp.tool(annotations=PROPOSE)
    def propose_incident_status_update(incident_id: IncidentIdParam, new_status: StatusParam,
                                       reason: ReasonParam) -> dict:
        """Step 1 of 2: preview an incident status change. Changes nothing.

        Returns the exact diff and a single-use approval token (expires in 120 s).
        You MUST show the diff to the user and get their explicit confirmation
        before calling confirm_incident_status_update.
        """
        return tools.propose_incident_status_update(incident_id=incident_id, new_status=new_status, reason=reason)

    @mcp.tool(annotations=COMMIT)
    def confirm_incident_status_update(approval_token: TokenParam) -> dict:
        """Step 2 of 2: apply a previously proposed status change.

        Only call this after the user has explicitly approved the diff in this conversation.
        The token is single-use; the change is rejected if the incident changed meanwhile.
        """
        return tools.confirm_incident_status_update(approval_token=approval_token)

    return mcp


def main() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = Settings.from_env()
    if not settings.db_path.exists():
        if not settings.auto_seed:
            log.error("database %s not found; run `sqlite-mcp-seed` first", settings.db_path)
            raise SystemExit(1)
        from sqlite_mcp_guard.seed import seed_database

        log.info("database %s not found; seeding demo data", settings.db_path)
        seed_database(settings.db_path)

    tools = GuardedTools(settings)
    log.info("sqlite-mcp-guard %s serving %s (audit: %s)", __version__, settings.db_path, settings.audit_path)
    build_server(tools).run("stdio")


if __name__ == "__main__":
    main()
