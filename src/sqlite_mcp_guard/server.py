"""MCP adapter: exposes ``GuardedTools`` over stdio or, opt-in, streamable HTTP.

Compatible with both generations of the official ``mcp`` Python SDK (see ``sdk.py``).

stdout is reserved for JSON-RPC frames. Logging goes to stderr and the audit
trail goes to audit.jsonl; there is no ``print`` anywhere in this package.
"""

import argparse
import logging
import sys
from typing import Annotated, Any

from pydantic import BaseModel, Field, ValidationError

from sqlite_mcp_guard import __version__
from sqlite_mcp_guard.audit import summarize_validation_error
from sqlite_mcp_guard.changes import INCIDENT_STATUSES
from sqlite_mcp_guard.config import Settings
from sqlite_mcp_guard.http_guard import TOKEN_ENV, TOKEN_FILE_ENV, HttpConfigError, load_token
from sqlite_mcp_guard.http_transport import DEFAULT_HOST, DEFAULT_PORT, serve
from sqlite_mcp_guard.policy import PolicyError
from sqlite_mcp_guard.sdk import (
    ClientVisibleError,
    Context,
    Server,
    ToolAnnotations,
    set_server_version,
    supports_elicitation,
)
from sqlite_mcp_guard.tools import AskUser, GuardedTools
from sqlite_mcp_guard.untrusted import TOOL_DESCRIPTION_LINE

log = logging.getLogger("sqlite_mcp_guard")

SERVER_INSTRUCTIONS = (
    "Guarded access to a SQLite database. "
    "Read db://guardrails-policy and db://schema first. Use query_readonly for SELECTs only. "
    "Writes, where enabled, are two-step: a propose_* tool returns a diff and token; show the diff "
    "to the user and call the matching confirm_* tool only after they explicitly approve. "
    + TOOL_DESCRIPTION_LINE
)

READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
PROPOSE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
)
COMMIT = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

# Constraints are advertised in the JSON schema via json_schema_extra but
# enforced inside GuardedTools, so out-of-range calls are audited as blocked
# instead of being rejected silently by the framework. The read tools' constraints
# depend on the policy, so build_server() creates those. Integers are strict here as well,
# because the SDK would otherwise turn true into 1 before GuardedTools sees it.
IncidentIdParam = Annotated[
    int, Field(strict=True, description="incidents.incident_id", json_schema_extra={"minimum": 1})
]
StatusParam = Annotated[
    str, Field(description="Target status.", json_schema_extra={"enum": list(INCIDENT_STATUSES)})
]
ReasonParam = Annotated[
    str,
    Field(
        description="Why the status should change (5-500 chars); stored in the audit note.",
        json_schema_extra={"minLength": 5, "maxLength": 500},
    ),
]
TokenParam = Annotated[str, Field(description="approval_token returned by propose_incident_status_update.")]


NoteParam = Annotated[
    str,
    Field(
        description="Plain text of the note (5-1000 chars).",
        json_schema_extra={"minLength": 5, "maxLength": 1000},
    ),
]
NoteTokenParam = Annotated[str, Field(description="approval_token returned by propose_incident_note.")]


class GuardedServer(Server):  # type: ignore[misc]
    """Also audits the calls the SDK refuses itself: unknown tools, missing or mistyped arguments."""

    def __init__(self, tools: GuardedTools) -> None:
        self._guarded_tools = tools
        super().__init__(name="sqlite-mcp-guard", instructions=SERVER_INSTRUCTIONS)
        set_server_version(self, __version__)

    async def call_tool(self, name: str, arguments: dict[str, Any], *context: object) -> object:
        try:
            return await super().call_tool(name, arguments, *context)
        except Exception as exc:
            cause = exc.__cause__
            if isinstance(cause, ClientVisibleError):
                raise  # came from an audited method, which has already recorded it
            reason = summarize_validation_error(cause) if isinstance(cause, ValidationError) else str(exc)
            self._guarded_tools.reject_call(requested_tool=name, arguments=arguments, reason=reason)
            raise


def build_server(tools: GuardedTools) -> Server:
    limits = tools.policy.limits
    table_param = Annotated[
        str,
        Field(
            description="One of the allowlisted tables.",
            json_schema_extra={"enum": list(tools.policy.tables)},
        ),
    ]
    sql_param = Annotated[
        str,
        Field(
            description="A single SQLite SELECT statement over the allowlisted tables.",
            json_schema_extra={"maxLength": limits.max_sql_chars},
        ),
    ]
    limit_param = Annotated[
        int,
        Field(
            strict=True,
            description=f"Max rows to return (1-{limits.max_rows}). A LIMIT in the SQL cannot exceed this.",
            json_schema_extra={"minimum": 1, "maximum": limits.max_rows},
        ),
    ]

    mcp = GuardedServer(tools)

    # ---------------------------------------------------------------- resources
    @mcp.resource(
        "db://schema",
        name="schema",
        description="DDL and descriptions of the allowlisted tables.",
        mime_type="text/plain",
    )
    def schema() -> str:
        return str(tools.schema_resource()["text"])

    @mcp.resource(
        "db://guardrails-policy",
        name="guardrails-policy",
        description="Row caps, read-only defaults and the two-step write workflow.",
        mime_type="text/markdown",
    )
    def guardrails_policy() -> str:
        return str(tools.policy_resource()["text"])

    if tools.has_incident_schema:
        _register_incident_views(mcp, tools)

    # ------------------------------------------------------------------- reads
    @mcp.tool(annotations=READ_ONLY)
    def list_tables() -> dict[str, Any]:
        """List the domain tables you are allowed to query, with descriptions and row counts."""
        return tools.list_tables()

    def describe_table(table_name: str) -> dict[str, Any]:
        """Columns, types, constraints, foreign keys and DDL for one allowlisted table."""
        return tools.describe_table(table_name=table_name)

    describe_table.__annotations__["table_name"] = table_param
    mcp.tool(annotations=READ_ONLY)(describe_table)

    def query_readonly(sql: str, limit: int = limits.default_rows) -> dict[str, Any]:
        return tools.query_readonly(sql=sql, limit=limit)

    query_readonly.__doc__ = f"""Run ONE read-only SELECT against the database.

        Returns columns, rows (as lists), row_count and truncation info. Results are capped
        in rows and bytes. Writes, PRAGMA, ATTACH and internal tables are refused.
        {TOOL_DESCRIPTION_LINE}
        """

    query_readonly.__annotations__.update(sql=sql_param, limit=limit_param)
    mcp.tool(annotations=READ_ONLY)(query_readonly)

    if tools.writes_enabled("incident_status_update"):
        _register_status_update(mcp, tools)
    if tools.writes_enabled("incident_note"):
        _register_note(mcp, tools)
    return mcp


def _register_incident_views(mcp: Server, tools: GuardedTools) -> None:
    @mcp.resource(
        "incidents://{incident_id}",
        name="incident",
        description="One incident with its service, suspected deployment and notes (JSON). "
        + TOOL_DESCRIPTION_LINE,
        mime_type="application/json",
    )
    def incident(incident_id: str) -> str:
        return str(tools.incident_resource(incident_id=incident_id)["text"])

    @mcp.prompt(description="Investigate one incident with read-only tools and report the findings.")
    def triage_incident(incident_id: str) -> str:
        return str(tools.triage_prompt(incident_id=incident_id)["text"])


# ---------------------------------------------------------------------- writes


class ApprovalForm(BaseModel):
    """What the client shows the user. No default, so nothing is approved by just submitting."""

    approve: bool = Field(description="Apply exactly this change?")


def _user_channel(ctx: Context, tools: GuardedTools) -> AskUser | None:
    """A way to ask the user directly, or None if the client or the policy rules it out."""
    if tools.policy.writes.elicitation == "off" or not supports_elicitation(ctx):
        return None

    async def ask(message: str) -> bool:
        answer = await ctx.elicit(message=message, schema=ApprovalForm)
        return answer.action == "accept" and answer.data.approve is True

    return ask


def _register_status_update(mcp: Server, tools: GuardedTools) -> None:
    @mcp.tool(annotations=PROPOSE)
    def propose_incident_status_update(
        incident_id: IncidentIdParam, new_status: StatusParam, reason: ReasonParam
    ) -> dict[str, Any]:
        """Step 1 of 2: preview an incident status change. Changes nothing.

        Returns the exact diff and a single-use approval token (expires in 120 s).
        You MUST show the diff to the user and get their explicit confirmation
        before calling confirm_incident_status_update.
        """
        return tools.propose_incident_status_update(
            incident_id=incident_id, new_status=new_status, reason=reason
        )

    @mcp.tool(annotations=COMMIT)
    async def confirm_incident_status_update(approval_token: TokenParam, ctx: Context) -> dict[str, Any]:
        """Step 2 of 2: apply a previously proposed status change.

        Only call this after the user has explicitly approved the diff in this conversation.
        The token is single-use; the change is rejected if the incident changed meanwhile.
        """
        ask = _user_channel(ctx, tools)
        if ask is None:
            return tools.confirm_incident_status_update(approval_token=approval_token)
        return await tools.confirm_incident_status_update_with_user(approval_token=approval_token, ask=ask)


def _register_note(mcp: Server, tools: GuardedTools) -> None:
    @mcp.tool(annotations=PROPOSE)
    def propose_incident_note(incident_id: IncidentIdParam, note: NoteParam) -> dict[str, Any]:
        """Step 1 of 2: preview a new timeline note on an incident. Changes nothing.

        Returns the exact text and a single-use approval token. You MUST show the note to the
        user and get their explicit confirmation before calling confirm_incident_note.
        """
        return tools.propose_incident_note(incident_id=incident_id, note=note)

    @mcp.tool(annotations=COMMIT)
    async def confirm_incident_note(approval_token: NoteTokenParam, ctx: Context) -> dict[str, Any]:
        """Step 2 of 2: add a previously proposed note.

        Only call this after the user has explicitly approved the note in this conversation.
        The token is single-use and works only for the note it was issued for.
        """
        ask = _user_channel(ctx, tools)
        if ask is None:
            return tools.confirm_incident_note(approval_token=approval_token)
        return await tools.confirm_incident_note_with_user(approval_token=approval_token, ask=ask)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sqlite-mcp-guard",
        description="Guarded SQLite MCP server. The HTTP token comes from "
        f"{TOKEN_ENV} or {TOKEN_FILE_ENV}, never from the command line.",
        # Flags that open the server up must be written out: no "--no" for "--no-auth".
        allow_abbrev=False,
    )
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default=DEFAULT_HOST, help="HTTP bind address (default: loopback)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="HTTP port")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="permit a non-loopback --host; also requires a token",
    )
    parser.add_argument(
        "--no-auth",
        action="store_true",
        help="serve HTTP without a token; loopback only, every local program can then call the tools",
    )
    args = parser.parse_args(argv)
    if args.no_auth and args.transport != "http":
        parser.error("--no-auth applies only to --transport http")
    return args


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if argv[:1] == ["proxy"]:
        from sqlite_mcp_guard.proxy_relay import main as proxy_main

        proxy_main(argv[1:])
        return
    args = _parse_args(argv)
    try:
        settings = Settings.from_env()
        if not settings.db_path.exists():
            if not settings.auto_seed:
                log.error("database %s not found", settings.db_path)
                raise SystemExit(1)
            from sqlite_mcp_guard.seed import seed_database

            log.info("database %s not found; seeding demo data", settings.db_path)
            seed_database(settings.db_path)
        tools = GuardedTools(settings)
    except PolicyError as exc:
        # Never fall back to another policy: it could expose what this one was written to hide.
        log.error("refusing to start: %s", exc)
        raise SystemExit(1) from None

    log.info("sqlite-mcp-guard %s serving %s (audit: %s)", __version__, settings.db_path, settings.audit_path)
    if args.transport == "stdio":
        build_server(tools).run("stdio")
        return
    try:
        # Checked before anything listens: a bad bind or token config never serves a request.
        token = load_token()
        serve(
            build_server(tools),
            tools,
            host=args.host,
            port=args.port,
            token=token,
            allow_remote=args.allow_remote,
            no_auth=args.no_auth,
        )
    except HttpConfigError as exc:
        log.error("refusing to start: %s", exc)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
