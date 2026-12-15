"""Guardrailed SQLite MCP server."""

__version__ = "0.1.0"

ALLOWED_TABLES: tuple[str, ...] = (
    "services",
    "deployments",
    "incidents",
    "incident_audit_notes",
)
