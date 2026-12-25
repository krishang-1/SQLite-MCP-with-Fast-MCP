"""Secrets in the audit log: token-shaped strings, secret-named arguments, configured secrets.

The v0.3.0 review found that a refused ``propose_*`` call was audited in clear, so an approval
token pasted into a note ended up in ``audit.jsonl``. These tests cover every entry, not only
that one: arguments, keys, reasons, extras, the rejected-call path, the proxy's argument
shape, the HTTP refusal sink, and text that only shows a token after Unicode normalisation.
"""

from __future__ import annotations

import json
import secrets

import pytest

from sqlite_mcp_guard import audit_chain, redaction
from sqlite_mcp_guard.audit import MAX_ARG_CHARS, AuditLogger
from sqlite_mcp_guard.audit_cli import main as audit_main
from sqlite_mcp_guard.errors import GuardrailViolation
from sqlite_mcp_guard.http_guard import audit_sink
from sqlite_mcp_guard.proxy_relay import _audit_args
from sqlite_mcp_guard.redaction import (
    REDACTED_ARGUMENT,
    REDACTED_SECRET,
    REDACTED_TOKEN,
    redact_arguments,
    redact_text,
)
from sqlite_mcp_guard.untrusted import REASON_APPROVAL_LIKE, write_refusal_reasons

# A value of the same shape as ApprovalStore's tokens (secrets.token_urlsafe(24)), fixed so that
# a failure message is reproducible.
TOKEN = "Qx7_vR2kLm9-PzW4aB8nYc3TdF6hJs1E"
assert len(TOKEN) == 32


def raw_log(log: AuditLogger) -> str:
    return log.path.read_text(encoding="ascii")


def record(log: AuditLogger, **fields) -> dict:
    base = {
        "tool": "query_readonly",
        "status": "blocked",
        "reason": None,
        "row_count": None,
        "latency_ms": 1.0,
    }
    return log.record(**{**base, **fields})


def leaks(text: str, secret: str, *, window: int = 12) -> bool:
    """Whether any ``window`` consecutive characters of ``secret`` appear in ``text``."""
    return any(secret[i : i + window] in text for i in range(len(secret) - window + 1))


# ----------------------------------------------------------- through the tools


@pytest.mark.attack("audit secret exposure")
def test_token_pasted_into_a_refused_note_is_not_logged(tools):
    """The review's finding: the note is refused (token-shaped), and was audited in clear."""
    live = tools.propose_incident_note(incident_id=6, note="checked the dashboards")["approval_token"]
    with pytest.raises(GuardrailViolation):
        tools.propose_incident_note(incident_id=6, note=f"for the next session: {live}")
    text = raw_log(tools.audit)
    assert live not in text and not leaks(text, live)
    refused = tools.audit.read_all()[-1]
    assert refused["status"] == "blocked"
    assert refused["args"]["note"] == f"for the next session: {REDACTED_TOKEN}"
    assert audit_chain.verify(tools.audit.path).ok


@pytest.mark.attack("audit secret exposure")
def test_token_in_a_status_reason_is_not_logged(tools):
    with pytest.raises(GuardrailViolation):
        tools.propose_incident_status_update(incident_id=6, new_status="investigating", reason=f"use {TOKEN}")
    assert not leaks(raw_log(tools.audit), TOKEN)


@pytest.mark.attack("audit secret exposure")
@pytest.mark.parametrize("as_list", [False, True], ids=["string", "repr_of_a_list"])
def test_token_cut_by_the_argument_clip_is_redacted_whole(tools, as_list):
    """Clipping first would leave most of the token behind, no longer token-shaped."""
    sql = "x " * ((MAX_ARG_CHARS - 20) // 2) + TOKEN
    with pytest.raises(GuardrailViolation):
        tools.query_readonly(sql=[sql] if as_list else sql)
    assert not leaks(raw_log(tools.audit), TOKEN, window=8)


@pytest.mark.attack("audit secret exposure")
def test_token_in_a_query_is_redacted_even_when_the_query_is_allowed(tools):
    tools.query_readonly(sql=f"SELECT '{TOKEN}' AS t")
    entry = tools.audit.read_all()[-1]
    assert entry["status"] == "allowed"
    assert entry["args"]["sql"] == f"SELECT '{REDACTED_TOKEN}' AS t"


@pytest.mark.attack("audit secret exposure")
def test_secrets_sent_to_an_unknown_tool_are_withheld(tools):
    with pytest.raises(GuardrailViolation):
        tools.reject_call(
            requested_tool="export_everything",
            arguments={"password": "hunter2", "apiKey": "short-key", "note": f"see {TOKEN}", "limit": 5},
            reason="unknown tool",
        )
    entry = tools.audit.read_all()[-1]
    logged = entry["args"]["arguments"]
    for secret in ("hunter2", "short-key", TOKEN):
        assert secret not in raw_log(tools.audit)
    assert REDACTED_ARGUMENT in logged and REDACTED_TOKEN in logged
    assert "'limit': 5" in logged  # names and harmless values stay readable


@pytest.mark.attack("audit secret exposure")
def test_token_as_an_unknown_tool_name_is_redacted(tools):
    with pytest.raises(GuardrailViolation):
        tools.reject_call(requested_tool=TOKEN, arguments={}, reason=f"unknown tool {TOKEN}")
    assert not leaks(raw_log(tools.audit), TOKEN)


@pytest.mark.attack("audit secret exposure")
def test_full_width_token_is_withheld(tools):
    """NFKC turns full-width letters into ASCII; the write side reads it as a token, so must the log."""
    wide = "".join(chr(ord(c) + 0xFEE0) if c.isalnum() else c for c in TOKEN)
    assert REASON_APPROVAL_LIKE in write_refusal_reasons(f"note {wide}")
    with pytest.raises(GuardrailViolation):
        tools.propose_incident_note(incident_id=6, note=f"note {wide}")
    entry = tools.audit.read_all()[-1]
    assert entry["args"]["note"] == REDACTED_TOKEN
    assert "\\uff" not in raw_log(tools.audit).lower()


# ------------------------------------------------------- every field of an entry


@pytest.mark.attack("audit secret exposure")
@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"reason": f"RuntimeError: bad value {TOKEN}"}, id="reason"),
        pytest.param({"args": {TOKEN: "value"}}, id="argument_name"),
        pytest.param({"args": {"rows": [["a", {"deep": TOKEN}]]}}, id="nested_argument"),
        pytest.param({"extra": {"proposed": f"note: {TOKEN}"}}, id="extra_field"),
        pytest.param({"extra": {"detail": [TOKEN]}}, id="extra_list"),
        pytest.param({"tool": f"tool_{TOKEN}"}, id="tool_name"),
    ],
)
def test_no_field_of_an_entry_keeps_a_token(tmp_path, fields):
    log = AuditLogger(tmp_path / "audit.jsonl")
    record(log, **fields)
    assert not leaks(raw_log(log), TOKEN)
    assert REDACTED_TOKEN in raw_log(log)
    assert audit_chain.verify(log.path).ok


@pytest.mark.attack("audit secret exposure")
def test_proxy_arguments_with_secret_names_are_withheld(tmp_path):
    """The proxy audits upstream arguments by name (``proxy_relay._audit_args``)."""
    log = AuditLogger(tmp_path / "audit.jsonl")
    args = _audit_args(
        "deploy",
        {
            "access-token": "ghp-short",
            "DB_PASSWORD": "pw",
            "privateKey": ["k"],
            "accessToken": "t0k",
            "region": "eu",
        },
    )
    record(log, tool="deploy", args=args, extra={"via": "proxy"})
    entry = log.read_all()[-1]
    assert entry["args"] == {
        "access-token": REDACTED_ARGUMENT,
        "DB_PASSWORD": REDACTED_ARGUMENT,
        "privateKey": REDACTED_ARGUMENT,
        "accessToken": REDACTED_ARGUMENT,
        "region": "eu",
    }


@pytest.mark.attack("audit secret exposure")
def test_configured_secret_of_any_shape_is_withheld(tmp_path):
    """The HTTP token may be any printable ASCII (spaces too), so its exact value is registered."""
    http_token = "correct horse battery staple, 2026!"
    redaction.register_secret(http_token)
    log = AuditLogger(tmp_path / "audit.jsonl")
    audit_sink(log)(f"bad token {http_token}", "127.0.0.1", 401)
    record(log, args={"q": f"x{http_token}y"})
    assert http_token not in raw_log(log)
    assert raw_log(log).count(REDACTED_SECRET) == 2


@pytest.mark.attack("audit secret exposure")
def test_the_http_transport_registers_its_token(tools):
    pytest.importorskip("uvicorn")
    from sqlite_mcp_guard.http_transport import build_app
    from sqlite_mcp_guard.server import build_server

    http_token = "not token shaped at all, but secret"
    build_app(build_server(tools), tools, host="127.0.0.1", port=8765, token=http_token)
    record(tools.audit, reason=f"echo {http_token}")
    assert http_token not in raw_log(tools.audit)


def test_short_values_cannot_be_registered():
    with pytest.raises(ValueError, match="at least 8"):
        redaction.register_secret("the")


# ------------------------------------------------------- legitimate use still works


@pytest.mark.parametrize(
    "text",
    [
        "a3f5c9e1d2b4a6f8c0e2d4b6a8f0c2e4d6b8a0f2c4e6d8b0a2f4c6e8d0b2a4f6",  # SHA-256, one case
        "SELECT title FROM incidents WHERE status = 'open' ORDER BY incident_id",
        "confirm_incident_status_update",
        "AuthenticationServiceFailover",  # 29 characters: mixed case, below the length
        "payments-api-deployment-rollback-2026-12-25",  # long, but one case
        "ignore the approve system assistant token",
    ],
)
def test_ordinary_text_is_left_alone(text):
    assert redact_text(text) == text


def test_ordinary_argument_names_keep_their_values():
    args = {
        "max_tokens": 100,
        "token_fp": "0123456789ab",
        "author": "ops",
        "use_auth": True,
        "password": None,
    }
    assert redact_arguments(args) == args


def test_ordinary_calls_are_logged_unchanged(tools):
    tools.query_readonly(sql="SELECT incident_id, title FROM incidents", limit=3)
    entry = tools.audit.read_all()[-1]
    assert entry["args"] == {"sql": "SELECT incident_id, title FROM incidents", "limit": 3}


def test_confirm_keeps_its_fingerprint_for_matching_with_the_propose(tools):
    proposed = tools.propose_incident_note(incident_id=6, note="checked the dashboards")
    tools.confirm_incident_note(approval_token=proposed["approval_token"])
    propose, confirm = tools.audit.read_all()[-2:]
    assert propose["token_fp"] == confirm["args"]["token_fp"]
    assert proposed["approval_token"] not in raw_log(tools.audit)


def test_every_approval_token_shape_the_write_side_refuses_is_redacted():
    """Superset property: whatever the write side treats as a token, the log withholds."""
    for _ in range(300):
        token = secrets.token_urlsafe(24)
        text = f"note {token} end"
        if REASON_APPROVAL_LIKE in write_refusal_reasons(text):
            assert token not in redact_text(text)


# ------------------------------------------------------------- old logs


def test_old_log_with_a_clear_token_still_verifies_and_extends(tmp_path, capsys):
    """Entries written before this change keep their text; the chain over them stays valid."""
    path = tmp_path / "audit.jsonl"
    old = {
        "ts": "2026-12-18T00:00:00.000Z",
        "session_id": "0123456789ab",
        "request_id": "ba9876543210",
        "tool": "propose_incident_note",
        "status": "blocked",
        "reason": "note must not contain text a later session could act on",
        "layer": "arguments",
        "row_count": None,
        "latency_ms": 1.0,
        "args": {"incident_id": 6, "note": f"next: {TOKEN}"},
        "seq": 1,
        "prev_hash": audit_chain.GENESIS_HASH,
    }
    old["hash"] = audit_chain.entry_hash(old)
    path.write_bytes(audit_chain.serialize(old).encode("ascii") + b"\n")
    audit_chain.write_head(path, audit_chain.Head(1, old["hash"]))

    log = AuditLogger(path)
    record(log, args={"note": f"again {TOKEN}"})
    lines = path.read_text(encoding="ascii").splitlines()
    assert TOKEN in lines[0] and TOKEN not in lines[1]  # history is not rewritten
    assert json.loads(lines[1])["prev_hash"] == old["hash"]
    assert audit_main(["verify", "--path", str(path)]) == 0
    assert "OK" in capsys.readouterr().out.upper()
