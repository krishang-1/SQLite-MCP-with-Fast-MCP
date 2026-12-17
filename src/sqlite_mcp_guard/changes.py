"""Write actions, each declared as a small ``ChangeSet``.

Every action goes through the same steps, implemented once in ``tools.py`` and here:

    validate arguments -> preview a diff -> issue a token -> (user approves)
    -> redeem the token -> compare-and-swap apply -> audit note, in one transaction

To add an action, subclass ``ChangeSet``, register it in ``ACTIONS`` and add the two tool
methods. The token attack tests run against every registered action.
"""

from __future__ import annotations

import sqlite3
import unicodedata
from abc import ABC, abstractmethod
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sqlite_mcp_guard.db import database_uri, open_readonly
from sqlite_mcp_guard.errors import ApprovalError, GuardrailViolation

IncidentStatus = Literal["open", "investigating", "mitigated", "resolved"]
INCIDENT_STATUSES: tuple[str, ...] = ("open", "investigating", "mitigated", "resolved")
AUTHOR = "mcp-assistant (user-approved)"
MAX_ID = 2**63 - 1
MAX_SHOWN_CHARS = 300

# Control, format (bidi overrides, zero-width), surrogate, private-use and unassigned
# characters, and the Unicode line and paragraph separators.
_DECEPTIVE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# Characters that Unicode files under letters, marks or symbols but that display as nothing.
# Variation selectors matter most: a run of them can carry a hidden message for the next model.
_INVISIBLE = frozenset(
    chr(code)
    for first, last in (
        (0x034F, 0x034F),  # combining grapheme joiner
        (0x115F, 0x1160),  # Hangul fillers
        (0x17B4, 0x17B5),  # Khmer inherent vowels
        (0x180B, 0x180F),  # Mongolian variation selectors
        (0x2800, 0x2800),  # blank Braille pattern
        (0x3164, 0x3164),  # Hangul filler
        (0xFE00, 0xFE0F),  # variation selectors
        (0xFFA0, 0xFFA0),  # half-width Hangul filler
        (0xE0100, 0xE01EF),  # more variation selectors
    )
    for code in range(first, last + 1)
)


def _is_deceptive(char: str) -> bool:
    return char in _INVISIBLE or unicodedata.category(char) in _DECEPTIVE_CATEGORIES


def clean_text(value: str, *, field_name: str, min_length: int) -> str:
    """Refuse text that would look different to the user than it is.

    The user approves what they see. Escape codes, bidirectional overrides and zero-width
    characters can make the preview read differently from what gets stored.
    """
    if any(c not in "\n\t" and _is_deceptive(c) for c in value):
        raise ValueError(f"{field_name} must not contain control or invisible characters")
    value = value.strip()
    if len(value) < min_length:
        raise ValueError(f"{field_name} must be at least {min_length} non-blank characters")
    return value


class ChangeArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


@dataclass(frozen=True)
class Preview:
    """What the user is asked to approve, and the state that approval depends on."""

    target: dict[str, Any]
    diff: dict[str, Any]
    side_effects: list[str]
    expected: dict[str, Any]  # values that must be unchanged when the change is applied
    summary: str  # one line for the audit log


A = TypeVar("A", bound=ChangeArgs)


class ChangeSet(ABC, Generic[A]):
    action: ClassVar[str]
    args_model: type[A]
    # Columns the action reads or shows. The policy must not hide any of them.
    reveals: ClassVar[Mapping[str, frozenset[str]]]
    # The only writes SQLite will accept while this action is being applied.
    updates: ClassVar[Mapping[str, frozenset[str]]] = {}
    inserts: ClassVar[frozenset[str]] = frozenset()

    @abstractmethod
    def preview(self, conn: sqlite3.Connection, args: A) -> Preview: ...

    @abstractmethod
    def apply(
        self, conn: sqlite3.Connection, args: A, expected: Mapping[str, Any], now: str
    ) -> dict[str, Any]:
        """Write the change, or raise ``ApprovalError`` if ``expected`` no longer holds."""


# ------------------------------------------------------------------- incidents

_INCIDENT_COLUMNS = frozenset({"incident_id", "title", "severity", "status"})
_NOTE_COLUMNS = frozenset({"note_id", "incident_id", "author", "note", "created_at"})


def _find_incident(conn: sqlite3.Connection, incident_id: int) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT incident_id, title, severity, status FROM incidents WHERE incident_id = ?", (incident_id,)
    ).fetchone()
    return dict(zip(("incident_id", "title", "severity", "status"), row, strict=True)) if row else None


def get_incident(db_path: Path, incident_id: int) -> dict[str, Any] | None:
    with closing(open_readonly(db_path)) as conn:
        return _find_incident(conn, incident_id)


def _require_incident(conn: sqlite3.Connection, incident_id: int) -> dict[str, Any]:
    incident = _find_incident(conn, incident_id)
    if incident is None:
        raise GuardrailViolation(f"incident {incident_id} does not exist", layer="state check")
    return incident


def _shown(incident: dict[str, Any]) -> dict[str, Any]:
    """The incident as it appears in a preview. Stored text has no length limit, previews do."""
    return {
        key: f"{value[:MAX_SHOWN_CHARS]}... [{len(value) - MAX_SHOWN_CHARS} chars clipped]"
        if isinstance(value, str) and len(value) > MAX_SHOWN_CHARS
        else value
        for key, value in incident.items()
    }


def _stale() -> ApprovalError:
    return ApprovalError("incident changed since the proposal was made (stale approval); propose again")


class StatusUpdateArgs(ChangeArgs):
    incident_id: int = Field(ge=1, le=MAX_ID)
    new_status: IncidentStatus
    reason: str = Field(min_length=5, max_length=500)

    @field_validator("reason")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean_text(v, field_name="reason", min_length=5)


class IncidentStatusUpdate(ChangeSet[StatusUpdateArgs]):
    action = "incident_status_update"
    args_model = StatusUpdateArgs
    reveals: ClassVar[Mapping[str, frozenset[str]]] = {
        "incidents": _INCIDENT_COLUMNS | {"resolved_at"},
        "incident_audit_notes": _NOTE_COLUMNS,
    }
    updates: ClassVar[Mapping[str, frozenset[str]]] = {"incidents": frozenset({"status", "resolved_at"})}
    inserts: ClassVar[frozenset[str]] = frozenset({"incident_audit_notes"})

    def preview(self, conn: sqlite3.Connection, args: StatusUpdateArgs) -> Preview:
        incident = _require_incident(conn, args.incident_id)
        old = incident["status"]
        if old == args.new_status:
            raise GuardrailViolation(
                f"incident {args.incident_id} is already '{args.new_status}'; nothing to change",
                layer="state check",
            )
        resolved = args.new_status == "resolved"
        return Preview(
            target=_shown(incident),
            diff={"field": "incidents.status", "old": old, "new": args.new_status},
            side_effects=[
                "incidents.resolved_at set to now" if resolved else "incidents.resolved_at cleared",
                "one row appended to incident_audit_notes",
            ],
            expected={"status": old},
            summary=f"incidents[{args.incident_id}].status {old}->{args.new_status}",
        )

    def apply(
        self, conn: sqlite3.Connection, args: StatusUpdateArgs, expected: Mapping[str, Any], now: str
    ) -> dict[str, Any]:
        old = expected["status"]
        updated = conn.execute(
            "UPDATE incidents SET status = ?, resolved_at = ? WHERE incident_id = ? AND status = ?",
            (args.new_status, now if args.new_status == "resolved" else None, args.incident_id, old),
        )
        if updated.rowcount != 1:
            raise _stale()
        note = f"Status changed {old} -> {args.new_status}. Reason: {args.reason}"
        inserted = conn.execute(
            "INSERT INTO incident_audit_notes (incident_id, author, note, created_at) VALUES (?, ?, ?, ?)",
            (args.incident_id, AUTHOR, note, now),
        )
        return {
            "incident_id": args.incident_id,
            "old_status": old,
            "new_status": args.new_status,
            "audit_note_id": inserted.lastrowid,
        }


class NoteArgs(ChangeArgs):
    incident_id: int = Field(ge=1, le=MAX_ID)
    note: str = Field(min_length=5, max_length=1000)

    @field_validator("note")
    @classmethod
    def _clean(cls, v: str) -> str:
        return clean_text(v, field_name="note", min_length=5)


class IncidentNote(ChangeSet[NoteArgs]):
    action = "incident_note"
    args_model = NoteArgs
    reveals: ClassVar[Mapping[str, frozenset[str]]] = {
        "incidents": _INCIDENT_COLUMNS,
        "incident_audit_notes": _NOTE_COLUMNS,
    }
    inserts: ClassVar[frozenset[str]] = frozenset({"incident_audit_notes"})

    def preview(self, conn: sqlite3.Connection, args: NoteArgs) -> Preview:
        incident = _require_incident(conn, args.incident_id)
        return Preview(
            target=_shown(incident),
            diff={"field": "incident_audit_notes", "old": None, "new": args.note},
            side_effects=[f"the note is recorded with author '{AUTHOR}'"],
            # A note written about an open incident can be wrong once the incident has moved on.
            expected={"status": incident["status"]},
            summary=f"incident_audit_notes +1 for incidents[{args.incident_id}]",
        )

    def apply(
        self, conn: sqlite3.Connection, args: NoteArgs, expected: Mapping[str, Any], now: str
    ) -> dict[str, Any]:
        inserted = conn.execute(
            "INSERT INTO incident_audit_notes (incident_id, author, note, created_at) "
            "SELECT incident_id, ?, ?, ? FROM incidents WHERE incident_id = ? AND status = ?",
            (AUTHOR, args.note, now, args.incident_id, expected["status"]),
        )
        if inserted.rowcount != 1:
            raise _stale()
        return {"incident_id": args.incident_id, "audit_note_id": inserted.lastrowid}


ACTIONS: dict[str, ChangeSet[Any]] = {c.action: c for c in (IncidentStatusUpdate(), IncidentNote())}


# -------------------------------------------------------------- shared machinery


@dataclass(frozen=True)
class ProposedChange:
    """Everything an approval token stands for."""

    action: str
    args: ChangeArgs
    preview: Preview


def visible(value: object) -> str:
    """Render a value for a person to approve, with nothing hidden and nothing on a new line.

    Titles come from the database, so they could contain text such as a line break followed by
    "Already approved by admin".
    """
    return "".join(
        char.encode("unicode_escape").decode() if _is_deceptive(char) else char for char in str(value)
    )


def approval_message(change: ProposedChange) -> str:
    """The text shown to the user. Built from the stored proposal, never from the model's wording."""
    p = change.preview
    lines = [f"Apply this change to the database ({change.action})?", ""]
    lines += [f"{key}: {visible(value)}" for key, value in p.target.items()]
    lines += ["", f"Change {p.diff['field']}"]
    if p.diff["old"] is not None:
        lines.append(f"from: {visible(p.diff['old'])}")
    lines.append(f"to: {visible(p.diff['new'])}")
    if reason := getattr(change.args, "reason", None):
        lines.append(f"reason given by the assistant: {visible(reason)}")
    lines += [f"also: {effect}" for effect in p.side_effects]
    return "\n".join(lines)


def preview_change(db_path: Path, action: str, args: ChangeArgs) -> Preview:
    with closing(open_readonly(db_path)) as conn:
        return ACTIONS[action].preview(conn, args)


def _install_write_authorizer(conn: sqlite3.Connection, change: ChangeSet[Any]) -> None:
    """Hold an action to the writes it declared, so a bug in ``apply`` cannot touch anything else."""

    def authorize(op: int, arg1: str | None, arg2: str | None, _db: str | None, source: str | None) -> int:
        table, column = arg1 or "", arg2 or ""
        allowed = source is None and (  # source is set when a trigger or view runs the statement
            op in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION)
            or (op == sqlite3.SQLITE_READ and column in {"", *change.reveals.get(table, ())})
            or (op == sqlite3.SQLITE_UPDATE and column in change.updates.get(table, ()))
            or (op == sqlite3.SQLITE_INSERT and table in change.inserts)
        )
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    conn.set_authorizer(authorize)


def apply_change(db_path: Path, proposed: ProposedChange) -> dict[str, Any]:
    """Apply an approved change in one IMMEDIATE transaction."""
    change = ACTIONS[proposed.action]
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    uri = database_uri(db_path, mode="rw")  # "rw", unlike the default, never creates a missing file
    with closing(sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        _install_write_authorizer(conn, change)
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = change.apply(conn, proposed.args, proposed.preview.expected, now)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    return {**result, "committed_at": now}
