"""Hash chain over the JSONL audit log: hashing, segment discovery, verification.

Each entry carries ``seq``, ``prev_hash`` and ``hash``, where ``hash`` is the
SHA-256 of the entry's canonical JSON without the ``hash`` field. Editing,
inserting, deleting or reordering a line breaks the chain at that line.

A chain alone cannot show that its *last* lines were removed, so the newest
``seq``/``hash`` pair is also kept in a small head file next to the log.

This is tamper-*evident*, not tamper-proof. The hashes are not keyed, so
someone who can rewrite the log and the head file can rebuild both. To defend
against that, record the head hash somewhere else and pass it to
``sqlite-mcp-audit verify --expect-head``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class Head:
    seq: int
    hash: str


GENESIS = Head(0, GENESIS_HASH)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    segments: int
    head: Head
    problem: str | None = None
    bad_seq: int | None = None
    location: str | None = None


def serialize(entry: dict[str, Any]) -> str:
    """One log line. ASCII-only, so no argument (e.g. a lone surrogate) can make the write fail."""
    return json.dumps(entry, default=str)


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


# ------------------------------------------------------------------ files


def head_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".head")


def lock_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".lock")


def rotated_segments(log_path: Path) -> list[Path]:
    """Rotated files (``audit.000001.jsonl``, ...) oldest first, without the active log."""
    pattern = re.compile(re.escape(log_path.stem) + r"\.(\d{6,})" + re.escape(log_path.suffix))
    found = []
    if log_path.parent.is_dir():
        for p in log_path.parent.iterdir():
            m = pattern.fullmatch(p.name)
            if m:
                found.append((int(m.group(1)), p))
    return [p for _, p in sorted(found)]


def next_segment_path(log_path: Path) -> Path:
    existing = rotated_segments(log_path)
    last = int(existing[-1].name[len(log_path.stem) + 1 :].split(".")[0]) if existing else 0
    return log_path.with_name(f"{log_path.stem}.{last + 1:06d}{log_path.suffix}")


def all_segments(log_path: Path) -> list[Path]:
    return rotated_segments(log_path) + ([log_path] if log_path.exists() else [])


def iter_lines(log_path: Path) -> Iterator[tuple[Path, int, str]]:
    for segment in all_segments(log_path):
        with segment.open(encoding="utf-8", errors="replace", newline="\n") as fh:
            for number, line in enumerate(fh, start=1):
                yield segment, number, line.rstrip("\n")


def read_head(log_path: Path) -> Head | None:
    try:
        raw = json.loads(head_path(log_path).read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None
    return _as_head(raw)


def write_head(log_path: Path, head: Head) -> None:
    head_path(log_path).write_text(json.dumps({"seq": head.seq, "hash": head.hash}), encoding="ascii")


def _as_head(raw: object) -> Head | None:
    if isinstance(raw, dict) and type(raw.get("seq")) is int and isinstance(raw.get("hash"), str):
        return Head(raw["seq"], raw["hash"])
    return None


def parse_line_head(line: str) -> Head | None:
    try:
        return _as_head(json.loads(line))
    except (ValueError, RecursionError):
        return None


# ----------------------------------------------------------- verification


def verify(log_path: Path, *, expect_head: str | None = None) -> VerifyResult:
    """Walk every segment and report the first entry that breaks the chain."""
    prev = GENESIS
    entries = 0
    segments = len(all_segments(log_path))
    recorded = read_head(log_path)
    seen_recorded_head = recorded == GENESIS

    def fail(problem: str, seq: int | None = None, location: str | None = None) -> VerifyResult:
        return VerifyResult(False, entries, segments, prev, problem, seq, location)

    for segment, number, line in iter_lines(log_path):
        where = f"{segment.name}:{number}"
        expected_seq = prev.seq + 1
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            return fail("line is not valid JSON", expected_seq, where)
        current = _as_head(entry)
        if current is None:
            return fail("entry has no seq/hash", expected_seq, where)
        # Re-serialising must give back the same text. Otherwise a duplicate key could show one
        # value to a human and another to the parser, with a hash that still matches.
        if serialize(entry) != line:
            return fail("line was edited (not in the form the logger writes)", expected_seq, where)
        if entry_hash(entry) != current.hash:
            return fail("entry was edited (hash does not match its content)", expected_seq, where)
        if current.seq != expected_seq:
            return fail(
                f"expected seq {expected_seq}, found {current.seq} (entry deleted, inserted or reordered)",
                expected_seq,
                where,
            )
        if entry.get("prev_hash") != prev.hash:
            return fail("prev_hash does not match the previous entry", expected_seq, where)
        prev = current
        entries += 1
        seen_recorded_head = seen_recorded_head or current == recorded

    if recorded is None and entries:
        return fail(
            "head file is missing or unreadable, so removal of the newest entries cannot be ruled out"
        )
    if recorded is not None and not seen_recorded_head:
        return fail(f"newest entries are missing (head file records seq {recorded.seq})", prev.seq + 1)
    if expect_head is not None and prev.hash != expect_head.strip().lower():
        return fail("head hash differs from --expect-head")
    return VerifyResult(True, entries, segments, prev)
