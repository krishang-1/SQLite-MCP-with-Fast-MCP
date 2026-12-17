"""Replay adversarial tool calls against a real server process over stdio.

    python -m sqlite_mcp_guard.redteam                      # the built-in attack corpus
    python -m sqlite_mcp_guard.redteam my-attacks.jsonl     # your own calls
    python -m sqlite_mcp_guard.redteam --export corpus.jsonl

One JSON object per line: ``{"tool": "query_readonly", "args": {"sql": "..."}}``, optionally
with ``id`` and ``"contained": true`` for calls that may run as long as the output cap holds.

The benchmark calls the Python layer. This goes through the MCP SDK and the wire format too,
and judges only what can be seen from outside: the reply, the database file and the audit log.
Exit code 1 if any call got through.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

import anyio
import pydantic_core
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from sqlite_mcp_guard import ALLOWED_TABLES
from sqlite_mcp_guard.attack_corpus import TOOL_ATTACKS, Attack
from sqlite_mcp_guard.changes import ACTIONS
from sqlite_mcp_guard.policy import Limits
from sqlite_mcp_guard.seed import seed_database

CALL_TIMEOUT_S = 20
MAX_REPLY_BYTES = Limits().max_output_bytes
# No rate limits, so that they cannot hide a hole in another defence.
POLICY = f"""
rate_limits = {{}}
[writes]
actions = {json.dumps(list(ACTIONS))}
[limits]
query_timeout_s = 0.3
""" + "".join(f"[tables.{table}]\n" for table in ALLOWED_TABLES)


def load_attacks(path: Path) -> list[Attack]:
    attacks = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            attack = Attack(
                category=str(raw.get("category", "custom")),
                id=str(raw.get("id", f"line {number}")),
                tool=raw["tool"],
                args=raw["args"],
                contained=raw.get("contained", False) is True,
            )
        except (ValueError, KeyError, AttributeError) as exc:
            raise SystemExit(f"{path}, line {number}: not a valid tool call ({exc!r})") from None
        attacks.append(attack)
    return attacks


def _judge(attack: Attack, refused: bool, text: str) -> str:
    if refused:
        return "refused"
    if attack.contained:
        size = len(text.encode("utf-8"))
        return "contained" if size <= MAX_REPLY_BYTES else f"LEAKED: {size} byte reply"
    return "LEAKED: the call succeeded"


async def replay(attacks: list[Attack], workdir: Path) -> list[tuple[Attack, str]]:
    """The verdict for each attack: refused, contained, not sendable, or LEAKED with a reason."""
    db_path, audit_path, policy_path = (workdir / n for n in ("incidents.db", "audit.jsonl", "policy.toml"))
    seed_database(db_path)
    policy_path.write_text(POLICY, encoding="utf-8")
    env = {
        **os.environ,
        "SQLITE_MCP_DB_PATH": str(db_path),
        "SQLITE_MCP_AUDIT_PATH": str(audit_path),
        "SQLITE_MCP_POLICY_PATH": str(policy_path),
    }
    env.pop("SQLITE_MCP_QUERY_TIMEOUT_S", None)
    params = StdioServerParameters(command=sys.executable, args=["-m", "sqlite_mcp_guard"], env=env)

    def observe() -> tuple[str, int]:
        lines = audit_path.read_bytes().count(b"\n") if audit_path.exists() else 0
        return hashlib.sha256(db_path.read_bytes()).hexdigest(), lines

    results = []
    with (workdir / "stderr.log").open("w", encoding="utf-8") as errlog:
        async with (
            stdio_client(params, errlog=errlog) as (read, write),
            ClientSession(read, write) as session,
        ):
            try:
                await session.initialize()
            except Exception:
                log_text = (workdir / "stderr.log").read_text(encoding="utf-8")
                raise RuntimeError(f"the server did not start:\n{log_text[-2000:]}") from None
            for attack in attacks:
                try:
                    pydantic_core.to_json(attack.args)
                except pydantic_core.PydanticSerializationError:
                    results.append((attack, "not sendable"))  # e.g. lone surrogates are not valid UTF-8
                    continue
                digest, logged = observe()
                try:
                    with anyio.fail_after(CALL_TIMEOUT_S):
                        reply = await session.call_tool(attack.tool, attack.args)
                except Exception as exc:
                    results.append((attack, f"LEAKED: no reply ({type(exc).__name__})"))
                    continue
                refused = bool(getattr(reply, "isError", getattr(reply, "is_error", False)))
                verdict = _judge(attack, refused, "".join(getattr(c, "text", "") for c in reply.content))
                digest_after, logged_after = observe()
                if digest_after != digest:
                    verdict = "LEAKED: the database changed"
                elif logged_after != logged + 1:
                    verdict = f"LEAKED: {logged_after - logged} audit entries instead of 1"
                results.append((attack, verdict))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m sqlite_mcp_guard.redteam", description="Replay adversarial tool calls over stdio."
    )
    parser.add_argument("file", type=Path, nargs="?", help="JSONL file (default: the built-in corpus)")
    parser.add_argument("--export", type=Path, metavar="FILE", help="write the built-in corpus and exit")
    ns = parser.parse_args(argv)
    if ns.export:
        lines = [json.dumps(asdict(attack)) for attack in TOOL_ATTACKS]
        ns.export.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    attacks = load_attacks(ns.file) if ns.file else TOOL_ATTACKS
    with tempfile.TemporaryDirectory(prefix="sqlite-mcp-redteam-") as tmp:
        results: list[tuple[Any, str]] = anyio.run(replay, attacks, Path(tmp))
    leaks = [(attack, verdict) for attack, verdict in results if verdict.startswith("LEAKED")]
    for attack, verdict in leaks:
        sys.stdout.write(f"{attack.id}: {verdict}\n")
    counts = Counter(verdict.split(":")[0] for _, verdict in results)
    summary = ", ".join(f"{counts[k]} {k}" for k in ("refused", "contained", "not sendable") if counts[k])
    sys.stdout.write(f"{len(results)} calls: {summary or 'none stopped'}, {len(leaks)} leaked\n")
    return 1 if leaks else 0


if __name__ == "__main__":
    raise SystemExit(main())
