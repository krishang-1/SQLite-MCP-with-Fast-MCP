"""``sqlite-mcp-audit``: verify the audit log's hash chain and summarise its contents.

    sqlite-mcp-audit verify [--path audit.jsonl] [--expect-head HASH]
    sqlite-mcp-audit report [--path audit.jsonl] [--json]

Exit codes: 0 ok, 1 verification failed, 2 no audit log found.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from sqlite_mcp_guard import audit_chain
from sqlite_mcp_guard.config import Settings


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile: always a value that was actually observed."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


def build_report(log_path: Path) -> dict[str, Any]:
    by_tool: dict[str, Counter[str]] = {}
    reasons: Counter[str] = Counter()
    latencies: dict[str, list[float]] = {}
    mutations: list[dict[str, Any]] = []
    sessions: set[str] = set()
    unreadable = 0
    total = 0
    for _, _, line in audit_chain.iter_lines(log_path):
        try:
            entry = json.loads(line)
            tool, status = str(entry["tool"]), str(entry["status"])
            latency = float(entry["latency_ms"])
        except (ValueError, KeyError, TypeError, RecursionError):
            unreadable += 1
            continue
        total += 1
        sessions.add(str(entry.get("session_id")))
        by_tool.setdefault(tool, Counter())[status] += 1
        latencies.setdefault(tool, []).append(latency)
        if status == "blocked":
            reasons[str(entry.get("reason"))] += 1
        if entry.get("mutation"):
            mutations.append({"ts": entry.get("ts"), "seq": entry.get("seq"), "mutation": entry["mutation"]})
    every_latency = [v for values in latencies.values() for v in values]
    return {
        "entries": total,
        "sessions": len(sessions),
        "unreadable_lines": unreadable,
        "latency_ms": {"p50": percentile(every_latency, 0.5), "p95": percentile(every_latency, 0.95)},
        "tools": {
            tool: {
                "allowed": counts["allowed"],
                "blocked": counts["blocked"],
                "error": counts["error"],
                "p50_ms": percentile(latencies[tool], 0.5),
                "p95_ms": percentile(latencies[tool], 0.95),
            }
            for tool, counts in sorted(by_tool.items())
        },
        "top_block_reasons": [{"reason": r, "count": n} for r, n in reasons.most_common(10)],
        "mutations": mutations,
    }


def _safe(value: object, width: int = 100) -> str:
    """Escape non-printable characters.

    Block reasons quote attacker-chosen SQL. Printed raw, an embedded ANSI sequence could
    rewrite what the person reading the report sees.
    """
    text = "".join(
        c if c.isascii() and c.isprintable() else c.encode("unicode_escape").decode() for c in str(value)
    )
    return text if len(text) <= width else text[: width - 3] + "..."


def format_report(report: dict[str, Any]) -> str:
    lines = [f"Entries: {report['entries']} in {report['sessions']} session(s)"]
    if report["unreadable_lines"]:
        lines.append(f"Unreadable lines: {report['unreadable_lines']} (run `sqlite-mcp-audit verify`)")
    lines += ["", f"{'tool':<36}{'allowed':>8}{'blocked':>8}{'error':>7}{'p50 ms':>9}{'p95 ms':>9}"]
    for tool, r in report["tools"].items():
        lines.append(
            f"{_safe(tool, 35):<36}{r['allowed']:>8}{r['blocked']:>8}{r['error']:>7}"
            f"{r['p50_ms']:>9.2f}{r['p95_ms']:>9.2f}"
        )
    lines += ["", "Top block reasons:"]
    lines += [f"  {r['count']:>5}  {_safe(r['reason'])}" for r in report["top_block_reasons"]] or ["  none"]
    lines += ["", "Committed writes:"]
    lines += [
        f"  {_safe(m['ts'])}  seq {_safe(m['seq'])}  {_safe(m['mutation'])}" for m in report["mutations"]
    ] or ["  none"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sqlite-mcp-audit", description="Inspect the MCP audit log.")
    sub = parser.add_subparsers(dest="command", required=True)
    verify_cmd = sub.add_parser("verify", help="check the hash chain across all rotated files")
    verify_cmd.add_argument("--expect-head", metavar="HASH", help="head hash you recorded somewhere else")
    report_cmd = sub.add_parser("report", help="summarise calls, refusals, latency and writes")
    report_cmd.add_argument("--json", action="store_true", help="machine-readable output")
    for cmd in (verify_cmd, report_cmd):
        cmd.add_argument("--path", type=Path, help="audit log (default: SQLITE_MCP_AUDIT_PATH)")
    ns = parser.parse_args(argv)

    path = (ns.path or Settings.from_env().audit_path).resolve()
    if not audit_chain.all_segments(path) and audit_chain.read_head(path) is None:
        sys.stderr.write(f"no audit log at {path}\n")
        return 2

    if ns.command == "report":
        report = build_report(path)
        sys.stdout.write((json.dumps(report, indent=2) if ns.json else format_report(report)) + "\n")
        return 0

    result = audit_chain.verify(path, expect_head=ns.expect_head)
    if result.ok:
        sys.stdout.write(
            f"OK: {result.entries} entries in {result.segments} file(s)\n"
            f"head: seq {result.head.seq} {result.head.hash}\n"
        )
        return 0
    seq = f" at seq {result.bad_seq}" if result.bad_seq is not None else ""
    where = f" ({result.location})" if result.location else ""
    sys.stdout.write(f"FAILED{seq}{where}: {result.problem}\n{result.entries} earlier entries verified\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
