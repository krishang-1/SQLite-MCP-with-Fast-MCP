# Backlog

Priority order. An item is ticked only when its tests pass under both mcp 1.x and 2.x.

- [x] **M0: Windows baseline.** Suite green on Windows under both mcp versions; CI workflow.
- [x] **M1: Code quality gates.** ruff (lint + format), mypy, `py.typed`, both in CI.
- [x] **M2: Tamper-evident audit log.** Hash chain, `sqlite-mcp-audit verify` / `report`, rotation.
- [x] **M3: Fuzzing the validator.** Hypothesis property tests, new handwritten attacks.
- [x] **M4: Benchmark report.** `python -m sqlite_mcp_guard.bench`, per-layer attribution, generated README section.
- [x] **M5: Per-tool rate limiting.** Token buckets, audited refusals, injectable clock.
- [x] **M6: Policy file.** `policy.toml`, per-table column rules enforced in AST and authorizer.
- [x] **M7: Declarative write actions.** Change-set registry, `propose_incident_note`.
- [x] **M8: MCP polish.** `triage_incident` prompt, `incidents://{incident_id}` template, elicitation if viable.
- [x] **M9: Docs.** ARCHITECTURE, SECURITY, CHANGELOG, README refresh, captured demo transcript.
- [x] **M10: Release hygiene.** 0.2.0, `uv.lock`, wheel build, entry-point smoke test.
- [ ] **Final: skeptical security review** of the whole night's work.

## Stretch (only after M0-M10)

- [declined: would refuse cheap joins with a LIMIT, and the 2 s budget already stops the expensive ones; see ENGINEERING_LOG] EXPLAIN QUERY PLAN cost guard for cartesian full scans
- [x] Per-session audit `session_id`
- [x] Read snapshot so reads never see a write mid-transaction
- [x] Red-team harness replaying a JSONL of adversarial tool calls over stdio
