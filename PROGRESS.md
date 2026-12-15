# Overnight progress

## Morning summary

- Branch: `overnight-2026-12-15`, pushed to GitHub after every item
- Tests: 650 passed (mcp 2.3.0), 650 passed (mcp 1.30.0); attack cases: 567, leaked: 0
- Done: M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, Stretch, Final
- Needs Krishang:
  - Choose a license. The repo is public and has none, so nobody may legally reuse it.
  - Turn on private vulnerability reporting (GitHub: Settings > Security). `SECURITY.md` points to it.
  - Try the MCP Inspector command in the README. I could not run it, because the brief allows downloads from PyPI only.
- How to review (cmd.exe):

```bat
cd /d "C:\Projects\SQLite MCP"
git log --oneline main..overnight-2026-12-15
git diff main...overnight-2026-12-15
.venv\Scripts\python -m pytest -q
```

Issues hit and architecture changes are in `ENGINEERING_LOG.md`.

## Iteration log

### Iteration 1: setup and M0

Initialised the repo, pushed `main` and the overnight branch, built `.venv-mcp1`, added CI.
No Windows-only failures: 123 passed in both environments on Python 3.14.3.

### Iteration 2: M1 code quality gates

ruff (lint and format), strict mypy and `py.typed`, with a CI job. New `sdk.py` holds the SDK 1.x/2.x shim.
No behaviour change; 123 passed in both environments.

### Iteration 3: M2 tamper-evident audit log

Hash chain with head file, inter-process lock, size-based rotation, `sqlite-mcp-audit verify` and `report`.
Fixed three ways a call could escape the audit log. 161 passed in both environments, 127 attacks, 0 leaked.

### Iteration 4: M3 fuzzing the validator

Hypothesis tests (mutated attacks, non-interference on twin databases, output caps) and new handwritten attacks.
Found and fixed a leak through both read layers, an uninterruptible hang and an 8 KB cap bypass, all present in
the baseline. Each fix was undone once to confirm that a test fails without it.

### Iteration 5: M4 benchmark report

`python -m sqlite_mcp_guard.bench` writes `benchmark/results.json`, `results.md` and the README table, with the
layer that stopped each attack. A test fails if the published numbers differ from a fresh run.

### Iteration 6: M5 per-tool rate limiting

Token bucket per tool with an injectable clock. Defaults: 60 calls a minute (burst 30), 10 a minute (burst 5) for
propose and confirm. Over-limit calls are audited as blocked.

### Iteration 7: M6 policy file

`policy.toml` (tables, hidden columns, limits, TTL, rate limits, write actions), selected with
`SQLITE_MCP_POLICY_PATH`. 32 hidden-column attacks are each refused by the AST layer alone and the engine layer alone.
The built-in policy keeps the old behaviour.

### Iteration 8: M7 declarative write actions

Write actions are `ChangeSet` classes in a registry. Added `propose_incident_note` / `confirm_incident_note`; the old
tool names are unchanged. Every token attack runs against every registered action. 414 tests and 353 attack cases pass in both environments.

### Iteration 9: M8 MCP polish

`triage_incident` prompt, `incidents://{incident_id}` resource template, and elicitation: clients that support it show
the user the stored diff before a change is applied. All work over real stdio under both SDKs. 471 tests and 397 attack cases pass in both environments.

### Iteration 10: M9 docs

New `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md` and a shorter README. `scripts/capture_demo.py` records
`docs/demo-transcript.md` from a real stdio session. Recording it exposed two bugs, both fixed. 481 tests and 407 attack cases pass in both environments.

### Iteration 11: M10 release hygiene

Version 0.2.0, `uv.lock`, and an sdist and wheel that build. All three entry points were smoke-tested from a fresh venv, and
CI now builds and installs the wheel. 482 tests and 407 attack cases pass in both environments.

### Iteration 12: stretch items

`python -m sqlite_mcp_guard.redteam` replays the corpus, or a JSONL file, against a real server process. It found two bugs
that no in-process test could see. Audit entries have a `session_id`, and a test proves that a query reads one snapshot.
The cost guard was declined. 632 tests and 550 attack cases pass in both environments.

### Iteration 13: final security review

Reviewed the finished build as an attacker: temp-disk exhaustion, invisible text, policy typos, oversized stored text, raw
JSON-RPC and racing confirmations. The first four were real problems and are fixed. The last two held, apart from
unknown tool names being echoed back at any length, which is also fixed. 650 tests and 567 attack cases pass in both environments.
