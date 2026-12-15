# Overnight progress

## Morning summary

- Branch: `overnight-2026-12-15`, pushed to GitHub after every item
- Tests: 211 passed (mcp 2.3.0), 211 passed (mcp 1.30.0); attack cases: 174, leaked: 0
- Done: M0, M1, M2, M3
- Needs Krishang: nothing yet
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
