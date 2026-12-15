# Overnight progress

## Morning summary

- Branch: `overnight-2026-12-15`, pushed to GitHub after every item
- Tests: 123 passed (mcp 2.3.0), 123 passed (mcp 1.30.0); attack cases: 99, leaked: 0
- Done: M0, M1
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
