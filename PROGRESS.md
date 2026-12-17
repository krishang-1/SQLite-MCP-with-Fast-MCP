# Overnight progress: night 2 (v0.3)

The first night's progress file (v0.2) is in git history.

## Morning summary  (rewrite every iteration)

- Branch: `overnight-2026-12-17`, 1 commit, pushed; CI on last push: see iteration 2's check
- Tests: 650 passed (mcp 2.3.0), 650 passed (mcp 1.30.0); attack cases: 567, leaked: 0
- Injection detector: not built yet (N1)
- Done tonight: N0 (branch, backlog, README fix for the Claude Desktop config location, baseline gate)
- Needs Krishang: nothing yet
- How to review (cmd.exe):

```bat
cd /d "C:\Projects\SQLite MCP"
git log --oneline main..overnight-2026-12-17
git diff main...overnight-2026-12-17
.venv\Scripts\python -m pytest -q
```

## Iteration log  (append one entry per run)

### Iteration 1: N0 setup and doc fix (2026-12-18)

Branched `overnight-2026-12-17` from `main` (`f71b9c6`, up to date with `origin/main`). Replaced `BACKLOG.md` with
tonight's roadmap, with N1 already split into five sub-items. README now lists both Claude Desktop config locations
(installer: `%APPDATA%\Claude`, Microsoft Store: `%LOCALAPPDATA%\Claude-Data\<package id>`), points to
Settings > Developer > Edit Config, and says to quit Claude Desktop fully and merge the `mcpServers` key rather than
replace the file. Added an "Unreleased" section to `CHANGELOG.md` and a "Night 2" section to `ENGINEERING_LOG.md`.

Baseline gate on Python 3.14.3: 650 passed under mcp 2.3.0 (85.5 s) and 650 under mcp 1.30.0 (88.2 s), 567 attack
cases with 0 leaked, ruff, ruff format and mypy clean, `bench --check` exit 0. Nothing odd. Added an uncommitted
`overnight/gate.sh` that runs the whole gate and prints each step's exit code, for later iterations.
