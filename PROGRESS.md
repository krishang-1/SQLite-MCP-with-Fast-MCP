# Overnight progress: night 2 (v0.3)

The first night's progress file (v0.2) is in git history.

## Morning summary  (rewrite every iteration)

- Branch: `overnight-2026-12-17`, 2 commits, pushed; CI on last push: N0 commit passed, N1a commit pending (check next iteration)
- Tests: 657 passed (mcp 2.3.0), 657 passed (mcp 1.30.0); attack cases: 571, leaked: 0
- Injection detector: not built yet (N1b); query results and `incidents://` now carry a `data_provenance` marker (N1a)
- Done tonight: N0 (branch, backlog, README Claude Desktop config fix, baseline); N1a (untrusted-data marker)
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

### Iteration 2: N1a provenance marker (2026-12-18)

CI for the N0 commit passed. New `untrusted.py`; `shape_result` puts a fixed `data_provenance` marker first in every
query result (inside the 8 KB accounting), `incidents://` has it once at the top instead of the old `warning` key, and
the `query_readonly` / `incidents://` descriptions, server instructions and `db://guardrails-policy` (new "Untrusted
content" section) say values are data, not instructions. 7 new tests (`test_untrusted.py`, one stdio test), 4 of them
attack cases. Gate: 657 passed under mcp 2.3.0 and 1.30.0, 571 attack cases, 0 leaked, ruff/format/mypy/bench clean.
Mutation check on a temp copy: removing the marker from results, from the resource, from the description, from the
policy, or adding it after the byte cap each failed at least one test. Odd: ruff S608 false positive on the policy text,
and `write_text` produced CRLF (both in the engineering log). Files: guardrails.py, server.py, tools.py, untrusted.py,
tests, README, ARCHITECTURE, SECURITY, CHANGELOG.
