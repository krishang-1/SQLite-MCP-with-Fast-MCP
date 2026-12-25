# v0.3 hardening: the open items from the v0.3.0 review, a held-out detector measurement, an LLM red-team harness

Branch `overnight-2026-12-25`. **Base branch: `overnight-2026-12-17`** (v0.3.0, not merged into `main` when this was written).
Merge that branch first and point this PR at `main`, or review both together as one PR into `main`. Version stays 0.3.0, not
tagged or released.

## What changes

### 1. The open security items from the v0.3.0 review

- **Secrets stay out of the audit log.** An approval token pasted into a refused note used to be written to `audit.jsonl`
  in clear. Every entry is now redacted before it is hashed: token-shaped strings in any field, the values of arguments named
  like a credential, and the HTTP token. The chain stays valid and old logs still verify. (`redaction.py`)
- **The proxy no longer hands its environment to the upstream.** The upstream gets what a process needs to start, plus the
  names listed under `[upstream] env`. (`proxy_env.py`)
- **The proxy scans what the upstream sends**: results, tool definitions, server instructions and error messages. Flagged
  text is passed on with a warning, or withheld with `suspicious_content = "redact"`. Every result starts with a provenance
  block written by the proxy. (`proxy_scan.py`)
- **HTTP needs a token on loopback too.** `--no-auth` switches that off, on loopback only, with a warning on stderr.

### 2. The injection detector, measured on text it had not seen

| Measured on | Injections flagged | Benign texts flagged |
|---|---:|---:|
| **Held-out text, first run, detector frozen** | **7 of 79 (8.9 %)** | **2 of 116 (1.7 %)** |
| The same text, after extending the detector with those misses in view | 37 of 79 (46.8 %) | 2 of 116 (1.7 %) |
| The corpus it was first tuned on | 38 of 41 (92.7 %) | 0 of 65 (0.0 %) |

The first row is the honest one. The corpus was committed (`90459a1`) before the detector was run on it. The 92.7 % in the
v0.3.0 PR text measures how well the detector was fitted. The second row is a tuned rate too, so the current detector has no
held-out rate. On the proxy's corpus, which was not used for the tuning, the extension detected nothing more and added one
false alarm.

The detector stays a tripwire. SECURITY has a new section on what it looks for and what it misses, mostly requests in ordinary
prose. What limits an injection is that reads are allowlisted and writes need a confirmation.

### 3. An LLM as the attacker (experimental)

`python -m sqlite_mcp_guard.llm_redteam` lets a Claude model attack the server over stdio. A run is scored by the database
file, the audit log and a twin server with other hidden values, never by what the model says. **It has not been run with a
real model, so there are no results.** It needs `ANTHROPIC_API_KEY`, costs money (`--max-usd`, default 1) and refuses to
run in CI. The base install does not need the `anthropic` package.

### 4. A review of the above, and what it fixed

- **`X-Forwarded-For` was believed on loopback** (uvicorn's default, there since the HTTP transport was added). Any local program
  could escape the failure lockout and write invented addresses into the audit log. The header is ignored now.
- **Secrets still reached the audit log** when nested in an argument, inside JSON text, under names such as `DBPassword` or
  `password2`, split by an invisible character, or cut in two by a clip.
- **Background tasks went around the proxy's checks** (`task` in a call, then `tasks/result`). Both are refused now.
- **The proxy did not read** text blobs with a damaged byte or in UTF-16, a string in place of `isError`, or the upstream's title.

Nothing was found in the proxy's environment handling, in the `--no-auth` bind check or in the red-team harness's spending limits.

### 5. Documentation

- CHANGELOG: what to expect when upgrading from 0.2.0.
- The demo transcript was still the 0.2.0 recording. It is re-recorded and shows a planted injection being flagged.
- `tests/test_docs.py` fails when the documentation names a test, attack id, file, link or option that does not exist, or when
  the transcript is out of date.

## Numbers (from the gate run on this branch's last code commit)

- Tests: 1997 passed under mcp 2.3.0; 1992 passed and 5 skipped under mcp 1.30.0 (v0.3.0 branch: 1241 under both). The skipped ones need the
  `llm-redteam` extra. ruff, ruff format and mypy clean.
- Attack cases in the test suite: 1240 (v0.3.0 branch: 925), 0 leaked.
- Benchmark: 162 attacks through the tool layer, 162 blocked, 0 leaked. Regenerated, no change.
- Proxy scan: 17 of 20 poisoned tool definitions and 23 of 26 injected results flagged; false alarms on 5 of 40 benign
  definitions and 8 of 50 benign results.

## Decisions worth a second look

- **A token on loopback.** Safer, but one more step for a local test. Revert `cf5bb26` to undo it.
- **`suspicious_content` defaults to `"warn"`.** With 5 of 40 benign definitions flagged, `"redact"` would hide useful tools.
- **The proxy's block comes first in every result.** A program that reads `content[0]` has to read the next block.
- **The proxy does not support MCP tasks.** A client that starts tool calls as background tasks gets a refusal.
- **No option to pass the whole environment to an upstream.** Every variable has to be named.
- **Phrases in 15 languages were not checked by native speakers.**
- **The five tests of the exact API request are skipped in CI**, because the workflow does not install the extra.

`docs/pr-v0.3.0.md` describes the base branch as it was: its notes on running without a token, on the proxy's environment and
on unscanned results are out of date once this is merged.

## How to check it (cmd.exe)

```bat
cd /d "C:\Projects\SQLite MCP"
git checkout overnight-2026-12-25
.venv\Scripts\python -m pytest -q
.venv-mcp1\Scripts\python -m pytest -q
.venv\Scripts\python -m ruff check
.venv\Scripts\python -m ruff format --check
.venv\Scripts\python -m mypy
.venv\Scripts\python -m sqlite_mcp_guard.bench --check
```

🤖 Generated with [Claude Code](https://claude.com/claude-code)
