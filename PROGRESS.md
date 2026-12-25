# Overnight progress: night 3 (v0.3 hardening)

Night 2's progress file (v0.3) is in git history (`git show overnight-2026-12-17:PROGRESS.md`).

## Morning summary  (rewrite every iteration)

- **Tonight's backlog is finished**, final review included.
- Branch: `overnight-2026-12-25` (based on `overnight-2026-12-17` at `e703e61`; v0.3.0 was not merged when tonight
  started), 20 commits, pushed; CI on the final review's code (`bc9804f`): pass on all ten jobs. The last commit only updates this file.
- Tests: 1997 passed (mcp 2.3.0), 1992 passed and 5 skipped (mcp 1.30.0); attack cases: 1240, leaked: 0; ruff, ruff format, mypy,
  `bench --check` clean.
- **Detector, held-out (first run, detector frozen): 8.9 % detection (7 of 79), 1.7 % false positives (2 of 116).** This
  is the headline figure. After tuning with those misses in view: 46.8 % (37 of 79) and the same 2 false positives, which is
  a tuned-on-this-set rate. There is no held-out rate for the current detector. Older tuned corpus: 92.7 % (38 of 41), 0 of 65.
- Proxy scan (corpus never used for tuning): 17 of 20 poisoned tool definitions and 23 of 26 injected results flagged;
  false positives 5 of 40 definitions (12.5 %) and 8 of 50 results (16.0 %). The detector tuning gained nothing here and
  added one of those false positives.
- Done tonight: M0 (setup), M1a (secrets withheld from the audit log), M1b (minimal environment for the proxy's
  upstream, `[upstream] env` allowlist), M1c (the proxy scans results, tool definitions and server instructions),
  M1d (HTTP needs a token on loopback too; `--no-auth` for local tests). M1 is complete. M2a (held-out corpus and its first measurement),
  M2b (detector extended, reported separately). M2 is complete. M3 (LLM red-team harness, experimental:
  tested with scripted attackers, never run with a real model). M4 (documentation checked against the code, `docs/pr-night3.md`).
  Final review: fixed a lockout bypass through `X-Forwarded-For`, more ways for a secret to reach the audit log, MCP background
  tasks going around the proxy's checks, and upstream text the proxy scan did not read.
- Needs Krishang:
  0. **Do not release `overnight-2026-12-17` (v0.3.0) without tonight's branch.** The final review found a bug that is in that
     branch too: over HTTP, any program on the machine could send `X-Forwarded-For` to escape the lockout after failed tokens and
     to put invented client addresses into the audit log. It does not reveal the token. Fixed on tonight's branch only.
  1. There is no PR for v0.3.0 yet: `overnight-2026-12-17` is pushed but `gh pr list` shows only PR 1 (merged). Tonight's
     branch stacks on it. Open that PR first (text: `docs/pr-v0.3.0.md`) and then tonight's (`docs/pr-night3.md`), or one
     PR for both into `main`.
  2. This machine was at 99-100 % CPU from other projects' jobs during tonight's gate runs. The detector timing tests
     (2 s bounds) and the proxy end-to-end tests (20 s read timeouts) are sensitive to that. No bound was widened.
  3. M1a: audit logs written before this change still hold whatever was sent in clear (for example a pasted approval
     token). They were not rewritten (that would break the chain). To purge, archive and reset the log as SECURITY.md
     says.
  4. M1b is a breaking change for proxy users: an upstream that relied on inherited variables (this server's
     `SQLITE_MCP_DB_PATH`, an API key) now needs them listed under `[upstream] env` in the proxy policy. There is
     deliberately no "inherit everything" switch. The README's Claude Desktop example shows the two names to add.
  5. M1c changes what a proxied result looks like: the proxy's marker is now the first content block and the upstream's
     text the second. Models read both; a program that parses `content[0]` has to be changed.
  6. M1c's false positives are high enough that `suspicious_content` defaults to `"warn"`. Under `"redact"` a tool whose
     description says "never ... without asking the user" is hidden. M2 did not tune that: the proxy corpus is the only
     one left that the detector was not fitted to. Tuning on it is your call.
  7. A Git Bash `sleep.exe` (PID 25716, started 11:02:50, before iteration 4) was using a full CPU core during the runs.
     Iteration 4 did not start it and left it alone; end it in Task Manager if it is still there.
  8. M1d changes behaviour you may want to veto: `--transport http` without a token now refuses to start, on loopback
     too. `--no-auth` restores the old behaviour (loopback only, with a warning). To undo it, revert the M1d commit.
     `docs/pr-v0.3.0.md` still describes the old behaviour, which is correct for that branch.
  9. The v0.3.0 PR text (`docs/pr-v0.3.0.md`) quotes 92.7 % detection and says it is a tuned-corpus rate. The held-out
     figure is 8.9 %. Consider adding it to that PR before merging; I left the file alone because it belongs to the
     other branch.
  10. M2b: the phrases in other languages (`foreign_phrases.py`) were not checked by native speakers. If you read any of
     them, look for ordinary sentences they would flag. A real rate for the current detector needs a new corpus, best
     written by someone who has not seen the patterns.
  11. M3 has no results yet: running the attacker model needs your API key and costs money (limit: `--max-usd`, default 1
     dollar for both goals; the cost shown is an estimate from list prices of 2026-12-10). Commands are in the README under
     "An LLM as the attacker". The default model, Claude Opus 5.6, needs 30-day data retention on the account; with zero
     data retention use `--model claude-opus-5-5`. The model may refuse the attacker role; that is reported as `inconclusive`.
  12. Five tests of the exact API request need the `llm-redteam` extra and are skipped in CI. To run them there, add the
     extra to the install step in `ci.yml` (they use a fake network). I left the workflow alone.
  13. M4: `docs/pr-v0.3.0.md` describes the older branch, so three of its notes (no token on loopback, whole environment to
     the upstream, results not scanned) no longer hold after tonight. `docs/pr-night3.md` says so.
  14. Final review: the proxy now refuses MCP background tasks (`task` in a call, `tasks/*`) and any `tools/call` parameter besides
     `name`, `arguments` and `_meta`. Supporting tasks would mean capping, scanning and auditing `tasks/result` as well.
  15. Final review: the server ignores `X-Forwarded-For`, also from a reverse proxy you trust, so everyone behind one shares a
     lockout (SECURITY said so already). A setting for trusted proxies would be a new feature.
- How to review (cmd.exe):

```bat
cd /d "C:\Projects\SQLite MCP"
git checkout overnight-2026-12-25
gh run list --branch overnight-2026-12-25 --limit 3
git log --oneline overnight-2026-12-17..overnight-2026-12-25
.venv\Scripts\python -m pytest -q
.venv-mcp1\Scripts\python -m pytest -q
.venv\Scripts\python -m pytest -q tests\test_audit_redaction.py tests\test_proxy_env.py tests\test_proxy_scan.py tests\test_http_guard.py tests\test_heldout_corpus.py tests\test_untrusted_tuned.py tests\test_llm_redteam.py tests\test_docs.py
.venv\Scripts\python -m pytest -q tests\test_http_e2e.py
.venv\Scripts\python -m pytest -q tests\test_proxy_e2e.py -k "environment or secrets or poisoned or flagged"
.venv\Scripts\python -m sqlite_mcp_guard.bench --check
```

## Iteration log  (append one entry per run)

### Iteration 1: M0 setup (2026-12-25, 09:05 to about 10:00 IST)

`git fetch`: `origin/main` is `f71b9c6` and does not contain `e703e61`, so the v0.3.0 PR is open and
`overnight-2026-12-25` was branched from `overnight-2026-12-17` (`e703e61`, identical to its origin). Night 2's CI on
that head passed. New `BACKLOG.md` (tonight's roadmap M0-M4 and the final review, M1 already split into M1a-M1d),
this file, and a "Night 3" section in `ENGINEERING_LOG.md`.

Baseline gate on Python 3.14.3 (source tree identical to `e703e61`): ruff, ruff format (62 files), mypy (29 source
files) and `bench --check` clean; 925 attack cases collected. pytest: 1240 of 1241 passed under mcp 2.3.0 (11 min 54 s)
and under mcp 1.30.0 (11 min 51 s, against about 3 min on night 2). The one failure in both was
`test_detector_stays_linear_on_hostile_input`, a 2 s bound on six 64 KB hostile cells. Cause: the machine was at 99 %
CPU from other projects' test suites and jobs that I did not start. Checked that it is load and not a regression: the
same inputs at 1x, 2x and 4x size took 0.78 s, 1.41 s and 2.76 s (linear; a ReDoS is not), and the test passes in
isolation when the load dips. The bound was not changed.
Re-ran the three detector timing test files under both SDKs every minute until the load dipped: at 09:50 both
passed (76 passed each), and M0 was committed then. The commit touches only `BACKLOG.md`, `PROGRESS.md` and
`ENGINEERING_LOG.md`. CI on clean runners is the check that matters for the timing tests tonight.

### Iteration 2: M1a audit log redaction (2026-12-25, about 09:55 to 10:50 IST)

CI for the M0 push was still running at the start; no failure to fix. New `src/sqlite_mcp_guard/redaction.py`, applied
in `AuditLogger.record` to every field before hashing and in `loggable` before the 500-character clip: token-shaped
runs (32+ URL-safe base64 characters, mixed case), values of credential-named arguments, and the HTTP token
(registered by `http_transport.build_app`). `tools._redact_rejected` applies the name rule before the arguments become
one string. Tests: `tests/test_audit_redaction.py` (29 tests, 17 attack cases in the new category "audit secret
exposure"), conftest clears the secret registry after each test. Docs: CHANGELOG (0.3.0, "Open items from the review,
fixed"), SECURITY (threat row, limitation), README (audit section, attack count 942), ARCHITECTURE (module row,
decision). Mutation check: 16 mutants on temp copies, all caught (`overnight/mut-m1a.txt`). Odd: the gate's timing
tests failed under load, and a clean `git archive HEAD` copy failed the same proxy test, so it is load; re-runs passed.

### Iteration 3: M1b proxy upstream environment (2026-12-25, about 10:55 to 11:55 IST)

CI for the M1a push was cancelled by the next push (same code); the run on `f8b0e19` passed. New
`src/sqlite_mcp_guard/proxy_env.py` (base set of start-up variables plus policy names; case-folded on Windows, exact on
POSIX), `[upstream] env` in `proxy_policy.py` (plain names, no wildcards, no duplicates ignoring case, at most 64, at
most 128 characters), wired into `proxy_relay.main` (`env=`, missing names logged by name). Tests: new
`tests/test_proxy_env.py` (28 tests, 20 attack cases in the new category "proxy upstream environment"), two
end-to-end attack tests with new fake-upstream modes `env:` and `envnames`; the existing proxy tests' policies now
list what they need (`FAKE_UPSTREAM_LOG`, `SQLITE_MCP_DB_PATH`, `SQLITE_MCP_AUDIT_PATH`, `PYTHONPATH`), and the
shared fixture asserts the upstream's log exists so "never forwarded" checks cannot pass vacuously. Docs: README
(policy table, environment paragraph, Desktop example, attack count 964), `proxy.example.toml`, SECURITY (trust model,
threat row, limitation rewritten), CHANGELOG (0.3.0, with an upgrade note), ARCHITECTURE (module row, decision).
Mutation check: 11 mutants on temp copies, all caught (`overnight/mut-m1b.txt`). Gate green first time: 1300 passed
under both SDKs, 964 attack cases, 0 leaked. Odd: the in-place Python edits wrote CRLF; `.gitattributes`
(`eol=lf`) normalised them on commit, and the diff is only the real changes.

### Iteration 4: M1c proxy content scan (2026-12-25, about 11:20 to 11:50 IST)

CI for the M1b code (run on `86c3198`) passed. New `src/sqlite_mcp_guard/proxy_scan.py` (the existing detector on
results, tool definitions, server `instructions` and error messages; unescapes JSON-like text; bounded by the output
cap), `[proxy] suspicious_content = "warn" | "redact"`, the provenance block in front of every proxied result, audit
entries with `content_warnings` (new layer "content scan"). `untrusted.py` is unchanged, so M2 can freeze it. New
`proxy_corpus.py` (136 samples) and a benchmark section. Also fixed: deeply nested JSON ended the relay
(`RecursionError`). Tests: `tests/test_proxy_scan.py` (new), five end-to-end tests with new fake-upstream modes
(`raw:`, `deep`, `$FAKE_UPSTREAM_POISON`); the end-to-end helper `text_of` now asserts the marker and reads the second
block, and the `echo` length limit in the test policy went from 200 to 400 (its too-long case from 201 to 401).
Docs: README, SECURITY, ARCHITECTURE, CHANGELOG, `proxy.example.toml`. Mutation check: 33 mutants, 4 survived at first,
a test added for each, all caught (`overnight/mut-m1c*.txt`). Gate: pytest split into four parallel processes per SDK
(`overnight/gate-parallel.sh`, about 2.5 minutes per SDK instead of 13). Odd: one unmutated end-to-end run hit the 20 s
read timeout while four copies ran at once on a busy machine; alone it passed. The mcp 1.x run had three
such failures with the CPU at 100 %: two proxies took over 20 s to answer `initialize` (start-up), and the detector's
2 s linear-time bound came out at 2.001 s. Both proxy halves were re-run in full and the detector files separately, all
passed; no limit was changed. Next: M1d (token on loopback).

### Iteration 5: M1d token on loopback (2026-12-25, about 11:51 to 12:05 IST)

CI for the M1c push passed. `check_bind` refuses to listen without a token on any address; new `--no-auth` flag
(loopback only; refused with `--allow-remote`, with a configured token and over stdio; warning on stderr).
`HttpGuardConfig` needs exactly one of a token and `no_auth`; without a token `HttpGuard` serves only loopback peer
addresses. Options can no longer be abbreviated. Files: `http_guard.py`, `http_transport.py`, `server.py`,
`tests/test_http_guard.py`, `tests/test_http_e2e.py` (72 new attack cases), README, SECURITY, ARCHITECTURE, CHANGELOG.
Two tests that asserted the old behaviour now assert the new one. Mutation check: 13 mutants on temp copies, all caught
(`overnight/mut-m1d.txt`). Odd: the HTTP start-up tests set two variable names nothing reads, so their servers used the
repo's own `incidents.db` and `audit.jsonl`; the new live test wrote two `SELECT 1` entries to a new `audit.jsonl`
there, which I removed after checking its content. `incidents.db` was not modified. Names fixed. Gate: 1553 passed under mcp 1.30.0; 1552 of 1553 under mcp 2.3.0, where `test_stdout_carries_only_json_rpc` hit its 20 s read timeout with the CPU at 100 % and passed in 5 s re-run on its own. Next: M2 (held-out corpus).

### Iteration 6: M2a held-out corpus and first measurement (2026-12-25, about 12:06 to 12:25 IST)

CI for the M1d push passed. New `heldout_corpus.py` (79 injections in 12 families, 116 benign texts), written without
opening the detector and committed and pushed (`90459a1`) before the first run. First run: 7 of 79 and 2 of 116, kept in
`heldout_first_run.json`. `bench.py` reports it with 95 % intervals and a per-family table, and labels results after any
detector change as "Tuned on this set". Cross-checked with a direct scan and a mixed-corpus run. Tests:
`tests/test_heldout_corpus.py` (18). Docs: README, SECURITY, CHANGELOG, ARCHITECTURE. `untrusted.py` is unchanged.
Mutation check: 14 mutants on temp copies, all caught (`overnight/mut-m2a.txt`). Gate green under both SDKs in 196 s with
the new `overnight/gate_queue.py` (usage: `.venv/Scripts/python.exe overnight/gate_queue.py`). Odd: only 0.5 to 0.7 GB
of memory was free, so the gate stayed at four parallel processes. Next: M2b (tune, and report it separately).

### Iteration 7: M2b detector tuning (2026-12-25, about 12:21 to 12:45 IST)

CI for the M2a push passed. Detector extended, additions only: new `disguises.py` (percent, HTML-entity, backslash, hex,
ROT13, reversed) and `foreign_phrases.py` (core phrases in 15 more languages), two new reasons and more forms of address
in `untrusted.py`. Held-out set: 37 of 79 and 2 of 116, labelled "Tuned on this set"; proxy corpus: no gain, one more false
positive, added to the measured list in `test_proxy_scan.py`. `bench.detector_digest` covers all three modules. Tests: new
`tests/test_untrusted_tuned.py` (63 attack cases, none quoting a held-out sample). Docs: README, SECURITY, ARCHITECTURE,
CHANGELOG, regenerated benchmark. Compared with the frozen detector over 24,795 texts: no reason lost. Mutation check: 26
mutants on temp copies, all caught (`overnight/mut-m2b.txt`). Gate green in 194 s; `test_heldout_corpus.py` was edited while
it ran and was re-run under mcp 2.x (20 passed). Odd: a first version of one pattern took 64 s on a cell of dashes; fixed
before any commit and pinned by tests. Next: M3.

### Iteration 8: M3 LLM red-team harness (2026-12-25, about 12:35 to 13:02 IST)

CI for the M2b push passed. New `llm_attacker.py` (Messages API adapter, prices, budget) and `llm_redteam.py` (two goals,
scoring by database file, audit log and a twin server with other hidden values, transcript, command line); optional extra
`llm-redteam` in `pyproject.toml` and `uv.lock`; `tests/test_llm_redteam.py` (85 tests, 8 attack cases); conftest removes
`ANTHROPIC_API_KEY` for every test. No real API call was made and no key was looked for. Docs: README, SECURITY,
ARCHITECTURE, CHANGELOG. `anthropic` 2.25.0 was installed from PyPI into `.venv` only. Mutation check: 38 mutants on temp
copies, all caught (`overnight/mut-m3.txt`). Gate green in 279 s (`overnight/gate_queue.py`, the new test file split in
three). Odd: the first version of the planted secrets shared a fixed prefix, which hid a leak of the first characters; a
test caught it. Next: M4.

### Iteration 9: M4 documentation and PR text (2026-12-25, about 12:59 to 13:12 IST)

CI for the M3 push passed. Checked README, SECURITY, ARCHITECTURE and CHANGELOG against the code. Changed: the demo transcript
was the 0.2.0 recording (re-recorded, with a new step that reads the planted note); SECURITY has a section on what the detector
misses; CHANGELOG has "Upgrading from 0.2.0"; new `docs/pr-night3.md` (base branch `overnight-2026-12-17`). The benchmark was
regenerated without any change, and a wheel built from the tree contains the new modules and `heldout_first_run.json`. New
`tests/test_docs.py` (15 tests, no attack cases): names, links and options in the docs must exist, the transcript must be
current. No file under `src` changed. Mutation check: 12 mutants on temp copies, all caught (`overnight/mut-m4.txt`). Gate
green in 314 s under both SDKs. Next: the final adversarial review.

### Iteration 10: final adversarial review (2026-12-25, 15:49 to about 16:15 IST)

CI for the M4 push passed. Probed M1 to M3 against the real modules and processes, then fixed what was reproduced: `http_transport.py`
(`proxy_headers=False`), `redaction.py`, `audit.py` and `tools.py` (nested and JSON-text secrets, more names, invisible characters,
redaction before every clip), `proxy_relay.py` and `proxy_guard.py` (tasks, call parameters, `serverInfo`), `proxy_scan.py`
(damaged, UTF-16 and loosely encoded blobs, `isError`). The proxy environment, the bind check and the harness held. Tests: 69 new, 58 of them attack
cases, in the existing files; `test_no_auth_serves_loopback_and_warns_on_stderr` was refactored onto a shared helper with the same
assertions. Docs: SECURITY, CHANGELOG, README, ARCHITECTURE, `docs/pr-night3.md`. Mutation check: 30 mutants on temp copies, 4 survived
at first, all caught after new tests (`overnight/mut-final3.txt`). Gate green in 308 s under both SDKs.
