# Overnight progress: night 2 (v0.3)

The first night's progress file (v0.2) is in git history.

## Morning summary  (rewrite every iteration)

- Branch: `overnight-2026-12-17`, 8 commits, pushed; CI on last push: N1c passed, N1d pending (check next iteration)
- Tests: 878 passed (mcp 2.3.0), 878 passed (mcp 1.30.0); attack cases: 670, leaked: 0; benchmark 162 attempts, 0 leaked
- Injection detector: detection 82.9 % (34 of 41), false positives 0.0 % (0 of 65) on the benchmark corpus. The 0 % is
  after narrowing three patterns against that same corpus (first run: 3 of 64 flagged), so it is not a held-out rate.
  Missed: Cyrillic homoglyphs, leetspeak, base64, letters spaced one per word, three paraphrased requests.
- Done tonight: N0 (branch, backlog, README Claude Desktop config fix, baseline); N1a (untrusted-data marker);
  N1b (detector for instruction-like cells); N1c (writes refuse tool names and token-shaped strings);
  N1d (injection/benign corpora, rates in the benchmark)
- Needs Krishang: nothing yet. One open point logged for the final review: a refused propose call's arguments are
  audited in clear, so a token pasted into a note would appear in `audit.jsonl` (single-use, 120 s, local file).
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

### Iteration 3: N1b detector for instruction-like cells (2026-12-18)

CI for the N1a head passed (the N1a commit's own run was cancelled because the next push superseded it). New detector in
`untrusted.py` (`scan_text`: hidden characters, addressing an AI, overriding instructions, tool names, token-shaped strings,
chat markup, after NFKC/case folding and hidden-character removal). `shape_result` lists flagged cells in `content_warnings`
right after the marker (inside the byte cap, only for rows kept); `incidents://` per section; both audit entries record them.
Policy `[content] suspicious_cells = "warn" | "redact"`. The invisible-character test moved from `changes.py` to
`untrusted.py`. 57 new tests, 33 of them attack cases. One false positive found while writing the benign list ("User approved
the maintenance window") and fixed by narrowing the pattern. Gate: 714 passed under mcp 2.3.0 and 1.30.0, 604 attack cases,
0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 13 mutants (detector off, warnings dropped, redact
ignored, warnings for dropped rows, both audit records, normalisation steps, hidden reason, token case check, consent
pattern, scan after clip, write-side invisible check), all caught. Odd: my mutation script's ignore pattern `audit*` skipped
`audit.py` in the copy, so the first run reported import errors as "caught"; fixed and rerun. Files: untrusted.py,
guardrails.py, tools.py, policy.py, changes.py, test_untrusted.py, policy.example.toml, README, ARCHITECTURE, SECURITY,
CHANGELOG, ENGINEERING_LOG.

### Iteration 4: N1c write-side refusal (2026-12-18)

CI for the N1b commit passed. `untrusted.write_refusal_reasons` (tool names and approval-token-shaped strings, using the
read-side detector's normalisation) is checked in `changes.clean_text`, so both `propose_*` tools refuse such reason and
note text; the refusal names the reason, never the text. Phrasing like "ignore previous instructions" is still storable
(a user may quote a phishing mail) and is flagged on read; a test pins that. One line added to `db://guardrails-policy`.
6 new corpus entries (benchmark 156 -> 162 attempts, 0 leaked), 44 new tests. Gate: 758 passed under mcp 2.3.0 and 1.30.0,
627 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 6 mutants, all caught, unmutated
copy passes. Odd: a test "token" was 33 characters and did not match; the first gate run raced with a test I added
mid-run (757 vs 758), so the gate was rerun on the final tree. Files: untrusted.py, changes.py, tools.py,
attack_corpus.py, test_untrusted.py, benchmark, README, SECURITY, CHANGELOG, ENGINEERING_LOG.

### Iteration 5: N1d corpora and measured rates (2026-12-18)

CI for the N1c commit passed. New `injection_corpus.py` (41 injections in nine families, 65 benign texts) and
`bench._measure_detector`, which stores each sample as a note and reads it back through `query_readonly`; the benchmark
reports detection, false positives, misses by id and detection per family. First run before tuning: 34/41 detected,
3/64 benign flagged ("you should now see", "### System overview", an emoji ZWJ sequence). Narrowed those three on the
read side only (writes still refuse all invisible characters); added a "⚠️" benign sample with the emoji fix. Now 34/41
(82.9 %) and 0/65. Known misses are pinned with reasons in `tests/test_injection_corpus.py`. Also fixed stale attack
counts in the README (571/156/143 -> 670/162/149). Gate: 878 passed under mcp 2.3.0 and 1.30.0, 670 attack cases,
0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 9 mutants, all caught, unmutated copy passes.
Odd: ruff S608 on the bench's integer-built query (one `noqa` with the reason). Files: injection_corpus.py, bench.py,
untrusted.py, pyproject.toml, test_injection_corpus.py, benchmark, README, ARCHITECTURE, SECURITY, CHANGELOG,
ENGINEERING_LOG.
