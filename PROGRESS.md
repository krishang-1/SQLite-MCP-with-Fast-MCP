# Overnight progress: night 3 (v0.3 hardening)

Night 2's progress file (v0.3) is in git history (`git show overnight-2026-12-17:PROGRESS.md`).

## Morning summary  (rewrite every iteration)

- Branch: `overnight-2026-12-25` (based on `overnight-2026-12-17` at `e703e61`; the v0.3.0 PR is not merged,
  `origin/main` is `f71b9c6`), 1 commit; CI on last push: see the command below.
- Tests: 1241 collected; on a fully loaded machine 1240 passed under mcp 2.3.0 and 1240 under mcp 1.30.0, the one
  failure in both being the detector's 2 s timing test (`test_detector_stays_linear_on_hostile_input`), which passes
  when the CPU is free (see iteration 1). Attack cases: 925, leaked: 0 (benchmark), ruff, ruff format, mypy,
  `bench --check` clean.
- Detector: held-out rates not measured yet (M2). Tuned-set rates from night 2: 92.7 % detection (38 of 41), 0.0 %
  false positives (0 of 65), on the corpus it was tuned against.
- Done tonight: M0 (setup).
- Needs Krishang:
  1. The v0.3.0 PR (`overnight-2026-12-17`) is still open, so tonight's branch stacks on it. Merge that first, or
     review both together.
  2. This machine was at 99 % CPU from other projects' jobs during tonight's gate runs. The three detector timing tests
     (2 s bounds) are sensitive to that. The bounds were not widened.
- How to review (cmd.exe):

```bat
cd /d "C:\Projects\SQLite MCP"
git checkout overnight-2026-12-25
gh run list --branch overnight-2026-12-25 --limit 3
git log --oneline overnight-2026-12-17..overnight-2026-12-25
.venv\Scripts\python -m pytest -q
.venv-mcp1\Scripts\python -m pytest -q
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
