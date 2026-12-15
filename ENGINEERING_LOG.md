# Engineering log

Why the code looks the way it does: problems hit, decisions taken, architecture changes.
`PROGRESS.md` tracks status; this file tracks reasoning. Newest entries are at the bottom
of each section.

## Architecture changes

| # | Milestone | Change | Why |
|---|---|---|---|
| - | M0 | None. Baseline recorded. | - |

## Issues faced

### M0: no Windows-only failures

- **Symptom:** none. The suite passed unmodified on Windows 11 / Python 3.14.3 under mcp 2.3.0 and 1.30.0.
- **Note:** local runs use Python 3.14, while CI covers 3.11 and 3.13, so CI is the only check on the
  versions most users run.

## Decisions

### M0: push policy

The original brief said never to push. Krishang then asked for continuous pushes, so finished items are
pushed to `overnight-2026-12-15`. `main` stays at the initial commit until Krishang merges.
