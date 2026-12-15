# Engineering log

Why the code looks the way it does: problems hit, decisions taken, architecture changes.
`PROGRESS.md` tracks status; this file tracks reasoning. Newest entries are at the bottom
of each section.

## Architecture changes

| # | Milestone | Change | Why |
|---|---|---|---|
| - | M0 | None. Baseline recorded. | - |
| 1 | M1 | New `sdk.py` holds the mcp 1.x/2.x import shim; `server.py` no longer knows about SDK versions. | One place to change when the SDK moves again. |
| 2 | M1 | Tool methods take `object`, not `Any`, and validate with `model_validate`. | Arguments come from the model. `object` makes mypy reject any use before validation. |
| 3 | M1 | `@audited` is typed with `ParamSpec` and a `HasAudit` protocol. | It used to erase the signature of every tool it wrapped. |

## Issues faced

### M0: no Windows-only failures

- **Symptom:** none. The suite passed unmodified on Windows 11 / Python 3.14.3 under mcp 2.3.0 and 1.30.0.
- **Note:** local runs use Python 3.14, while CI covers 3.11 and 3.13, so CI is the only check on the
  versions most users run.

### M1: mypy results depended on the installed SDK

- **Symptom:** 13 of 22 strict-mode errors came from mcp 2.x renaming `readOnlyHint` to `read_only_hint` in its
  types, although the camelCase names still work at runtime. Fixing them for 2.x would break 1.x.
- **Fix:** mypy skips `mcp.*`. The stdio end-to-end tests check the real SDK behaviour under both versions.

## Decisions

### M1: `print` is a lint error

ruff's `T20` rule enforces "nothing writes to stdout in server code", which was only a convention before.

### M0: push policy

The original brief said never to push. Krishang then asked for continuous pushes, so finished items are
pushed to `overnight-2026-12-15`. `main` stays at the initial commit until Krishang merges.
