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
| 4 | M2 | New `audit_chain.py` (hashing, segments, verification), `audit_cli.py` and `filelock.py`; `audit.py` only writes. | Verification must not depend on the code that writes the log. |
| 5 | M2 | The newest `seq`/`hash` is also kept in `audit.jsonl.head`. | A chain cannot show that its last lines were deleted. New entries continue from the head, so a gap stays visible instead of healing. |
| 6 | M2 | Tools refuse to run if the audit log cannot be opened for append. | Fail closed: no action without a record. Previously a write could commit and then fail to log. |

## Issues faced

### M0: no Windows-only failures

- **Symptom:** none. The suite passed unmodified on Windows 11 / Python 3.14.3 under mcp 2.3.0 and 1.30.0.
- **Note:** local runs use Python 3.14, while CI covers 3.11 and 3.13, so CI is the only check on the
  versions most users run.

### M1: mypy results depended on the installed SDK

- **Symptom:** 13 of 22 strict-mode errors came from mcp 2.x renaming `readOnlyHint` to `read_only_hint` in its
  types, although the camelCase names still work at runtime. Fixing them for 2.x would break 1.x.
- **Fix:** mypy skips `mcp.*`. The stdio end-to-end tests check the real SDK behaviour under both versions.

### M2: calls could escape the audit log (present in the baseline)

- **Symptom:** SQL containing a lone surrogate (`\ud800`) raised `UnicodeEncodeError` inside the audit write, and a
  5,000-digit `limit` raised `ValueError`. Neither call was logged. A surrogate in an approval token would have
  failed even earlier, while computing its fingerprint.
- **Impact:** audit evasion only. None of these calls reached the database.
- **Fix:** log lines are ASCII-only, every argument is bounded before logging, and fingerprints tolerate surrogates.
  Covered by the `audit evasion` attack category.

### M2: audit writes took 49 ms on Windows

- **Symptom:** the suite went from 15 s to 46 s.
- **Wrong turn:** a micro-benchmark pointed at `a+b` file mode. Changing it did not help.
- **Cause:** profiling showed the time in `open()`: reopening a file for reading just after writing it is slow here,
  most likely because the virus scanner inspects it again.
- **Fix:** remember the size and mtime of our own last write, and read the tail back only if they changed.
  Median is now 2.9 ms, including the lock.

## Decisions

### M1: `print` is a lint error

ruff's `T20` rule enforces "nothing writes to stdout in server code", which was only a convention before.

### M0: push policy

The original brief said never to push. Krishang then asked for continuous pushes, so finished items are
pushed to `overnight-2026-12-15`. `main` stays at the initial commit until Krishang merges.

### M2: tamper-evident, not tamper-proof

The hashes are not keyed, so someone who can rewrite both the log and the head file can rebuild the chain. A key on
the same machine would not change that much. `verify --expect-head HASH` supports recording the head elsewhere, and a
test documents the limitation.

### M2: deleting `audit.jsonl` counts as tampering

To reset the log on purpose, delete `audit.jsonl`, `audit.jsonl.head` and the rotated `audit.NNNNNN.jsonl` files together.
