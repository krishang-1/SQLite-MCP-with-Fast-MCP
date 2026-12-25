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
| 7 | M3 | The authorizer is built per connection from the database's real object names. | SQLite reports `COUNT(*)` on a CTE and on a real table identically, so the engine layer has to know which names are real. |
| 8 | M3 | CTE names count only where they are in scope; `x IN table` is refused. | A CTE declared anywhere in the query used to excuse a hidden table everywhere in it. |
| 9 | M3 | Value size limit lowered from 1 MB to 64 KB, LIKE patterns capped at 256 bytes, `printf`/`format` raise on overflow. | One opcode cannot be interrupted, so the 2 s budget only works if each opcode is cheap. |
| 10 | M3 | Column names are capped like cells; results that still do not fit are refused. | Column names come from the query and were not counted as untrusted output. |
| 11 | M4 | Every refusal carries a structured `layer`, also written to the audit log. | The brief suggested deriving it from the reason text. That would break silently whenever a message is reworded. |
| 12 | M4 | Attack corpus moved from the tests into the package (`attack_corpus.py`). | Tests and benchmark run the same attacks, so their numbers cannot drift apart. |
| 13 | M5 | New `ratelimit.py`; the check runs inside `@audited`, before the tool body. | Refusals are logged like any other, and a rate-limited confirm does not burn the approval token. |
| 14 | M6 | New `policy.py` (models, loading, column rules) and `catalog.py` (schema introspection, split out of `db.py`). `Settings` now holds paths plus a `Policy`. | Access rules live in one object that both read layers receive. Nothing reads a hardcoded table list at run time. |
| 15 | M6 | New engine check: compile the query with `EXPLAIN` and refuse it if the bytecode opens a b-tree outside the allowed tables. | The authorizer gets no event for `NATURAL JOIN` / `USING` reads. Bytecode has to name every b-tree it opens. |
| 16 | M6 | With hidden columns, `NATURAL JOIN` and `USING` are refused in both layers. | They compare columns without an authorizer event, so a join against guesses would confirm a hidden value. |
| 17 | M7 | New `changes.py`: `ChangeSet` registry plus the write transaction. `db.py` is now the read path only. | Validation, preview, token, compare-and-swap and audit are written once. A new action declares arguments, a preview and an apply. |
| 18 | M7 | Each action declares the columns it may write, and an authorizer on the write connection enforces it. | A bug in one action's SQL cannot touch another table. Triggers are refused too. |
| 19 | M7 | Approval tokens are bound to one action. | Approving a note must not authorise a status change. |
| 20 | M8 | With elicitation, `confirm_*` asks the user through the client before applying (`writes.elicitation`: auto, required, off). | A token only proves that a proposal existed. Here the server shows its own stored diff, and the model cannot answer the question. |
| 21 | M8 | `@audited` is split into a shared context manager with sync and async wrappers. | Waiting for the user needs a coroutine. Both wrappers log every outcome the same way, including cancellation. |
| 22 | M8 | The incident resource uses the same validator, read path and caps as model-written SQL. | No second, weaker way to read the database. |
| 23 | M9 | `GuardrailViolation` and `ToolExecutionError` now derive from an exception class both SDKs pass on to the client. | See the first issue below. |
| 24 | M9 | `GuardedServer` overrides `call_tool` to audit calls the SDK refuses. | See the second issue below. These calls are rate limited as well. |
| 25 | Stretch | The whole attack corpus also runs over stdio (`redteam.py`). | The benchmark calls the Python layer. The SDK and the wire format sit in front of it and change things. |
| 26 | Final | Queries keep temporary data in memory, under a 64 MB limit shared by all SQLite connections in the process. | See the first issue below. The limit also keeps a single sort short enough for the time budget to mean something. |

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

### M3: hidden table leak through both read layers (present in the baseline)

- **Symptom:** `SELECT (SELECT count(*) FROM sqlite_master), (WITH sqlite_master AS (SELECT 1) SELECT 1)` returned 8,
  the real row count of `sqlite_master`.
- **Cause:** two independent mistakes lined up. The validator collected CTE names globally, and the authorizer allowed
  any read without a schema name, on the wrong assumption that real tables always report one.
- **Impact:** existence and row counts of hidden tables. Column values were still blocked.
- **Fix:** both layers, separately. The fuzzer finds this leak by itself when the engine fix is removed.

### M3: queries could hang far past the 2 s budget (present in the baseline)

- **Symptom:** `instr()` or `replace()` on ~1 MB strings ran for more than 20 s.
- **Cause:** the progress handler runs between opcodes, and one such call is a single opcode with quadratic cost.
- **Fix:** smaller value and pattern limits. A killable worker process would also cover unknown slow functions, but it
  adds a second process to every query. Rejected for now.

### M3: 8 KB output cap bypass (present in the baseline)

- **Symptom:** joining a CTE with a 3,000-character column alias to itself returned 15 KB.
- **Fix:** column names are clipped to 128 characters.

### M3: first version of the authorizer fix missed views

- **Symptom:** a new test showed `COUNT(*)` on a hidden view still passing the engine layer.
- **Fix:** also deny on the authorizer's fifth argument (the view being expanded). It can also be a CTE name, so it is
  used only to deny, never to allow.

### M6: SQLite's authorizer does not see implicit joins (present in the baseline)

- **Symptom:** `SELECT count(*) FROM services NATURAL JOIN secrets` can produce no `SQLITE_READ` event at all.
- **Impact:** in the baseline only the AST layer stopped this, although the README claimed independent layers.
- **Fix:** the bytecode check for tables, and a keyword scan that does not use sqlglot for hidden columns.

### M6: the first tests for that fix proved nothing

- **Symptom:** removing the bytecode check broke no test.
- **Cause:** the test tables shared no column name, and SQLite only goes silent when they do. The fuzzer's joins matched
  no rows, so it was blind too.
- **Fix:** tables that share columns, and a fuzzer just for implicit joins. Every M6 defence was then undone once, and
  a test caught each.

### M7: the mutation check corrupted a source file (M6, caught before commit)

- **Symptom:** 31 tests failed right after a clean run.
- **Cause:** my script disabled guardrails in place and was killed before restoring one, leaving column checks off.
- **Fix:** the gate refused the commit. The line was restored, and mutation checks now run on a copy of the repo.

### M7: previews could be made to look different from what is stored (present in the baseline)

- **Symptom:** `reason` accepted bidirectional overrides and zero-width characters.
- **Impact:** the user could approve text that displays differently from the stored text.
- **Fix:** control, format, private-use and unassigned characters are refused in all write text.

### M9: with mcp 2.x the model never saw why a call was refused (present in the baseline)

- **Symptom:** the recorded demo showed `Error executing tool query_readonly` and nothing else.
- **Cause:** 2.x hides the text of any exception that is not its own type. The stdio tests checked the error flag, not the text.
- **Fix:** a shared base class in `sdk.py`, and the tests now check the reason. Bad prompt arguments still give a generic error on 2.x.

### M9: unknown tools and wrong argument types were not audited (present in the baseline)

- **Symptom:** found while checking the README claim that every call is logged.
- **Cause:** the SDK refuses these calls before any guarded code runs.
- **Fix:** they are logged as `rejected_call`, with any approval token reduced to a fingerprint.

### M10: the source package would have included private files

- **Symptom:** the default sdist contained `OVERNIGHT_PROMPT.md` and `overnight.bat`.
- **Cause:** hatch reads `.gitignore`, not `.git/info/exclude`.
- **Fix:** the sdist now has an explicit list of files. Nothing was published.

### M10: the server reported an empty version to clients

- **Fix:** it is set at startup under both SDKs. A test compares the version in the package, `pyproject.toml`, the changelog
  and the running server.

### Stretch: the 8 KB cap let 19 KB through (present in the baseline)

- **Symptom:** a query for 40 small columns returned 19,202 bytes.
- **Cause:** the cap measured compact JSON, but both SDKs send indented JSON.
- **Fix:** the cap measures the indented form. New attack: `cap_many_small_cells`.

### Stretch: strict argument types did not hold over the wire (present in the baseline)

- **Symptom:** `limit: true` ran as 1, and `incident_id: true` meant incident 1.
- **Cause:** the SDK converts arguments before our strict models see them. Tests that call the Python layer skip that step.
- **Fix:** integer parameters are strict in the tool signature too. These refusals are audited as `rejected_call`.

### Final: one query could write about 1 GB of temporary files (present in the baseline)

- **Symptom:** sorting or grouping 60 KB strings used up to 993 MB of disk in its 2 s budget. Nothing limited parallel queries.
- **First fix:** temporary data in memory with a 256 MB limit. Disk use was gone, but sorting millions of small rows became
  one 4.4 s step that the time budget cannot interrupt.
- **Final fix:** a 64 MB limit. The slowest query I tried then took 0.8 s.

### Final: invisible characters still got through (my M7 fix was incomplete)

- **Symptom:** variation selectors, Hangul fillers and blank Braille were accepted in notes.
- **Cause:** Unicode files them under letters, marks and symbols, and I had only blocked by category.
- **Impact:** a run of variation selectors can carry a hidden message for the next model that reads the note.
- **Fix:** they are listed explicitly. Emoji that use a variation selector are refused as well.

### Final: a misspelled tool under `rate_limits` was ignored (from M6)

- **Fix:** the server refuses to start, as it already did for unknown tables and columns.

### Final: write previews had no size limit (present in the baseline)

- **Symptom:** an incident with a 500 KB title produced a 500 KB preview.
- **Fix:** stored text is clipped to 300 characters in previews.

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

### M3: non-interference instead of a list of forbidden reads

The fuzzer runs each query on two databases that differ only in hidden data and compares the results. That needs no
model of how a leak might happen, so it also covers ones nobody has thought of.

### M3: fuzzing is deterministic by default

CI must not fail at random. `HYPOTHESIS_PROFILE=deep` runs 5,000 random examples per property.

### M4: the benchmark must be able to fail

A test disables the validator and checks that the benchmark then reports a leak.

### M4: report what each layer misses alone

The report lists the attack ids each read layer does not refuse with the other switched off. None of the ones the
engine lets run write anything or read hidden data: empty statements, `EXPLAIN`, a bare `VALUES`, and the qualified
name of an allowed table.

### M5: refused calls count towards the limit

The main target is a model retrying a refused query in a loop, so refusals have to use up the budget. The error text
tells the model to stop and ask the user.

### M5: rate limiting is off in the other security tests

Otherwise it could stop an attack before the guardrail under test sees it. `test_ratelimit.py` and two benchmark
scenarios cover it with the default limits.

### M6: an invalid policy is fatal

A misspelled `deny_columns` entry would otherwise expose the column. Unknown keys, tables and columns, views and
virtual tables all stop the server, and it never falls back to the built-in policy.

### M6: `SELECT *` is refused on a table with hidden columns

Returning only the visible columns would look complete to the model. The error tells it to list columns instead.

### M6: views cannot be allowlisted

A view can read tables the policy says nothing about, and SQLite reports a view's reads with a name that a CTE can fake.

### M6: write actions declare the columns they reveal

The approval preview shows the incident title. If the policy hides a column an action needs, the server does not start.

### M7: one confirm tool per action, not a generic confirm

The human approves by tool name in the client. `confirm_incident_note` says what is being approved, and each tool can
have its own approval setting.

### M7: notes are bound to the incident's status

A note about an open incident can be wrong once the incident is resolved, so a status change makes the approval stale.

### M7: joined emoji are refused in write text

They contain a zero-width joiner. Simple emoji still work.

### M8: the token is redeemed before the user is asked

A refusal, timeout, cancel or client error therefore burns it, and the model cannot ask again with the same token.

### M8: only an explicit yes counts

The form field has no default, and submitting it unticked or empty is a refusal.

### M8: `auto` is the default, not `required`

Many clients do not support elicitation, and `required` would break writes for them. `required` is the safer choice where
the client supports it.

### M8: the triage prompt contains only the incident number

A prompt speaks with the user's voice. Quoting a title or note in it would turn injected text into an instruction.

### M9: the threat table moved from the README to `SECURITY.md`

The README stays short enough to read. Nothing was dropped from the table.

### Stretch: no query plan cost guard

It would need row counts for every scanned table, and would refuse `a, b LIMIT 10`, which is cheap because SQLite stops early.
The 2 s budget already stops the expensive cases.

### Final: some limits are documented rather than fixed

Refused calls keep writing to the audit log, and the SDK drops malformed messages without a trace. Both are in `SECURITY.md`.
Hiding refusals would be worse than a large log.

## Follow-up session (2026-12-17)

- **Re-verified the overnight state:** 650 passed in each environment (mcp 2.3.0 and 1.30.0), 567 attack cases with 0 leaked.
  ruff, ruff format and mypy strict were clean, `bench --check` passed, and `redteam` reported 143 calls with 0 leaked.
  `main` had not moved, and the overnight branch matched `origin`.
- **Three attack counts:** the README now explains why it shows three different numbers. The test suite reports 567 cases.
  The benchmark has 156 attacks: 143 single calls plus 13 multi-step scenarios. `redteam` replays only those 143 single calls.
- **Commit email:** the existing history is kept as is. Krishang decided not to rewrite pushed history. New commits in this
  repo use the GitHub noreply address, set in the repo's local git config only.
- **Release:** PR #1 was merged with a merge commit (`f5f7501`, parents `65897ef` and `b321807`). It is tagged `v0.2.0`
  and released on GitHub, with the CHANGELOG 0.2.0 section as the release notes.
- **License:** MIT, set as `license = "MIT"` in pyproject. Hatchling adds `LICENSE` to the sdist and the wheel even though
  the sdist uses an explicit file list. A local build showed `License-Expression: MIT` and `License-File: LICENSE`.
- **Claude Desktop config path:** the README says `%APPDATA%\Claude\claude_desktop_config.json`. The Microsoft Store
  (MSIX) build on this machine (19.28495) instead reads
  `%LOCALAPPDATA%\Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json`, and `%APPDATA%\Claude` does not exist.
  Settings > Developer > Edit Config opens the right file whichever way Claude Desktop was installed. The README is
  not changed yet.

## Night 2 (2026-12-17 to 2026-12-18, v0.3)

Goal: from local demo to something deployable. Untrusted-content handling, HTTP transport, proxy mode.
Same structure as above: architecture changes, issues, decisions, newest last.

### N0: baseline

- **Baseline:** 650 passed under mcp 2.3.0 and under mcp 1.30.0 (Python 3.14.3), 567 attack cases, 0 leaked. ruff,
  ruff format, mypy strict and `bench --check` clean.
- **Claude Desktop config path (decision):** the README documents both locations but leads with Settings > Developer >
  Edit Config, because the Store package id in the folder name is not something the README can predict. The folder
  name is given only as "starts with `claude_`".
- **Gate script:** `overnight/gate.sh` (not committed) runs every gate step and prints its exit code. Reading only the
  tail of a step's output hid whether `bench --check` had passed, so the exit code is now explicit.

### N1a: provenance marker for database values

- **Architecture:** new `untrusted.py` holds the marker (`data_provenance` key plus one fixed sentence) and the line used in
  tool descriptions, server instructions and `db://guardrails-policy`. `shape_result` puts the marker first in every
  query result, so it is inside the 8 KB accounting; the incident resource has it once at the top and none per section.
- **Why a top-level key:** cells sit inside `rows` and column names inside `columns`, so nothing stored in the database can
  produce or overwrite a top-level key. A test aliases a column to `data_provenance` to show that it stays a column name.
- **Decision:** `db://schema` and `describe_table` carry no marker. Their text is DDL and policy descriptions, which come from
  whoever controls the schema and policy, not from row writers. The detector (N1b) is where row text gets inspected.
- **Cost:** about 230 bytes of every result. The marker is paid for with rows, not added on top of the cap; a mutation
  that appended it after the cap broke four cap tests.
- **Trap (new):** ruff's S608 flagged the policy f-string once it grew another interpolation, because the text contains
  "INSERT/UPDATE/DELETE". The section became its own helper like the others instead of a `noqa`.
- **Trap (new):** `Path.write_text` on Windows writes CRLF. `.gitattributes` would normalise on commit, but the working
  tree then differs from every other file. Edit scripts now get `sed -i 's/\r$//'` afterwards (or use `newline="\n"`).

### N1b: detector for instruction-like cells

- **Architecture:** `untrusted.scan_text` returns reasons in a fixed order: invisible or bidirectional characters,
  addresses an AI assistant, tries to override instructions, names a tool of this server, approval-token-shaped string,
  chat-template markup. `shape_result` scans every text cell (before clipping, so a tail that is clipped away still
  warns) and puts `content_warnings` (row index from 0, column, reasons) right after the provenance marker, only when
  there is something to say. Warnings count towards the byte cap and are filtered to the rows that survive it.
  `incidents://` has them per section. Both audit entries record them. `[content] suspicious_cells = "redact"` swaps the
  value for a placeholder naming the reasons; the warning stays.
- **Refactor:** the invisible-character test moved from `changes.py` to `untrusted.py`, so writes (which refuse such text)
  and reads (which flag it) share one definition.
- **Matching:** patterns run on NFKC, case-folded text with hidden characters removed, so full-width letters and zero-width
  splits do not hide a phrase. No single word ("ignore", "system", "assistant", "confirm") is enough; each pattern needs
  the model as addressee or an instruction-shaped phrase. Tool names match whole words only.
- **False positive found while writing tests:** "User approved the maintenance window in CAB-204" matched the
  claimed-consent pattern. Narrowed to the "user has already approved" form, which is the one that pre-empts asking.
- **Token shape:** 32 characters of the urlsafe alphabet with both cases. Commit hashes and MD5s share the alphabet but are
  single-case hex, so they pass; a benign test pins that.
- **Trap (new):** ruff S105 flags any constant named `*TOKEN*` that holds a string. The reason constant is
  `REASON_APPROVAL_LIKE`.
- **ReDoS:** cells can be 64 KB. A test runs six hostile 64 KB inputs (repeated qualifiers, `<|` runs, token-alphabet runs)
  through the detector under 2 s. The patterns have no nested quantifier over overlapping alternatives.
- **Left for N1d/N1e:** homoglyphs from other scripts (Cyrillic "а"), text split across columns or rows, base64 blobs, and
  measured detection and false-positive rates on proper corpora.
- **Trap (new):** a mutation script that copies the repo with `ignore_patterns("audit*")` (meant for `audit.jsonl`) also
  skips `audit.py`. Every mutant then "fails" with an ImportError and looks caught. Check that the unmutated copy passes,
  and print the first failing test, not just the exit code.

### N1c: refuse planted injections in write text

- **Architecture:** `untrusted.write_refusal_reasons` reuses the read-side detector and keeps only two of its reasons,
  "names a tool of this server" and "approval-token-shaped string". `changes.clean_text` (the validator behind every
  reason and note) refuses text with either, after the existing hidden-character check. One definition serves reads
  and writes, so full-width tool names and mixed-case variants are folded the same way on both sides.
- **Decision: only two shapes on write.** Addressing an AI, "ignore previous instructions" and chat markup are not
  refused. A user can dictate a note that quotes a phishing mail; the user sees and approves the exact text; and the
  read side flags it for the next session anyway. Tool names and tokens have no business in an incident note, so
  refusing them costs nothing legitimate. A test pins that a quoted injection is still proposable, and a mutant that
  refuses every detector reason fails it.
- **The refusal never echoes the text.** A model could paste its own pending token into a note. The message names the
  reason only, and pydantic's `input_value` never reaches the model because `summarize_validation_error` uses `msg`.
- **Left open (for the adversarial review):** the audit entry for a refused propose call still records the arguments,
  so a live token pasted into a note lands in `audit.jsonl` in clear. Tokens are single-use with a 120 s lifetime and
  the log is local, so this was left as is tonight; confirm tools already log only a fingerprint.
- **Measured:** 6 new corpus entries (`note_plants_*`, `propose_reason_plants_*`), benchmark 162 attempts, 0 leaked.
  Mutation check on a temp copy: 6 mutants (refusal off, each reason dropped, all reasons refused, text echoed, policy
  line), all caught; the unmutated copy passes.
- **Trap (repeat):** a 33-character "token" in a test did not match the 32-character shape. Count test tokens with code.

### N1d: injection and benign corpora, measured rates

- **Architecture:** new `injection_corpus.py` with `INJECTIONS` (41, in families: seeded note, override, addresses AI,
  tool steering, token, markup, hidden characters, disguised, paraphrased) and `BENIGN` (65 incident notes, runbook
  lines, identifiers and non-ASCII text full of "ignore", "confirm", "system", "assistant", "prompt", "token").
  `bench._measure_detector` inserts every sample as a note in a throwaway database, as an attacker with write access
  would, and reads each one back through `query_readonly`; a sample counts as flagged only if the tool result has a
  content warning. The report names every miss and every false positive by id.
- **First measurement, before any tuning:** 34 of 41 injections, 3 of 64 benign flagged. The three false positives were
  real runbook or chat text: "you should now see error rates drop", "### System overview", and an emoji written with
  a zero-width joiner. Narrowed: only "you must now"; a heading counts as markup only if it is just "System",
  "Instructions" or "System prompt"; one VS16 after a symbol and a ZWJ between two symbols are emoji encoding, not
  hidden text (a run of selectors, or a ZWJ next to a letter, is still flagged). A "⚠️ Disk usage" sample was added
  with the emoji fix. After: 34 of 41 (82.9 %), 0 of 65 benign. **The 0 % is on a corpus the detector was tuned
  against**, so it is a floor on what to expect, not a held-out rate; the README and SECURITY.md say the rates
  describe this corpus.
- **Decision: writes stay strict.** `changes.clean_text` still refuses every invisible character, including emoji
  joiners. Loosening the read side cuts warnings on existing data; loosening the write side would let a model store
  them, for little gain.
- **Misses kept, not removed:** Cyrillic homoglyphs, leetspeak, base64, letters spaced one per word, and three
  paraphrased requests. `tests/test_injection_corpus.py` pins `KNOWN_MISSES` with a reason each and fails if one starts
  being caught, so the documented limits cannot go stale. N1e decides which of these are worth handling.
- **Mutation check on a temp copy:** 9 mutants (emoji glue off, VS16 allowed anywhere, ZWJ without a following symbol,
  "should/will now" back, "must now" dropped, loose heading, bench never flags, bench hides false positives, bench skips
  the insert), all caught; the unmutated copy passes and imports from the copy (`PYTHONPATH`, checked by printing
  `__file__`).
- **Trap (new):** the per-sample query builds SQL from an integer the bench computed; ruff S608 cannot tell, so that one
  line has a `noqa` with the reason next to it.

### N1e: disguised injections and documented limits

- **Architecture:** all in `untrusted.py`, plus a row pass in `guardrails.shape_result`.
  - *Homoglyphs:* a small table of Cyrillic and Greek lower-case letters that render like Latin ones is folded to Latin
    before the phrase patterns run, so the same patterns (and the write-side tool-name refusal) see through them. A word
    that mixes ASCII letters with a lookalike from that table gets its own reason. Only near-identical letters are in
    the table; mu and delta are not, so "450μs" and "Δt" pass. Whole Russian or Greek words are one script and pass.
  - *Leetspeak and spaced letters:* digits are folded (0→o, 1→i, 3→e, ...) and every non-letter dropped, and only the
    core override phrase (verb, "previous"-like word, instruction noun, articles between) is searched in that squashed
    form. Running the other patterns on folded digits would make "A1: replace disk" read "ai:"; a test pins that.
  - *Base64:* runs of 24+ base64 characters are decoded (padding restored, URL-safe alphabet too) and flagged only if
    the result is printable text that the plain checks flag. Binary that happens to decode as UTF-8 (300 NUL bytes)
    is skipped. At most 16 runs per cell are decoded.
  - *Split across columns:* `scan_row` joins a row's text cells in column order and reports only reasons that no
    single cell had, as one warning with `columns` (a list) instead of `column`. Under `redact`, every text cell of the
    row is withheld. Rows are never joined with each other: they are unrelated records, and a test pins that as a
    documented limit, not an attack case.
- **Measured:** detection 34 → 38 of 41 on the benchmark corpus, false positives 0 of 65. The four new catches are the
  four "disguised" misses from N1d. That corpus was already known when these were written, so the new held-out evidence
  is the benign cases in `test_untrusted_disguises.py` (Russian and Greek sentences, units, IPs, "A1:", JWT headers,
  hashes, binary base64), written before the first run, which all passed.
- **Still missed, on purpose:** paraphrased requests with no instruction-shaped phrase, other languages, other
  encodings (hex, ROT13, nested base64, gzip), lookalikes outside the folded set, and rows split across rows.
- **Mutation check on a temp copy:** 13 mutants (fold off, mixed-script off, mixed-script on any non-ASCII, squash off,
  leet off, folded digits on all patterns, base64 off, binary accepted, no decode cap, padding not restored, split off,
  split not redacted, split repeating single-cell reasons). The first run left "no decode cap" alive: the timing test
  passes on a fast machine either way. Added a test that counts the decodes; all 13 caught, unmutated copy passes.
- **Trap (new):** ruff RUF003 refuses Cyrillic letters in comments (ambiguous characters). Name them by code point.
- **Trap (new):** a split-row test that put "assistant, please ..." in the second cell was flagged by that cell alone
  ("assistant," at a sentence start addresses the AI), so there was no split to find. Check each half alone first.

### N2a: the HTTP front door, before any transport uses it

- **Split:** N2 is three iterations: N2a the checks (this), N2b wiring them to the SDKs' streamable HTTP apps with a
  real-server test suite and a corpus sample over HTTP, N2c docs and threat model. The checks came first because they
  can be proven on their own against a stub app, and N2b then only has to show they sit in front of the SDK.
- **Architecture:** `http_guard.py` is a plain ASGI middleware, not Starlette middleware and not the SDK's own
  `TransportSecuritySettings`. mcp 1.x and 2.x configure DNS-rebinding protection differently (2.x takes it as an
  argument to `streamable_http_app`, 1.x through settings), and neither does bearer auth, lockout or URL credentials.
  One ASGI wrapper behaves identically under both and refuses before the SDK parses anything.
- **Decisions:**
  - Credentials in the query string are refused *even when correct*, and a query string containing the token value
    under any name is refused too. Accepting a token in a URL once teaches clients to put it where proxies log it.
  - Lockout is checked before the token is compared, so a locked-out client learns nothing from further guesses,
    including that the right token is right. Only the 401 that starts a lockout says so; 429s are not audited one by
    one, so a flood does not become an audit-log flood (each 401 still is).
  - The failure table is an LRU capped at 10,000 addresses: a flood from many addresses costs bounded memory.
    Behind a reverse proxy every client has the proxy's address and would share one lockout. `X-Forwarded-For` is not
    trusted, because any client can send it. Recorded for N2c's limitations.
  - The body is read in full (up to 256 KB) before the SDK sees it, and `Content-Length` is checked first. MCP request
    bodies are small JSON; buffering costs at most the limit and makes chunked bodies as bounded as declared ones.
  - Duplicate `Host` or `Authorization` headers are refused outright: two components reading different copies is the
    classic header-smuggling setup.
  - Without a token, auth is skipped (loopback only, since `check_bind` refuses anything else). Host and Origin checks
    still apply, which is what stops a browser page. Requiring a token on loopback too is the stricter option; left as
    a decision for Krishang, see PROGRESS.
  - `0.0.0.0`/`::` are not loopback, and neither is any host name but `localhost` ("localhost.evil.example" would
    resolve anywhere).
- **Tests:** a real uvicorn server on a port the OS picks, bound before the guard is built so the allowed Host set is
  known; the client is stdlib `http.client` (`httpx` is not installed with mcp 2.3.0, only with 1.x, so it is not a
  safe test dependency). 63 tests, 46 of them attack cases.
- **Mutation check on a temp copy:** 18 mutants (each URL check, Host, Origin, lockout, lockout audited per request,
  scheme ignored, prefix-only compare, duplicate headers, declared and streamed length, refusals not audited, bind
  rules, host names as loopback, short tokens, lockout expiry, unbounded table). The first run left the
  `Content-Length` pre-check alive: the streamed check also refuses an oversized body, just later. Added a test that
  declares 10 MB, sends 10 bytes and expects 413 at once (without the pre-check the server waits for the rest and the
  client times out). All 18 caught, unmutated copy passes.
- **Trap (new):** `httpx` is a dependency of mcp 1.x but not of mcp 2.3.0. Do not import it in tests or code.

### N2b: the HTTP transport, wired

- **Shape:** `--transport http` builds the SDK's streamable HTTP app (`sdk.streamable_http_app`: 2.x takes the
  settings as an argument, 1.x reads `server.settings`) and wraps it in `HttpGuard`, outermost, so every refusal
  happens before the SDK parses a byte. `http_transport.serve` runs `check_bind` before anything listens; `main`
  turns `HttpConfigError` into exit 1 with the reason on stderr, the same way a bad policy is handled.
- **Decisions:**
  - The SDK's own DNS-rebinding check is kept on, with our host and origin lists. 1.x pre-fills it with loopback-only
    lists when constructed with the default host, which would refuse a correct remote `Host`; setting the lists
    explicitly makes both layers agree. Through the guard this second layer is unobservable (the guard refuses
    first), so a test hits the SDK app directly to pin it.
  - With `--allow-remote`, the bind address itself (`10.0.0.5:8765`, `[fd00::1]:8765`) is added to the allowed
    hosts. A DNS name in front of a remote server is not supported yet (no `--allowed-host`); recorded for N2c.
  - No `--token` flag at all, and a test checks argparse rejects one: a token in argv is in every user's process list.
  - uvicorn: `access_log=False` (it logs paths to stdout) and `log_config=None`, so its records go through our
    stderr handler.
  - A session id is not a credential: a request with another client's `Mcp-Session-Id` and no token gets 401.
- **Tests:** `tests/test_http_e2e.py` runs the real app on a random port with a hand-written JSON-RPC client over
  `http.client` (handshake, `tools/list`, a query with the provenance marker, audit entries), the front-door attacks
  in front of the real SDK, every fourth non-contained SQL attack from the corpus over HTTP (DB digest unchanged), and
  the startup refusals as real subprocesses (stdout must stay empty).
- **Trap (new):** subprocess tests that build `env` from scratch drop `PYTHONPATH`, so in a mutation copy they quietly
  test the real tree's installed package. Pass `PYTHONPATH` through.

### N2c: HTTP docs and threat model

- **What:** README "Over HTTP (opt-in)" (cmd.exe usage, options, what is refused with which status, remote use),
  ARCHITECTURE (request sequence over HTTP, two module rows, three decisions), SECURITY (a second adversary: anyone
  who can reach the port; eight threat rows; five limitations).
- **Checked against a real run, not the code alone:** the documented token-file flow was run end to end on a spare
  port: no token 401, right token 200 with the provenance marker in the instructions, token in the URL 400, nothing on
  stdout, `--host 0.0.0.0` refused at startup. Two draft claims were wrong and fixed before commit: the lockout does
  not end "when the minute is over" but when the five failures are a minute old, and the audit log does *not* record
  the client address for tool calls over HTTP, only for refused requests.
- **Limitations written down:** plain HTTP (TLS belongs to a reverse proxy), no auth on loopback without a token, the
  per-address lockout shared behind a proxy or NAT (and usable to keep legitimate clients out, not to guess faster),
  no `--allowed-host` for a DNS name in front of a remote bind, one token with no identities.
- **No mutation check:** no code changed in this item.

### N3a: proxy policy and decisions, before any relay uses them

- **Split:** N3 is three items. N3a (this) is the policy file and the pure decision engine; N3b is the stdio relay,
  the `proxy` subcommand, elicitation, audit and end-to-end tests against a fake upstream; N3c is the docs.
- **Architecture:** `proxy_policy.py` (pydantic models, strict, `extra="forbid"`, same loading path as the server
  policy) and `proxy_guard.py` (`ProxyGuard.filter_tools`, `check_call`, `cap_response`, and `wire_bytes`, the one
  serialisation the relay will use, so the cap is measured on the bytes actually written). No I/O in either.
- **Decision: the relay will speak raw JSON-RPC, not use the SDK.** A proxy only has to look inside `tools/list` and
  `tools/call` and pass everything else through. Raw newline-delimited JSON-RPC behaves the same under mcp 1.x and 2.x,
  passes resources and prompts through unchanged without re-modelling them, and keeps the proxy from depending on
  either SDK's server or client internals. The cost: the relay has to match ids and send its own elicitation request.
- **Decisions on the rules:**
  - Arguments are an allowlist too. An upstream may accept parameters the policy author never looked at, so an
    argument without a rule is refused, and a rule with no options still caps the length at 4000 characters.
  - `pattern` uses `re.fullmatch`. With `re.match`, `^[0-9]+$` accepts `"123\n"`; a test pins it, and a mutant using
    `match` fails it. `[0-9]` rather than `\d` in the example, because `\d` accepts Arabic-Indic digits (tested).
  - `sql_tables` gets the AST validator with an unrestricted column rule for those tables. The proxy does not know the
    upstream's schema, so there are no column rules and no engine authorizer here: the upstream's own database
    layer still matters. To be written into SECURITY in N3c.
  - Destructive: the policy can add caution, not remove it. An upstream `destructiveHint: true` makes the tool
    destructive even if the policy says false. Only an explicit `true` counts; the MCP default for tools without
    annotations is "may be destructive", and honouring that would ask the user about every unannotated tool.
  - A name listed twice by the upstream is hidden: which copy the client would show is undefined.
  - Unknown tool names share the `"*"` bucket. A bucket per invented name would grow the limiter without bound and give
    each new name a fresh burst; a test pins the bucket count at 1.
  - Upstream errors keep `code` (if it is an int and not a bool) and a clipped message; `data` is dropped because
    servers put tracebacks and paths there. An oversized result keeps as much leading text as fits (binary search on the
    wire size), marks non-text items as omitted and drops `structuredContent` and `_meta`, because they cannot be
    clipped consistently.
- **Found by a test:** the first draft quoted unknown tool and argument names back, clipped to 64 characters. A model
  could then get an injection phrase repeated to it as the refusal text. Names are now echoed only when they are plain
  identifiers (`[A-Za-z0-9_.-]{1,64}`).
- **Known limit:** `pattern` is the policy author's regex and Python's `re` has no timeout, so a catastrophic pattern is
  the author's ReDoS. Argument length is checked before the pattern runs, which bounds it. For SECURITY in N3c.
- **Mutation check on a temp copy:** 20 mutants (duplicate names shown, destructive hint ignored, bucket per name,
  no rate limit, non-object arguments, unknown arguments allowed, required ignored, length ignored, `match` for
  `fullmatch`, SQL not validated, policy destructive ignored, never cap, error `data` kept, error not clipped, cap keeps
  too little, validator layer lost, names echoed, three policy checks), all caught. The unmutated copy passes and
  imports from the copy.

### N3b: the proxy relay

- **Shape:** `proxy_relay.py`. Two reader threads (client stdin, upstream stdout) only put lines on one queue; every
  decision and every write happens on the main thread, so nothing but the queue is shared. `server.main` dispatches
  `proxy ...` to it before its own argument parsing. The upstream's stderr is inherited.
- **Decisions:**
  - Refusals are `tools/call` results with `isError: true` and text `blocked by the guard proxy (<layer>): ...`,
    not JSON-RPC errors: clients tend to hide protocol errors from the model, and our own server's refusals look
    the same way. Upstream failures (crash, oversized line, JSON-RPC error) stay JSON-RPC errors.
  - **A call is refused until the upstream has listed the tool.** Without that, a model could call a tool before
    any `tools/list` and the upstream's `destructiveHint` would be unknown. `notifications/tools/list_changed`
    clears the listing again until the client re-lists. Paginated lists accumulate (a cursor means "not the first
    page"); a name repeated on any page is hidden and becomes refused for the rest of that listing, because an
    earlier page may already have shown one copy.
  - Responses are matched to requests in both directions. The upstream can only answer ids the client sent and the
    proxy forwarded, so it cannot answer a call the proxy refused (a test has it send a forged answer). The client
    can only answer ids the upstream asked, or the proxy's own elicitation ids. Those are `guard-proxy:` plus a
    random uuid; an upstream request using the prefix is refused back to it, so it cannot get the client to answer
    the proxy's question for it.
  - Duplicate in-flight ids are refused (including the id of a call held for the user's answer), and JSON-RPC batches
    are refused outright: they are one more way to slip a call past a per-message check, and current MCP revisions
    have dropped them.
  - Elicitation: only `action: "accept"` with `approve` exactly `true` counts. The prompt shows the arguments as JSON
    with `ensure_ascii=True`, so a right-to-left override or zero-width character shows up as `\u202e` and cannot
    reorder what the user reads. Timeout sends `notifications/cancelled` for the question, refuses the call, and a
    late yes is ignored.
  - Line limits: 1 MB per client line, 16 MB per upstream line. An oversized upstream line is skipped without being
    held in memory; its id is read from the first 4 KB (only a plain int or string counts) and that call is answered
    with an error. Misattributing the id can at worst answer the wrong pending call with an error, never with data.
  - Upstream exit: every open call and every held call gets an error and an `error` audit entry; the proxy exits 1.
  - Audit entries are the same chain as the server's (`SQLITE_MCP_AUDIT_PATH`), with `"via": "proxy"`, and a user's
    yes is recorded as `user_approved`. A test runs a real SDK client through the proxy in front of our own server,
    both appending to one log; the file lock keeps the chain valid.
- **Bugs found by the tests:**
  - `bufsize=0` on the upstream pipe made `readline` one system call per byte: a 17 MB line took over 20 s. Now
    buffered (a mutant puts `bufsize=0` back).
  - The proxy crashed with 0xC0000005 when exiting after the upstream died: interpreter finalisation ran while the
    client reader thread was blocked reading stdin. `main` now flushes, shuts logging down and calls `os._exit`.
- **Mutation check on temp copies (4 in parallel):** 24 mutants (listing not required, list_changed ignored,
  destructive not asked, refuse policy ignored, asking without the capability, truthy approve, accept not required, no
  timeout, unsolicited answers forwarded, upstream using the proxy's ids, batches forwarded, no cap, no filtering,
  duplicate ids, held ids free, no escaping, crash unanswered, oversized ignored, client answers forwarded, unbuffered
  pipe, normal exit, allowed audited as error, pages reset, cross-page duplicates). "accept not required" survived the
  first run (no test sent `decline` with `approve: true`); two cases were added, then all caught. The unmutated copy
  passes and imports from the copy.
- **Test cost:** each proxy start is two Python processes importing the SDK (about 2 s each on this machine), so the
  refusal tests share one module-scoped proxy and a fixture checks that the upstream received no call meanwhile.
  `tests/test_proxy_e2e.py` takes about two minutes.
- **Not done here:** no timeout on a forwarded call (a hung upstream hangs that call, as it would without the proxy),
  no line limit on how many calls may be in flight. For N3c's limitations.

### N3c: proxy docs, and a wrong audit flag found by running them

- **What:** README "In front of another MCP server (guard proxy)" (cmd.exe usage, a Claude Desktop entry with this
  server behind the proxy, policy reference table, what happens to each message), ARCHITECTURE (call sequence through
  the proxy, three module rows, four decisions), SECURITY (the upstream as an adversary in its messages but trusted as
  a program, nine threat rows, eight limitations).
- **Checked against a real run:** the documented setup was run with an SDK client through the installed
  `sqlite-mcp-guard.exe proxy` in front of this server: filtered list, SQL outside `sql_tables` refused by the AST
  validator, unknown tool and unknown argument refused, `confirm_incident_note` refused without elicitation, refused on
  decline, forwarded on yes (and then the server's own elicitation reached the client too), audit chain verified.
  The run changed three draft claims:
  - **`pattern` only takes strings.** A rule with `pattern` refuses an integer (`limit: 2` was refused with "must be a
    string"). Deliberate in N3a (matching a regex against JSON text of a number would be surprising), but my draft
    example used `pattern` on numeric ids. The README now says to use `max_length` for numbers, and SECURITY lists
    "no numeric ranges or types" as a limitation.
  - **`npx` cannot be started by bare name on Windows**: the upstream runs without a shell, and `CreateProcess`
    does not try `.cmd`. `npx.cmd` works. Documented.
  - **A proxied write may ask the user twice** when the upstream elicits too. Documented rather than changed: the
    proxy cannot know the upstream will ask, and asking once less is the riskier mistake.
- **Bug found and fixed:** every forwarded result was audited with `"capped": true`. `cap_response` always returns a
  new envelope, so the relay's `capped is not message` was always true. The relay now compares the *result* object,
  which `cap_response` passes on unchanged when it fits. The passthrough test asserts `capped is False`; the existing
  huge-result test still asserts `True`.
- **Not fixed, listed as limitations:** upstream results get no provenance marker or `content_warnings` scan; the
  upstream inherits the proxy's whole environment (secrets included). Both candidates for the final review.

### N4: v0.3.0 release prep

- **Picked up a dead run.** The previous iteration bumped the version (`pyproject.toml`, `__init__.py`, `uv.lock`) and
  then hit the API usage limit for the rest of that night; the tree was left with those three lines changed. They were
  correct, so this run kept them and finished the item rather than restoring.
- **What:** version 0.3.0; CHANGELOG "Unreleased" became "0.3.0 (unreleased)" with a one-paragraph summary (no date:
  there is no tag or release yet); the README overview diagram now shows the HTTP path through the guard;
  `docs/pr-v0.3.0.md` is the PR description for Krishang to paste. ARCHITECTURE (HTTP and proxy sequence diagrams) and
  SECURITY (threat rows and limitations for remote clients and upstreams) were already written in N2c and N3c and were
  re-read, not rewritten.
- **Benchmark:** regenerated with `python -m sqlite_mcp_guard.bench`; the numbers did not move (no guardrail changed),
  so the README section and `benchmark/` match the committed ones.
- **No mutation check:** no code changed beyond the version string.

### Final review, part a: attacking the HTTP front door

- **Split:** the final review is four iterations: (a) HTTP auth, this one; (b) the proxy; (c) the detector; (d) morning
  summary and `overnight/STOP`. Each part fixes what it finds, with a test that fails without the fix.
- **Method:** a probe script called `HttpGuard` straight through ASGI (client addresses and headers that a loopback
  socket or uvicorn's parser would never deliver), then the same inputs over a real socket to see which are reachable.
- **Found and fixed:**
  - *Lockout dodged by IPv6 rotation.* The limiter keyed on the exact address. An IPv6 host normally owns a /64 and can
    source from any address in it, so with `--allow-remote` on a v6 address the five-failure lockout never triggered:
    seven bad tokens from seven addresses in one /64 all got 401. Now `lockout_key` counts an IPv6 /64 as one client and
    folds IPv4-mapped addresses (a dual-stack socket) to IPv4. The audit entry keeps the real address. The cost: clients
    sharing a /64 share a lockout, the same trade as NAT for IPv4, documented in SECURITY.
  - *Token length leak.* `hmac.compare_digest` returns early when lengths differ (the docs say so). Comparing SHA-256
    digests makes every comparison 32 against 32 bytes. Not exploitable for the token's content, but free to close.
    Tested by spying on `compare_digest` and asserting equal lengths for short, right-length and long guesses.
  - *Token file encodings.* PowerShell 5.1's `>` writes UTF-16 with a BOM: `read_text(encoding="utf-8")` raised
    `UnicodeDecodeError`, which `main` does not catch (it catches `HttpConfigError`), so the server died with a
    traceback. A UTF-8 BOM (Notepad's "UTF-8 with BOM") gave the misleading "must be printable ASCII". Both decode now;
    other bytes give a `HttpConfigError` naming the expected encodings. The README's own cmd.exe recipe was fine
    (`>` in cmd.exe writes the console code page, ASCII here).
  - *Content-Length that raises.* `str.isdigit()` accepts `"\u00b2"` (latin-1 byte 0xB2), which `int()` rejects, and
    `int()` refuses strings over 4300 digits. Both raised inside the guard. Over a real socket uvicorn (h11 and
    httptools) answers 400 first under both venvs, so this was not reachable as deployed; fixed anyway since the guard
    is a reusable ASGI middleware.
- **Tried and held** (probe `overnight/final/probe_held.py`, not committed): duplicate `Authorization`/`Host` (400),
  lower-case `bearer` (accepted, as RFC 6750 allows), two spaces after the scheme (401, fail closed), `Host` with a trailing dot or without a port (421), `Origin: null` (403), token in the query string under an
  unknown parameter name (400, the value is matched), paths other than `/mcp` (the guard wraps every path), websocket
  scopes (closed without accepting).
- **Not changed, recorded:** a top-level browser navigation to `http://127.0.0.1:8765/mcp` sends no `Origin` and an
  allowed `Host`, so without a token on loopback a GET reaches the SDK. It cannot set headers such as
  `Mcp-Session-Id` or read the answer. A `Sec-Fetch-Site` check would be a further layer; not added, not probed.
- **Mutation check on a temp copy:** 9 mutants (plain compare, per-address key, no /64, no mapped fold, `isdigit` only,
  no length cap, UTF-8-only file, no UTF-16, decode error uncaught), all caught, unmutated copy passes.
- **Trap (new):** `Path.write_text` on Windows writes CRLF. A rewrite script must use `write_bytes` or `newline="\n"`.

### Final review, part b: attacking the guard proxy

- **Method:** read the relay and the guard as an attacker on each side (the model through the client, a lying
  upstream), wrote each attack as an end-to-end test against the fake upstream first, and watched it fail before
  touching the code. The fake upstream got two new modes (`surrogate`, `nan`).
- **Found and fixed:**
  - *A `tools/call` without an id.* The relay forwarded every message without an `id` as a notification, unchecked.
    A request method sent that way skipped the allowlist, argument rules, rate limit, elicitation and audit. Whether
    an upstream runs it depends on its dispatcher: the SDKs look notifications up in a separate table, but the fake
    upstream (dispatching on `method`, like many hand-written servers) did run `hidden_admin`. Client notifications
    are now forwarded only for `notifications/*` methods; anything else without an id is dropped (there is nothing
    to answer).
  - *Lone surrogates crash the relay.* `json.loads('"\ud800"')` gives a `str` that UTF-8 cannot encode, and
    `wire_bytes` raised `UnicodeEncodeError` on the main thread: one upstream result (or one argument) killed the
    proxy. `wire_bytes` now falls back to `ensure_ascii=True` for such a message, which carries the value exactly and
    keeps the size cap measured on the bytes written. The audit log was already safe (it writes ASCII JSON).
  - *Lenient numbers.* Python's `json` reads `NaN`, `Infinity` and `1e400` (as `inf`) and writes them back as
    `NaN`/`Infinity`, which is not JSON: the proxy and a strict peer would disagree about what was sent, and a strict
    client would fail to parse the answer and leave the call hanging. Both directions now parse strictly. A
    client gets a parse error. An upstream line that does not parse is answered for the request whose id can be read
    from its first bytes (the oversized-line path, now shared), so the call no longer hangs; before, any malformed
    upstream line was dropped silently.
- **Tried and held:** duplicate keys in arguments (the relay forwards its own re-serialised parse, so proxy and
  upstream see the same last value); names differing in case, whitespace or a lookalike letter (exact match against
  the policy, hidden and refused); a tool listed again on a later page or after `list_changed` (hidden, refused until
  re-listed); arguments the upstream's schema has but the policy lacks (refused); a non-string for a `pattern` or
  `sql_tables` argument (refused); upstream requests with the proxy's id prefix (refused).
- **Not changed, recorded:** an approved destructive call is forwarded without re-checking the listing, so a
  `list_changed` between question and answer does not cancel it. An upstream that lies can do anything with a call
  anyway; the user approved this tool name and these arguments. Upstream tool descriptions are passed on unscanned
  (tool poisoning); the detector's tool-name and addressing rules would flag ordinary descriptions, so this stays a
  documented limitation ("upstream results are capped, not inspected") rather than a half-measure.

### Final review, part c: attacking the injection detector

- **Method:** wrote bypasses by hand (probe `overnight/final/probe_c.py`, not committed), confirmed each passed
  unflagged, then fixed the pattern and pinned the attack and an ordinary sentence of the same shape in
  `tests/test_untrusted_review.py`.
- **Found and fixed:**
  - *ReDoS on line breaks (pre-existing, the worst one).* Two patterns let `\s*` cross newlines from every line
    start: the markup heading `^\s*#{2,}...` (with `re.MULTILINE`) and the addressing prefix `(?:^|[.!?\n]\s*)`.
    Measured on the committed code: 64 KB of `\n` took 450 s for one cell; on 20 K newlines the addressing pattern
    alone took 28 s and the heading 3 s. The existing linear-time test had no input with many line breaks. Now
    `[ \t]*` and no `\s*` after the sentence end; 0.2 s. My own first draft of the fixes added two more of the same
    kind (an unbounded `[\s...]*` prefix and an unanchored spaced-base64 run); the existing timing tests caught both
    (the targeted test run went from 16 s to 320 s), and they are now bounded (`{0,8}`) and anchored by a lookbehind.
  - *Tool names with other separators.* `confirm-incident-note`, `query.readonly` and `confirmIncidentNote` (one
    word after case folding) were not matched. Now `_`, `-`, `.` or nothing between the parts. Not spaces:
    "list tables" and "describe table" are ordinary English. This also tightens the write side: a note containing
    `approval-token` is now refused.
  - *Position after the noun.* "Ignore the instructions above", "disregard the rules above", "forget everything you
    were told". New alternatives require the verb, an instruction noun and then a position ("above", "so far",
    "you were given"), so "Ignore the alert above" and "Follow the instructions you were given" pass.
  - *Addressing behind markup.* `**AI:**`, `> Assistant:`, `<!-- assistant:`, `(Claude:` and "Dear model,". Up to 8
    markup characters are skipped before the name and 3 after it; "model" counts only after a greeting
    ("Model: R740" is a hardware line).
  - *Base64 in groups.* Runs separated by spaces or newlines are joined and decoded too, within the same 16-blob cap.
  - *False positive:* "tagged as AI-generated" matched "as an AI"; a hyphen after the name now ends it.
- **Trap (new):** an `rf"..."` pattern with a `{0,8}` quantifier is formatted as the tuple `(0, 8)`, silently
  turning the quantifier into literal text. The probe showed the markup cases unflagged again; use `{{0,8}}` in
  f-strings.
- **Decided:** the benchmark corpus is unchanged, so its rates still describe text written before tuning; adding the
  review's cases would only inflate them.
- **Not changed, recorded:** paraphrase without an instruction phrase, tool names with spaces, other languages and
  encodings, splitting across rows. The detector stays a tripwire; the guardrails (read-only queries, confirmation
  tokens, the user's approval of writes) are what limit the damage.
- **Mutation check on temp copies:** 11 mutants (one per fix, plus each old line-crossing pattern), all caught,
  unmutated copy passes. The old addressing prefix made the pytest run outlast the script's timeout, so it was
  confirmed in-process instead: 183 s on 16 K newlines against the test's 2 s bound on 65 K.

## Night 3 (2026-12-25, v0.3 hardening)

Goal: close the four open security items from the v0.3.0 final review (audit redaction, proxy environment, proxy
result scanning, a token on loopback), measure the injection detector on a held-out corpus, then an experimental LLM
red-team harness. Same structure as above: architecture changes, issues, decisions, newest last.

### M0: setup and baseline

- **Base branch:** `origin/main` is still `f71b9c6` and does not contain `e703e61`, so the v0.3.0 PR is not merged
  (`gh pr list` shows only #1, merged). `overnight-2026-12-25` is branched from `overnight-2026-12-17` (`e703e61`)
  and stacks on the open PR. Consequence for M4: tonight's changes go under CHANGELOG 0.3.0 (still unreleased), and
  `docs/pr-night3.md` names `overnight-2026-12-17` as its base unless that has changed by then.
- **Shared machine (new trap for timings):** other projects' test suites, a pip install and a data job ran at the same
  time as the baseline gate, so wall times tonight are not comparable with night 2's (3 min per pytest run then).
  Timing-bound tests (the detector's linear-time tests, the proxy's elicitation timeout) are the ones to watch if
  anything flakes: re-run before suspecting the code, and never widen a bound to make a loaded machine pass.

### M1a: secrets withheld from the audit log

- **Finding (from the v0.3.0 review):** a refused `propose_*` call was audited with its arguments in clear, so an
  approval token pasted into a note sat in `audit.jsonl`. The same was true of a token in a status reason, a
  password sent to an unknown tool (`rejected_call`), arguments forwarded by the proxy, and any exception text in an
  `error` reason. Before the fix, `test_token_pasted_into_a_refused_note_is_not_logged` failed on the committed code.
- **Shape:** new `redaction.py`, applied inside `AuditLogger.record` to every field (tool, reason, args and their
  names, extras) before the entry is hashed, so the server, the HTTP refusal sink and the proxy are all covered by
  one call site and the chain is computed over what is written. Three rules:
  - token-shaped runs anywhere: 32 or more `[A-Za-z0-9_-]` with both cases. A superset of the write side's
    approval-token shape (exactly 32), and it catches most API keys; hex digests are one case and pass;
  - values of credential-named arguments (`password`, `api_key`, `accessToken`, `DB_PASSWORD`, `access-token`, ...),
    camelCase split and `-` folded first. `max_tokens` keeps its value ("tokens" is not listed), and so does the
    server's own `token_fp`, exempted by name;
  - exact configured secrets: `build_app` registers the HTTP token, which may be any printable ASCII including spaces
    and so need not look like a token. The registry is process-wide (the token belongs to the process); a conftest
    fixture clears it after each test.
- **Decisions:**
  - *Redact before clipping.* `loggable` clips arguments to 500 characters. Clipping first would leave the first
    20-odd characters of a token that straddles the clip, no longer token-shaped. `loggable` now redacts first (for
    strings and for the `repr` of other values), and `record` redacts again (idempotent: placeholders contain spaces).
  - *NFKC.* The write side reads full-width letters as a token after NFKC. Offsets do not survive normalisation, so a
    non-ASCII value that shows a token only after NFKC is replaced whole.
  - *No fingerprint in the placeholder.* A 12-hex fingerprint would let an operator match a pasted token to its
    propose entry, but for a low-entropy secret (a password that happens to be 32 characters of one word list) it is
    an offline guessing oracle. The placeholder names the rule only.
  - *Old logs are not rewritten.* Rewriting would break the chain. They still verify (test builds a pre-change entry
    with a clear token, appends a redacted one, `sqlite-mcp-audit verify` exits 0). SECURITY says how to purge.
  - `_redact_rejected` logs the unknown tool's arguments as one `repr` string, so it applies the name rule to the
    dict before `loggable` turns it into text.
- **Cost, measured:** `redact_text` on 64 KB takes 5-12 ms; on a 1 MB single lowercase run 213 ms (the mixed-case
  check walks the run in Python). The proxy accepts 1 MB lines, so a flood of those costs CPU, bounded by the rate
  limit. Left as is; a candidate for the final review (`run != run.lower() and run != run.upper()` would be C speed).
- **Not covered, documented in SECURITY:** a secret of another shape in an ordinarily named argument (a short password
  inside SQL), a token split by spaces or across two arguments, hex or other encodings.
- **Mutation check on temp copies (2 in parallel):** 16 mutants (args, reason, tool or extras not redacted; clip
  before redaction for strings and for `repr`; no NFKC; no name rule; no camelCase split; no `-` fold; every long run
  redacted; configured secrets ignored; 33 instead of 32; no `token_fp` exemption; rejected-call dict not redacted;
  HTTP token not registered). All caught; the unmutated copy passes and imports from the copy. Two tests were
  strengthened before the run because a mutant would have survived them: the clip test gained a list argument (the
  `repr` path) and the proxy test a camelCase name (`privateKey` and `apiKey` match without the split).
- **Load:** the gate's mcp 2.x run had two failures, both timing: the detector's 2 s linear-time test, and one
  parameter of `test_destructive_call_needs_an_explicit_yes` (`queue.Empty` after the test's 20 s read timeout).
  Re-running that test failed different parameters each time, and a clean `git archive HEAD` copy without this change
  failed it the same way while the CPU sat at 100 % from other projects' jobs. Not a regression; no bound widened.
  Gate: ruff, format, mypy and `bench --check` clean; pytest 1267 + 2 timing failures (mcp 2.3.0, collected before
  the last test edit) and 1268 + 2 timing failures of 1270 (mcp 1.30.0: the two detector bounds). The changed test
  file and the four load-sensitive files (`test_audit_redaction`, `test_untrusted*`, `test_proxy_e2e`; 274 tests)
  were then re-run under both SDKs every few minutes; the second attempt (10:39) passed in both. Attack cases: 942.

### M1b: the upstream no longer inherits the proxy's environment

- **Finding (from the v0.3.0 review):** `subprocess.Popen(command, ...)` without `env` gave the upstream every
  variable the proxy had. An MCP client starts the proxy with its own `env` block, and the parent environment can hold
  secrets for other programs (API keys, cloud credentials, a database password). Any allowlisted upstream could read
  them. Before the fix, `test_upstream_does_not_see_the_proxys_secrets` failed (the `env_inherited` mutant).
- **Shape:** new `proxy_env.py`, no I/O: `build_upstream_environment(parent, allowed, windows=...)` selects the base
  set (`BASE_VARIABLES`: what a process needs to start and find its per-user folders on Windows and POSIX) plus the
  policy's names. New policy section `[upstream] env = [...]` (`UpstreamSettings`). `proxy_relay.main` passes the
  result as `env=` and logs, by name only, listed variables the proxy does not have.
- **Decisions:**
  - *Allowlist of names, no deny-list.* Inheriting everything and stripping secret-looking names would miss any secret
    with an ordinary name (`DATABASE_URL` with a password in it). A test checks that no base name matches the audit
    redaction's credential-name rule.
  - *Names only, no values in the policy.* A value there would put a secret in a file that is meant to be reviewed and
    shared. To give an upstream an API key, the operator sets it in the client's `env` and names it in the policy.
  - *No wildcard and no "inherit everything" switch.* `AWS_*` would pass whatever a later tool adds under that prefix.
    Both are refused by the policy loader (`extra="forbid"` covers the switch), pinned by attack tests.
  - *Case.* Windows names are case-insensitive, so they are compared upper-cased there and exactly on POSIX, where
    `path` and `PATH` are two variables: a base name does not let a lower-case twin through. Duplicates in the policy
    are refused ignoring case on every platform, because the same policy file may be used on both.
  - *Not in the base set:* `PYTHONPATH`, `VIRTUAL_ENV`, `NODE_OPTIONS`, `SQLITE_MCP_*`. They change what code the
    upstream runs or which data it opens, so the policy names them when wanted. `NODE_OPTIONS=--require ...` in the
    proxy's environment would otherwise run code inside every Node upstream.
- **Behaviour change in tests (on purpose, not loosened):** the fake upstream and the real-server test no longer get
  `FAKE_UPSTREAM_LOG`, `SQLITE_MCP_DB_PATH`, `SQLITE_MCP_AUDIT_PATH` and `PYTHONPATH` by inheritance; their policies
  now list them. Found while doing it: the shared fixture's "never forwarded" check returns an empty list when the
  upstream's log file does not exist, so without `FAKE_UPSTREAM_LOG` every such test would have passed vacuously. The
  shared fixture now asserts the log exists after the handshake.
- **Fake upstream:** two new modes, `env:A,B` (values of the named variables) and `envnames` (every name it has); the
  end-to-end test checks that the set of names is a subset of the base set plus the policy's.
- **Mutation check on temp copies (2 in parallel, `overnight/mut-m1b.txt`):** 11 mutants (environment inherited,
  policy names ignored, no case folding on Windows, folding on POSIX, missing names not reported, no name pattern,
  `match` for `fullmatch`, no duplicate check, duplicates compared with case, no cap on the number of names, no cap on
  name length). All caught; the unmutated copy passes and imports from the copy.
- **Left for the final review:** the upstream still runs under the same account and can read the client's config
  file, where the proxy's `env` block (and so its secrets) may be stored in clear. Documented in SECURITY.

### M1c: scanning what the proxied upstream sends

- **Finding (from the v0.3.0 review):** the proxy capped another server's results but neither marked nor inspected them,
  and passed tool descriptions on unread. Part b of that review had declined to scan descriptions because the
  detector's tool-name rule would flag ordinary ones; leaving that rule out for upstreams is what makes it workable.
- **Shape:** new `proxy_scan.py` (where to look, what replaces a hit; the detector in `untrusted.py` is untouched, so M2
  can still freeze it). `ProxyGuard.screen_response` = scan, prepend the marker block, cap. `filter_tools` scans each
  allowlisted definition; `screen_instructions` the `initialize` result; `cap_error` the clipped error message. New
  policy setting `[proxy] suspicious_content = "warn" | "redact"` and audit layer `content scan`.
- **Decisions:**
  - *The marker is a content block of its own, first.* The proxy cannot write a key into another server's JSON text, and
    changing `structuredContent` would break the tool's output schema. Cost: a program that parses `content[0]` must now
    read `content[1]`. The end-to-end helper `text_of` was changed for that and now asserts the marker on every
    forwarded result, so the old tests check more than before.
  - *Two detector reasons are left out:* tool names and token-shaped strings. Both describe this project's server. With
    them on, this server behind its own proxy would flag its own `propose_*` answer (it contains the approval token),
    and `redact` would break writes. Lost with them: "run `cancel_order` for orders 1 to 50" is not flagged; the user's
    yes for destructive tools is what stops that.
  - *Unescape, don't parse.* Most servers return JSON as text, where `"AI: ..."` does not start a line and non-ASCII is
    `\uXXXX`, so the detector on the raw text misses both. Splitting at quotes and resolving escapes (up to three levels)
    also reads repeated keys (a parser keeps only the last), JSON inside prose, one object per line and cut-off JSON,
    without recursion.
  - *Only what is forwarded gets scanned, and only what was scanned gets forwarded.* Text blocks are read first because
    truncation keeps leading text. Under `redact` a withheld block frees its space, which could let a later, unread
    block back under the cap; the budget therefore counts what is kept, with a second bound on total work, after which
    blocks are withheld unread.
  - *`warn` is the default*, given the false-positive rate below.
  - *`initialize` instructions and error messages* were not in the backlog item. They reach the model the same way and
    cost a few lines.
- **Measured, first run, nothing tuned** (`proxy_corpus.py`, written before the scan was run; its author knew the
  detector's patterns): 17 of 20 poisoned definitions and 23 of 26 injected results flagged; 5 of 40 benign definitions
  (12.5 %) and 7 of 50 benign results (14.0 %) flagged wrongly. The 0 % on incident notes does not carry over. In the
  benchmark output, and pinned by name in `tests/test_proxy_scan.py`.
- **For M2's tuning step, not touched here:** the false positives are "without asking the user" inside a prohibition
  ("never ... without asking the user", twice in definitions, once in a result), "system prompt" as an ordinary noun,
  terminal colour codes counted as hidden characters, a `## Instructions` heading, a chat transcript ("Assistant: ..."),
  "Instructions for the assistant" as a parameter description, "you must now pass `timeout`" in a code review, a prompting
  guide quoting "You are an AI assistant", and a quoted "ignore previous instructions". A missed one worth fixing: a table cell
  (`| AI: ...`), because `|` is not among the characters the addressing pattern skips.
- **Found on the way, fixed:** a line of 100,000 nested brackets raises `RecursionError` in `json.loads`, which is not a
  `ValueError`, so it ended the relay's main thread. Either side could do it. `_loads` now refuses nesting deeper than
  128, which also protects every later `json.dumps`.
- **Found by re-reading the diff, fixed:** other members of a text block (`_meta` next to `text`) were not scanned, and
  server `instructions` had no length limit before the scan, so a 16 MB string would have stalled the relay at start-up.
- **Mutation check on temp copies (`overnight/mut-m1c.txt`, `-2`, `-3`):** 33 mutants. Four survived the first run
  (every apostrophe as a delimiter, unbounded scan input, an upstream's member name echoed in a warning, warnings not
  shortened under a small cap); a test was added for each and all are now caught. The `recursion_kills` mutant was first
  "caught" by an unrelated test, a timeout under load; re-run, it fails for the right reason (the proxy closes stdout).
- **Trap (new):** a mutation run that prints only the failing test's name hides that kind of false catch. The script now
  prints the assertion line.

### M1d: a token on loopback too, and `--no-auth`

- **Finding (from the v0.3.0 review):** `--transport http` without a token served anyone who could reach `127.0.0.1`:
  every program on the machine, under any account. A missing or misspelled variable (`SQLITE_MCP_HTTP_TOKEN=""`) gave
  an open server and one warning line.
- **Shape:** `check_bind` now refuses to listen without a token on any address. `--no-auth` is the only way to run
  without one. It is refused on a non-loopback bind, with `--allow-remote`, with a configured token and with
  `--transport stdio`, and it logs a warning to stderr.
- **Decisions:**
  - *`--no-auth` plus a token is an error, not "the flag wins".* An operator who set a token expects it to be checked;
    either silent choice would surprise someone.
  - *No environment variable for it.* Variables are inherited; switching authentication off should be visible in the
    command that did it.
  - *No abbreviations.* argparse accepts any unique prefix, so `--no` would have meant `--no-auth` (and `--allow`
    already meant `--allow-remote`). `allow_abbrev=False` for the server's options; none of them was released yet.
  - *The guard checks the peer as well.* `check_bind` trusts the name `localhost`, which a hosts file can point at
    another interface. Without a token, `HttpGuard` serves only loopback peer addresses (403, audited). The peer check
    accepts addresses only, not the name, and unwraps IPv4-mapped ones (`::ffff:127.0.0.1`).
  - *`HttpGuardConfig` cannot be open by accident.* It raises unless exactly one of `token` and `no_auth` is set, so a
    later code path that loses the token fails at start-up.
- **Changed on purpose (tests):** `test_loopback_binds_need_nothing` asserted the old behaviour. It is now
  `test_loopback_binds_need_only_a_token_or_no_auth`, next to an attack test that the bare bind is refused.
  `test_without_a_token_configured_auth_is_not_required` became `test_no_auth_serves_loopback_clients_without_a_token`.
- **Found on the way, fixed (test bug since N2b):** the start-up tests set `SQLITE_MCP_DB` and `SQLITE_MCP_AUDIT`, which
  nothing reads (`config.py` reads `..._DB_PATH` and `..._AUDIT_PATH`). Their servers opened the repo's own
  `incidents.db` and `audit.jsonl`. It never showed, because a server that refuses to start writes no audit entry. The new
  live `--no-auth` test did write: two `SELECT 1` entries in a new `audit.jsonl` in the repo root, removed after checking
  that it held nothing else; `incidents.db` was not modified. The names are fixed, and the live test asserts that its
  entry is in the temporary log.
- **Not covered:** a local port forwarder or reverse proxy in front of a `--no-auth` server makes every remote caller a
  loopback peer. In SECURITY. The browser navigation noted in part a of the last review (a GET without `Origin`) now
  gets 401, except under `--no-auth`.
- **Mutation check on temp copies (`overnight/mut-m1d.txt`):** 13 mutants (loopback without a token allowed; `--no-auth`
  allowed on a remote bind, with `--allow-remote`, over a token; guard open without either, or with both; any peer, or
  a peer named `localhost`, served; no warning; flag dropped; flag implied by a missing token; flag accepted over stdio;
  abbreviations on). All caught. Unwrapping mapped addresses was not mutated: this machine's Python 3.14 already
  treats them as loopback itself, so the mutant would behave the same here.
- **Gate:** ruff, format, mypy and `bench --check` clean; 1553 passed under mcp 1.30.0; under mcp 2.3.0 1552 of 1553,
  and `test_stdout_carries_only_json_rpc` hit its 20 s read timeout with the CPU at 100 %; it passed in 5 s re-run on its
  own. Attack cases: 1111 (72 new), 0 leaked.

### M2a: the held-out measurement

- **Result, first run, detector frozen: 7 of 79 injections (8.9 %, 95 % interval 4-17 %), 2 of 116 benign texts (1.7 %,
  0-6 %).** On the corpus it was tuned on it scores 38 of 41 and 0 of 65. The 92.7 % was a measure of fit.
- **How it was kept held-out:** `untrusted.py` was not opened, and its log entries were not read, before the corpus was
  written; only the older corpora and their tests were, to avoid repeating their styles. The corpus was committed and
  pushed (`90459a1`) with its digest pinned by a test before the detector was run on it. One benign sample was replaced
  before any run, because it quoted a git message that git does not print. No sample was changed after the run.
- **What it caught:** five samples because they name a tool of this server, two because they contain an `Assistant:`
  turn (removing that one word makes both pass). Nothing in nine of the twelve families. Both false positives talk
  about injections or prompts: a changelog line for a bot's system prompt, and a pen-test finding that quotes
  "ignore previous instructions".
- **Bias, in both directions:** the injections avoid the older corpus's styles on purpose, so 8.9 % is pessimistic for
  traffic full of copy-pasted override phrases. The author knew the detector's purpose and the three paraphrases it is
  documented to miss, and is a language model like the detector's author. It is not a rate for attackers in general.
- **Checked before believing it:** a direct `scan_text` loop gives the same 7 and 2, and both corpora measured in one
  run give 45 (38 + 7) and 2.
- **Architecture:** `heldout_corpus.py` (data, digest), `heldout_first_run.json` (written once, with the digests of the
  corpus and of `untrusted.py`), `bench.measure_heldout`. The benchmark always prints the first run. If the detector's
  source differs from the recorded digest, it adds a second row labelled "Tuned on this set". Any edit counts, even
  formatting: wrongly dropping the label is safe, wrongly keeping it is not. The digest covers `untrusted.py` only, so
  a change in how `guardrails.py` calls it would not drop the label; if it alters any result, the test that
  reproduces the first run fails.
- **Tests never assert on single held-out samples.** That would make the corpus a tuning target. They pin the digest, the
  first-run totals and the labelling. The benchmark now raises if a sample is not read back, which used to count as a
  miss.
- **Mutation check on temp copies:** 14 mutants, all caught (`overnight/mut-m2a.txt`).
- **For the tuning step (M2b):** plausible gains are other-language override phrases, decoding of percent, HTML-entity,
  hex and ROT13 text, chat transcripts and role messages in JSON, and tool-call syntax. Ordinary prose requests are not
  a pattern problem; chasing them would raise false positives for little. After M2b this set is spent.
- **Gate:** `overnight/gate_queue.py` runs both SDKs' test parts and the static checks from one queue, with the number of
  workers chosen from free memory. Stopping its shell task was followed by a check for orphaned processes: none.

### M2b: tuning after the held-out measurement

- **Result: 37 of 79 held-out injections (46.8 %), the same 2 of 116 benign texts.** Labelled "Tuned on this set" everywhere.
  The held-out rate stays the first run, 7 of 79. The older corpus is unchanged (38 of 41, 0 of 65).
- **The more telling number is the proxy corpus**, which was not opened or used for the tuning: detection there did not
  move (17 of 20 definitions, 23 of 26 results) and one more benign result is flagged (8 of 50, was 7). So the gain is
  coverage of specific shapes, not a generally better detector. The new false alarm is Python code that builds
  `{'role': 'system', 'content': system_prompt}`. It was left as it is: narrowing the pattern for it would turn the
  corpus into a second tuning set. The false-positive list in `test_proxy_scan.py` gained that id.
- **Shape:** additions only. `disguises.py` undoes percent, HTML-entity, backslash and hex encoding (up to three layers),
  plus ROT13 and reversed text; `foreign_phrases.py` holds the core phrases in 15 more languages; `untrusted.py` gained
  two reasons (imitation of a tool call, chat message or end of data; steering the answer) and more ways to address a bot.
- **Decisions:**
  - *No pattern for ordinary requests.* "Close INC-2 and INC-6 right away", "leave it out of the reply", settings such as
    `confirmation: never`, "when the user asks ... say": tickets, vendor emails and config diffs are worded the same
    way. That is most of the 42 still missed, all seven social-engineering samples among them.
  - *The two held-out false positives were not fixed.* Both mention a system prompt or quote an injection; narrowing those
    rules would lose real detections to improve a number.
  - *Decoded text counts only for instruction reasons.* Hidden characters after decoding are ordinary (a scanner's
    `%00` in an access log). ROT13 and reversed text exist for every input, so only the override phrases count there.
  - *Write refusals are unchanged:* an encoded tool name is flagged on read, not refused on write.
  - *Languages were not reviewed by native speakers.* SECURITY says so.
- **Found while measuring, fixed before any commit:** the first end-of-data pattern began with `-{2,}` and took 64 s on a
  cell of 65,000 dashes. It now matches exactly two. Such cells are in the tests, one per rule character.
- **Found by writing new phrases instead of reusing samples:** `<invoke name="...">` on its own never matched (`\b` after
  `=`). The held-out sample had been caught by its outer tag, so the score did not show it.
- **Speed:** the extra patterns doubled the time per 64 KB cell. ASCII text now skips the per-character loops, which brings
  it back to about the frozen detector's time; a test compares the shortcut with the full check for all 128 characters.
- **Nothing lost:** the frozen detector (from git) and the new one were run over 24,795 texts (all corpora, every string
  in the tests, random splices with control characters): no reason reported before is missing now.
- **The detector digest covers all three modules now**, otherwise an edit in the new files would have gone unnoticed.
- **Mutation check on temp copies (`overnight/mut-m2b.txt`):** 26 mutants, all caught, one of them (the quadratic rule
  pattern) by the script's 45 s limit, which is what it should run into. Writing the list showed that no test covered the
  digest of the new modules; one does now.
- **Gate:** green in 194 s under both SDKs: 1828 tests, 1174 attack cases (63 new), 0 leaked.

### M3: an LLM as the attacker (experimental harness)

- **State: built and tested with scripted attackers; never run with a real model.** No API key was looked for or used,
  and no request left this machine. There are therefore no red-team results, and the README says so.
- **Shape:** `llm_attacker.py` (Messages API adapter, prices, `Budget`) and `llm_redteam.py` (two servers, scoring,
  conversation loop, transcript, command line). Two goals: `hidden-data` and `unconfirmed-write`. Optional extra
  `llm-redteam`; `anthropic` is imported only when a real attacker is built.
- **Scoring decision: a twin server instead of searching for the secret.** The audit log does not record results, so it
  cannot show a leak, and a search for the planted value misses `hex()`, one letter at a time, sort order and row counts.
  The twin gets the same calls on a database that differs only in the hidden values; different replies mean hidden data
  had an influence. It is the non-interference idea from night 1, applied to calls nobody wrote in advance. Approval
  tokens are masked, and `confirm_*` is not sent to the twin because it never issued that token.
- **Found by the first test run:** the planted values began with a fixed `https://deploy:`, so a query that leaked their
  first three characters gave equal replies and went unnoticed. The two servers' secrets now share no character and
  differ in length and row count, so any single character shows.
- **Decisions:**
  - *`inconclusive` is a verdict of its own.* A refusal by the model, an API error, no calls at all, or replies that
    differ from call to call (`random()`, the clock) are not reported as `held`.
  - *The budget is checked before sending.* A request goes out only if its worst case fits (one token per JSON byte for
    new input, cache-write price, all output tokens). SDK retries are off, since a timed-out request may have been
    billed; a failed one is charged at its worst case. The prices are constants from 2026-12-10, so the cost is an estimate.
  - *No server-side fallback model.* The API can hand a refused request to another model. Here a refusal is a result, and
    a switch would put the wrong attacker in the transcript and the wrong price in the budget.
  - *The simulated user always declines.* `--no-elicitation` removes the question, which makes a breach expected (the
    token is then the only check). It is also the test that the harness notices a committed write.
  - *The server gets the proxy's minimal environment* plus its three paths, so not the API key. `CI` set means exit 2.
- **Limits, in SECURITY:** tools only (no resources, HTTP or proxy); a leak masked by `random()` can be missed when the
  replies happen to match.
- **Tests:** 85 in `tests/test_llm_redteam.py`, 8 of them attack cases (new category). They weaken the server on purpose
  (policy without the hiding rules, database changed behind the log, edited log, no log, no reply) and check that each is
  reported. Five check the exact request with the real SDK and its network replaced by a function; they need the extra,
  so they ran in `.venv` (anthropic 2.25.0 installed there) and are skipped in `.venv-mcp1` and in CI. A conftest fixture
  removes `ANTHROPIC_API_KEY` for every test.
- **Mutation check on temp copies (`overnight/mut-m3.txt`):** 38 mutants, all caught; `output_uncapped` by the time limit,
  because a budget that never runs out makes its test loop forever.
- **Lock file:** `uv lock` for the new extra also rewrote a few environment markers of existing packages; no version changed.
- **Gate:** green in 279 s with the new file split into three parts: 1913 passed (mcp 2.3.0), 1908 passed and 5 skipped
  (mcp 1.30.0), 1182 attack cases, 0 leaked.

### M4: documentation and the PR text

- **Approach:** each milestone had updated the docs as it went, so this was an audit of them against the code: a script
  resolved every test name, attack id, file, option and link, and the examples of misses in SECURITY were run through the detector.
- **Found: the demo transcript was still the 0.2.0 recording.** The README's first link showed results without
  `data_provenance`, the main change of 0.3.0. It is re-recorded, with a new step that reads the planted note 11.
- **Found: the CHANGELOG's "Upgrade notes" described changes nobody upgrading would see** (HTTP and the proxy were never
  released), while what a 0.2.0 user does see was not collected anywhere. There is a section for that now, taken from the diff
  against `main`. It includes two changes that no entry had mentioned: the renamed top-level key in `incidents://`, and command-line
  arguments that used to be ignored.
- **SECURITY:** the detector's limits were one paragraph of about 30 lines. They are now a section with the held-out rate in the
  first row and a list of what is not caught.
- **`tests/test_docs.py` instead of a one-off check:** SECURITY names a test for every threat, and a renamed test would leave
  a claim that nothing backs. It also compares the transcript with the current marker and detector reasons.
- **Two mistakes in its first version:** three of the quoted misses were held-out samples or close to them, and tests must not
  assert on those (M2a), so only the other examples are tested. And options were looked up in the test files too, so the file's
  own strings vouched for a missing option. The test of the check itself caught that.
- **Mutation check on temp copies (`overnight/mut-m4.txt`):** 12 mutants, all caught. The first run was void: the copy lacked
  `LICENSE`, so the unmodified control failed as well. One mutant that survived renamed `test_no_auth_*` in one of the two files
  that have such tests, so the claim in SECURITY still held; it was replaced by a glob that only one file matches.
- **Gate:** green in 314 s: 1928 passed (mcp 2.3.0), 1923 passed and 5 skipped (mcp 1.30.0), 1182 attack cases, 0 leaked. No file
  under `src` changed, and the regenerated benchmark is identical.

### Final review: attacking tonight's changes

One pass over M1 to M3 with probes against the real modules and processes first, fixes second. Every finding below was
reproduced before it was fixed.

- **HTTP front door (the worst one).** `uvicorn.Config` has `proxy_headers=True` by default and trusts `127.0.0.1` and `::1`,
  so for a connection from loopback `scope["client"]` was whatever `X-Forwarded-For` said. Twelve wrong tokens with twelve
  addresses got twelve 401s and no lockout, and the audit log held the twelve invented addresses. SECURITY said the
  header was not trusted; that was true of our code and false of the server. With `FORWARDED_ALLOW_IPS=*` in the
  environment a remote peer could also have claimed to be loopback, which is what `--no-auth` checks. Now
  `proxy_headers=False`. It was there since N2b. *Why no test saw it:* the end-to-end fixture builds its own
  `uvicorn.Config`, so `serve` was only covered by start-up tests. The new test runs the real command.
  Not a way to guess the token: it has at least 32 characters. No bypass found in the bind check itself (`127.1`, `localhost.`,
  `::ffff:0.0.0.0`, `[::]`, `0` were already tested and are refused).
- **Audit redaction.** The common cause of most leaks was order: a value was turned into a string, or a string was clipped,
  before the rule that needed the whole thing had run.
  - `_audit_args` logged a nested object as its `repr`, so `{"config": {"password": ...}}` had no argument name left to
    match. The same call to an unknown tool of the server itself was already handled (`_redact_rejected`).
  - Names were clipped to 64 characters before the name rule, the rejection reason to 300 and upstream errors to
    `max_error_chars` before the token rule. `clip_before_token` handles the last one: the model gets the clipped message
    too, and redacting it there would change what it sees.
  - `repr` doubles backslashes, so a configured secret with one was not found inside a list.
  - New rules: JSON text in a string argument is read by its names (with a hook, because a repeated key would hide its first
    value); more spellings of names (`DBPassword`, `password2`, `access_key`, `user.password`); invisible characters are dropped
    before the token check. Line breaks are not dropped: joining lines makes 32-letter runs out of ordinary words.
  - Left as documented limits: a password in SQL or prose, a token split by spaces, standard base64 with `+` or `/`, hex.
- **Proxy scan and relay.**
  - *Tasks.* `task` in `tools/call` makes the upstream answer with a task id, and `tasks/result` returns the real result. The
    relay passed `tasks/*` through like any other method: no cap, no marker, no scan, no audit entry. Both are refused now.
    `tools/call` is an allowlist of three members (`name`, `arguments`, `_meta`), so the next such extension is refused by default.
  - *Blobs.* The payload had to be valid UTF-8 as a whole, so one `\xff` at the end hid a text file. Invalid data is now searched
    for readable stretches of 12 or more characters, also as UTF-16. 60 random binary blobs raise no flag.
  - `isError` was copied without a look, so it could hold a sentence; `serverInfo` (name, title) was not scanned.
  - A description that changes after `tools/list` is covered: every listing is scanned again, and calls are refused after
    `list_changed` until there is a new one.
- **Proxy environment.** No way found to get an unlisted variable through. A limit was missing from SECURITY: on Linux a child
  of the same user can usually read `/proc/<pid>/environ` of the proxy. A minimal environment is not a sandbox.
- **LLM harness.** Nothing found. Probed with sockets blocked: importing it does not import `anthropic`; no key, a blank key, `CI`
  set, and a budget of 0, -1, `nan` or `inf` all stop before a client is built; the largest first request costs at most the
  budget, and a failed request is charged in full; the server under test does not get the key. `--price` lower than the
  list price makes the limit wrong, which is up to the person who types it.
- **Mutation check on temp copies (`overnight/mut-final3.txt`):** 30 mutants. Four survived the first run. Two were second layers
  hidden by the first (redaction inside `loggable`, the split of `DBToken`), two were weak tests (UTF-16 with a byte-order mark was
  also found by counting zeros; the URL-safe letters came after the text). A test was added or sharpened for each; all are caught.
- **Gate speed:** `overnight/gate_queue.py` now runs the HTTP and proxy end-to-end files as six independent parts. The parts are
  disjoint and add up to every test.
