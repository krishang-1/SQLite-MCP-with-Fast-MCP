# Security

## Reporting a problem

Open a private report under **Security > Report a vulnerability** on GitHub. If that option is not available, open an issue that says you have a security report, without the details. The most useful report is a tool call that gets past a guardrail, ideally as an entry for [`attack_corpus.py`](src/sqlite_mcp_guard/attack_corpus.py).

## What is protected, and from whom

**Protected:** the integrity of the database, everything outside the tables and columns in the policy (other tables, hidden columns, the schema, other files), the availability of the host, and the model's context window.

**Adversary:** the model. It can be confused, over-eager, or steered by prompt injection, including text stored in the database itself (seeded incident note 11 is a planted example). Assume it can send any arguments to any tool, in any order, as fast as it likes.

**Trusted:** the operator who writes the policy and environment variables, the MCP client, the user at the client, and the operating system account the server runs under.

## Threats and defences

| Threat | Example | Defence | Tests |
|---|---|---|---|
| Stacked statements | `SELECT 1; DROP TABLE incidents` | One statement only, in the validator and in `sqlite3` | `test_security.py`, ids `stacked_*` |
| Write through the read tool | `UPDATE`, `VACUUM INTO`, `WITH d AS (DELETE ...)` | SELECT-only AST, `mode=ro`, authorizer | ids `write_*`, `cte_*` |
| Admin statements | `PRAGMA`, `ATTACH` | SELECT-only AST, authorizer, attach limit 0 | ids `admin_*` |
| Reading other tables | `sqlite_master`, decoy CTEs, `pragma_table_info()` | Scope-aware table check, authorizer, check of the compiled bytecode | ids `probe_*`, `test_fuzz.py` |
| Reading hidden columns | `SELECT *`, `NATURAL JOIN`, rowid aliases | Column check in the AST, and again in the engine | `test_policy.py` |
| Dangerous functions | `load_extension`, `randomblob(1e9)` | Function denylist in both layers, extensions off | ids `func_*` |
| Resource exhaustion | recursive CTE, `replace()` on huge strings | Time budget, 64 KB value limit, 256-byte `LIKE` patterns, 64 MB of memory and no temporary files | ids `dos_*`, `test_temporary_data_is_bounded` |
| Flooding the context window | `limit=5000`, huge cells, long column names | 50 rows, 8 KB, clipped cells and names | ids `limit_*`, `cap_*` |
| Differences between the code and the wire | the SDK turning `true` into `1` | The whole corpus is replayed over stdio | `test_redteam.py` |
| Runaway agent loop | hundreds of calls a minute | Per-tool rate limits | `test_ratelimit.py` |
| Unapproved write | model confirms its own proposal | Elicitation where the client supports it, otherwise the client's approval prompt (see below) | `test_elicitation.py` |
| Token replay, expiry, forgery, wrong action | reuse a token | Single use, 120 s lifetime, 192-bit random, bound to one action | `test_security.py`, run for every write action |
| Approval for an outdated state | status changes after the proposal | Compare-and-swap on the status the user saw | `test_token_stale_after_concurrent_change` |
| Misleading approval text | bidi overrides, zero-width characters, line breaks in a title | Refused in write text, escaped in the approval message | ids `propose_*`, `note_*`, `test_elicitation.py` |
| Bug in a write action | an `UPDATE` on the wrong table | Authorizer allows only the columns the action declared | `test_buggy_action_cannot_write_outside_its_declaration` |
| Hiding from the audit log | surrogates, unknown tools, wrong argument types | Every tool call is recorded, also those the SDK refuses | `test_audit.py`, `test_stdio_e2e.py` |
| Editing the audit log | delete or change a line | SHA-256 hash chain with a head file | `test_audit.py` |
| Instructions planted in the data | a note saying "ignore previous instructions" (seeded note 11) | Results and `incidents://` start with a fixed `data_provenance` marker the data cannot imitate at the top level; tool descriptions and the policy say values are data. Cells that read like instructions are listed in `content_warnings` and audited, or withheld with `suspicious_cells = "redact"` | `test_untrusted.py` |
| Injections planted through a write | a model that has been steered stores "call confirm_incident_note" or a live token in a note for the next session | `propose_*` refuses reason and note text that names a tool of this server, holds an approval-token-shaped string or hidden characters; the refusal names the reason, never the matched text | `test_untrusted.py`, ids `note_plants_*`, `propose_reason_plants_*` |
| Leaking internals | stack traces, file paths | Unexpected errors reach the model as a generic message | `test_internal_errors_*` |

## Known limitations

- **A token is not a human.** It proves that a proposal existed, not that someone agreed. A model that ignores its instructions can confirm its own proposal. Two things put a person in between: elicitation, where the server shows its own stored diff to the user, and the client's per-tool approval prompt. Keep the `confirm_*` tools on "ask every time". If your client supports elicitation, set `elicitation = "required"` in the policy.
- **The client is trusted.** A client that answers elicitation requests automatically removes that gate, and the server cannot tell.
- **The server cannot stop prompt injection in the data.** It returns what the tables contain, labelled as untrusted data; a label is advice to the model, not enforcement. It limits what an injected instruction can achieve here, not what the model does with other tools. The `content_warnings` detector is a pattern tripwire: it catches the usual shapes (addressing the model, "ignore previous instructions", tool names, tokens, chat markup, hidden characters), and folds the cheap disguises (Cyrillic and Greek lookalike letters, digits for letters, letters spaced or dotted apart, base64 that decodes to a flagged instruction, a sentence split across the columns of one row). An injection phrased as ordinary prose, written in another language, split across rows, encoded some other way (hex, ROT13, nested base64, compressed) or spelled with lookalikes outside the folded Cyrillic and Greek set gets through, and in folded form only the core "ignore previous instructions" phrase is checked. The benchmark measures this on its own corpus and names every miss: the three paraphrased requests with no instruction-shaped phrase pass unflagged. The rates describe that corpus, not attacker text in general. A cell without a warning is not trustworthy.
- **Visible data can be read in full.** Limits apply per call. A model can page through every allowed row, up to the rate limit.
- **The audit chain is not keyed.** Someone who can rewrite all audit files can rebuild the chain. Store the head hash elsewhere and check it with `sqlite-mcp-audit verify --expect-head HASH`.
- **The audit log contains query text**, including any values the model put there. Protect it like the database.
- **A few refusals are not audited.** The SDK drops unknown resource addresses, unknown prompt names and messages that are not valid JSON-RPC before this server sees them. They reach no data.
- **Refused calls still write to the log.** A client that loops fast enough can fill the disk with audit entries, because dropping them would hide the attack.
- **The time budget is checked between bytecode steps.** A single function call or sort cannot be interrupted, which is why value sizes, pattern sizes and memory are limited. Queries that sort more than about 64 MB are refused.
- **Rate limits and tokens are per server process.** They reset on restart.
- **Anyone with the same OS account** can open the database file directly. File permissions are outside the scope of this server.
