# Security

## Reporting a problem

Open a private report under **Security > Report a vulnerability** on GitHub. If that option is not available, open an issue that says you have a security report, without the details. The most useful report is a tool call that gets past a guardrail, ideally as an entry for [`attack_corpus.py`](src/sqlite_mcp_guard/attack_corpus.py).

## What is protected, and from whom

**Protected:** the integrity of the database, everything outside the tables and columns in the policy (other tables, hidden columns, the schema, other files), the availability of the host, and the model's context window.

**Adversary:** the model. It can be confused, over-eager, or steered by prompt injection, including text stored in the database itself (seeded incident note 11 is a planted example). Assume it can send any arguments to any tool, in any order, as fast as it likes.

**Trusted:** the operator who writes the policy and environment variables, the MCP client, the user at the client, and the operating system account the server runs under.

**Over HTTP (opt-in), a second adversary:** anyone who can reach the port. On loopback that is every program on the machine and, through DNS rebinding, any web page open in a browser on it; with `--allow-remote`, the network. They can send any bytes, headers and paths, as fast as they like. The bearer token turns such a caller into the trusted client, so whoever holds it is trusted; everything behind the token still treats the model as the adversary above.

**Through the guard proxy (`sqlite-mcp-guard proxy`):** the model is the adversary as above, now calling another server's tools. The upstream server is trusted as a program (it runs as a child process under the same account, with the proxy's environment) but not as a source of messages: a buggy or hostile upstream may list misleading tools, send huge or forged responses, or crash, and the proxy must not let that widen what the policy allows. The policy author is trusted, like the operator above.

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
| Exposure beyond this machine by mistake | `--host 0.0.0.0` copied from a tutorial | Refuses to start on a non-loopback address unless a token **and** `--allow-remote` are both given; only `localhost` and loopback IPs count as loopback | `test_http_guard.py`, `test_http_e2e.py` (real subprocesses) |
| Token leaking from where it is set | a token on the command line, in a URL a proxy logs | Token only from `SQLITE_MCP_HTTP_TOKEN` or a file; no `--token` flag; credentials in the query string refused even when correct | `test_http_guard.py`, `test_http_e2e.py` |
| Guessing the token | brute force, timing the comparison | 32-512 characters, compared with `hmac.compare_digest`; each 401 audited; five failures a minute lock the address out (429) before any further comparison | `test_http_guard.py` |
| DNS rebinding from a web page | `evil.example` re-pointed at 127.0.0.1 | `Host` must name this server (421), a present `Origin` must be this server (403); the SDK's own check stays on behind ours | `test_http_guard.py`, `test_http_e2e.py` |
| Header smuggling | two `Host` or two `Authorization` headers | Refused outright (400) | `test_http_guard.py` |
| Memory exhaustion through the body | a 10 MB `Content-Length`, an endless chunked body | 256 KB limit, checked on the declared length and while streaming (413) | `test_http_guard.py` |
| Riding another client's session | a stolen `Mcp-Session-Id` without the token | Session ids are not credentials: every request needs the token | `test_http_e2e.py` |
| Guardrails differing by transport | an attack that works over HTTP only | Same tools behind the guard; a sample of the SQL corpus runs over HTTP with the database digest checked | `test_http_e2e.py` |
| Calling another server's tools beyond the policy | a hidden `delete_repo` tool called by name, an extra `force: true` argument | `tools/list` filtered to the allowlist; tools and arguments outside the policy refused and never forwarded; every argument length-capped, `pattern` matched against the whole string | `test_proxy_guard.py`, `test_proxy_e2e.py` (`test_tool_outside_the_policy_*`, `test_bad_arguments_*`) |
| SQL attacks through an upstream's SQL argument | `SELECT * FROM users; DROP TABLE orders` to another server's `run_query` | Arguments marked `sql_tables` go through this project's AST validator with that table allowlist | `test_sql_argument_*` in both proxy test files |
| A destructive upstream call without a human | the model calls `cancel_order` on its own | Policy `destructive` or upstream `destructiveHint` holds the call for `elicitation/create`; only `accept` with `approve: true` forwards it; no elicitation, decline, cancel or timeout refuses; the policy cannot remove the upstream's hint | `test_destructive_*`, `test_unanswered_question_*`, `test_upstream_destructive_hint_cannot_be_removed_by_policy` |
| Calling before the destructive hint is known | `tools/call` before any `tools/list`, or right after `list_changed` | Calls are refused until the upstream has listed the tool in the current listing | `test_call_before_the_upstream_listed_*`, `test_list_changed_*` |
| Misleading approval prompt in the proxy | a right-to-left override in an argument | Arguments shown as JSON with every non-ASCII character escaped | `test_hidden_characters_in_destructive_arguments_are_shown_escaped` |
| An upstream lying in its messages | a tool listed twice with different descriptions, an answer to a call the proxy refused, a request reusing the proxy's own ids | Duplicate names hidden and refused; responses accepted only for forwarded ids; upstream requests with the proxy's id prefix refused | `test_tool_listed_twice_*`, `test_name_repeated_*`, `test_upstream_cannot_*` |
| An upstream flooding the context or memory | a 17 MB result, a traceback in error `data` | Results capped on the bytes actually written (8 KB default); upstream lines over 16 MB skipped without being held; error `data` dropped and messages clipped | `test_huge_*`, `test_upstream_line_over_the_read_limit_*`, `test_upstream_error_*` |
| Message-level smuggling through the proxy | a JSON-RPC batch, a second call reusing an in-flight id, an answer to a question nobody asked, a `tools/call` sent without an id, `NaN` or `1e400` in arguments | Batches refused; duplicate in-flight ids refused; unsolicited client responses dropped; client notifications forwarded only for `notifications/*` methods; strict JSON only (no `NaN`, `Infinity` or overflowing numbers) | `test_batches_are_refused`, `test_request_id_of_a_held_call_*`, `test_client_response_to_a_request_nobody_sent_is_dropped`, `test_request_methods_sent_as_notifications_*`, `test_non_standard_numbers_*` |
| An upstream crash leaving calls hanging | the upstream exits mid-call | Every open and held call answered with an error and audited; the proxy exits 1 | `test_upstream_crash_answers_open_calls_and_stops` |
| An upstream (or client) crashing the proxy with odd JSON | a lone surrogate `"\ud800"` in a result, `NaN` in a result | Messages that UTF-8 cannot encode are written with `\u` escapes; a non-strict upstream line is answered with an error for the call it names | `test_lone_surrogate_*`, `test_upstream_response_that_is_not_json_*` |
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
- **HTTP is plain HTTP.** There is no TLS: on a network the token and every result travel in clear. For remote use put a TLS-terminating reverse proxy in front and keep the server itself on loopback or a private interface.
- **Without a token, HTTP on loopback has no authentication.** Any program on the machine, under any OS account, can then call the tools. Host and Origin checks stop web pages, not local programs. Set a token on any machine other people use.
- **Lockout is per client address** (an IPv4 address, or an IPv6 /64, since one IPv6 host can usually use any address in its /64). Behind a reverse proxy every client has the proxy's address, so one client's bad tokens lock everyone out for up to a minute; `X-Forwarded-For` is not trusted, because any client can send it. The same holds for clients behind one NAT. An attacker on a shared address can keep legitimate clients locked out; they cannot get past the lockout to guess faster.
- **Only the bind address is an allowed `Host`.** A remote server reached through a DNS name (`db.example.internal`) refuses that `Host` with 421, as there is no `--allowed-host` option yet. Use the address, or a reverse proxy that sends the bind address as `Host`.
- **One token, no identities.** Every holder of the token is the same client to the server. The audit log records the client address only for refused HTTP requests; tool calls over HTTP all carry the server process's one session id, as over stdio. Rotating the token means restarting the server with a new one.
- **The proxy's SQL check is the validator only.** It does not know the upstream's schema, so `sql_tables` allows every column of those tables, and there is no engine-level authorizer behind it. The upstream's own database permissions still matter.
- **The proxy checks shapes, not meaning.** Argument rules are length, a regular expression on strings and the SQL validator; there are no numeric ranges or types, and `pattern` cannot be used on a number. A value the rules accept reaches the upstream as sent.
- **A policy `pattern` is the author's regex.** Python's `re` has no timeout, so a catastrophic pattern can stall the proxy. The length cap is checked first, which bounds the cost; keep patterns simple.
- **Upstream results are capped, not inspected.** The proxy does not add the provenance marker or run the `content_warnings` detector on another server's output, and it passes an allowlisted tool's description and schema from `tools/list` unchanged, so a poisoned description reaches the model; treat both as untrusted text, and allowlist only tools from servers you trust that far.
- **Resources and prompts pass through the proxy unchanged**, unfiltered and uncapped. Only tools are guarded.
- **No timeout on a forwarded call and no cap on calls in flight.** A hung upstream hangs that call, as it would without the proxy; a client can have many calls open at once, each limited only by the rate limit.
- **The upstream runs with the proxy's environment and account.** Every variable set for the proxy, including secrets, is visible to the upstream. Set only what the upstream needs in the client's config.
- **A proxied write may ask the user twice.** When the upstream asks through elicitation as well (this server does for `confirm_*`), the user sees the proxy's question and then the upstream's.
- **Anyone with the same OS account** can open the database file directly. File permissions are outside the scope of this server.
