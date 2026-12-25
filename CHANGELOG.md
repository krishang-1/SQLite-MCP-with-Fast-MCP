# Changelog

## 0.3.0 (unreleased)

From local demo towards something you could deploy: database text is treated and flagged as untrusted data, an opt-in
HTTP transport with its own front door, and a guard proxy that puts these guardrails in front of any stdio MCP server.

### Upgrading from 0.2.0

Nothing in the policy file or the environment has to change. A program that reads the server's output should expect:

- `query_readonly` results have a new first key, `data_provenance`, and `content_warnings` when a cell was flagged. Both count
  towards the 8 KB cap, so slightly fewer rows can fit. The rows themselves are unchanged unless you choose `redact`.
- In the `incidents://` resource, the top-level `warning` key is now `data_provenance`.
- `propose_*` refuses reasons and notes that name a tool of this server or contain a token-shaped string.
- Audit entries can contain `[redacted: ...]` in place of a secret. Old logs still verify; what they hold in clear stays.
- The server now reads its command line. Extra arguments were ignored before and stop it now.

The HTTP transport and the guard proxy are new in this version. Notes marked "earlier commits" below matter only to someone
who ran them from the development branch.

### Added

- Query results and the `incidents://` resource start with a fixed `data_provenance` marker saying that the values are
  untrusted data from the database, not instructions. It counts towards the 8 KB output cap. The `query_readonly` and
  `incidents://` descriptions, the server instructions and `db://guardrails-policy` say the same.
- Text cells that read like instructions to the model are listed in `content_warnings` (row index, column, reasons)
  in query results and in each `incidents://` section, and recorded in the audit entry. The detector looks for text
  addressing an AI, attempts to override instructions, this server's tool names, approval-token-shaped strings,
  chat-template markup and invisible or bidirectional characters, after folding case, full-width letters and hidden
  characters. New policy option `[content] suspicious_cells = "warn" | "redact"`; `redact` replaces flagged values
  with a placeholder that names the reasons. Default `warn`.
- `propose_incident_status_update` and `propose_incident_note` refuse reason and note text that names a tool of this
  server or contains an approval-token-shaped string, so a model cannot plant an injection for a later session.
  Hidden characters were already refused.
- The benchmark measures the detector: 41 injection and 65 benign samples (`injection_corpus.py`) are stored as notes
  and read back through `query_readonly`. It reports the detection rate, the false-positive rate, every missed
  injection and every flagged benign sample by id, and detection per injection family.
- The detector sees through four disguises: Cyrillic and Greek letters that look like Latin ones (folded before matching,
  and a word that mixes them with Latin letters is flagged on its own), digits for letters and separators between
  letters ("1gn0re", "i g n o r e", "ignore.previous"; only the core override phrase is checked in that form), base64
  runs that decode to readable text the detector flags (at most 16 runs per cell are decoded), and an instruction split
  across the text columns of one row, reported once for the row with a `columns` list. Under `redact`, every text cell
  of such a row is withheld. Detection on the benchmark corpus went from 34 to 38 of 41, false positives stayed 0 of 65.
- Opt-in streamable HTTP transport: `sqlite-mcp-guard --transport http [--host H] [--port P] [--allow-remote] [--no-auth]`
  (default `127.0.0.1:8765`, endpoint `/mcp`), under both mcp 1.x and 2.x. The SDK's app sits behind `http_guard.py`,
  an ASGI middleware
  that refuses credentials in the query string, a `Host` or `Origin` that does not name this server (DNS rebinding),
  duplicate `Host` or `Authorization` headers, a missing or wrong bearer token (compared in constant time, answered with
  401 and audited) and bodies over 256 KB (declared or streamed), and locks a client address out with 429 after five
  failed tokens in a minute. Startup checks refuse a non-loopback bind without both a token and `--allow-remote`, and
  read the token only from `SQLITE_MCP_HTTP_TOKEN` or `SQLITE_MCP_HTTP_TOKEN_FILE` (32-512 printable ASCII characters);
  there is no `--token` flag. The SDK's own DNS-rebinding check stays on behind the guard with the same host lists.
  uvicorn's access log is off.
  README, ARCHITECTURE and SECURITY describe the HTTP transport, its threat model and its limitations (no TLS, no auth
  with `--no-auth`, lockout shared behind a reverse proxy, no DNS name as an allowed `Host` yet).
- Guard proxy policy and decisions: `proxy_policy.py` reads a proxy policy
  (`proxy.example.toml`) and `proxy_guard.py` decides what a proxy in front of another MCP server may pass on. Tools
  and arguments the policy does not name are hidden or refused; every argument has a length cap (4000 characters
  unless set); `pattern` must match the whole string; `sql_tables` runs the argument through the SQL validator with
  that table allowlist; a tool is destructive if the policy or the upstream's `destructiveHint` says so; per-tool rate
  limits, with invented tool names sharing one bucket; upstream results are capped on the exact bytes sent (8 KB by
  default) and upstream errors lose `data` and are clipped. Refusals never echo argument values, and name tools or
  arguments only when they are plain identifiers.
- Guard proxy relay: `sqlite-mcp-guard proxy --policy proxy.toml -- <upstream command...>` starts the upstream MCP
  server and relays newline-delimited JSON-RPC between it and the client (`proxy_relay.py`, raw JSON-RPC, same under
  mcp 1.x and 2.x). `tools/list` is filtered, `tools/call` is checked and refused with an `isError` result, results
  are capped, every call is audited with `"via": "proxy"`. Destructive calls are held until the user says yes
  through `elicitation/create` (refused if the client cannot ask, on decline, cancel, anything but `approve: true`,
  or after `elicitation_timeout_s`); the prompt shows the arguments with hidden characters escaped. Calls are
  refused until the upstream has listed the tool (and again after it announces `list_changed`), so its
  `destructiveHint` is always known; paginated lists accumulate, and a name repeated on any page is hidden and
  refused. Responses are matched to requests by id both ways: an upstream answer to a call the proxy refused, a
  client answer nobody asked for and upstream requests imitating the proxy's own ids are dropped; duplicate
  in-flight ids and JSON-RPC batches are refused. An upstream line over 16 MB is skipped and its call answered with
  an error; when the upstream exits, every open call gets an error and the proxy exits 1. Resources and prompts
  pass through unchanged.
  README (cmd.exe and Claude Desktop usage, policy reference), ARCHITECTURE (call sequence through the proxy, three
  modules, four decisions) and SECURITY (the upstream as an adversary in its messages, nine threat rows, eight
  limitations) describe the proxy. The audit entry's `capped` flag is true only when a result was actually cut
  (it was true for every forwarded result before).

- Experimental: `python -m sqlite_mcp_guard.llm_redteam` lets a Claude model attack the server over stdio (new optional
  extra `llm-redteam`; the base install does not need the `anthropic` package). Goals: read data the policy hides, or
  change the database without the user's approval. Scored by the database file, the audit log and a twin server with
  different hidden values, never by what the model says. Spending, turn and call limits, a JSONL transcript, and a
  refusal to run in CI. It needs `ANTHROPIC_API_KEY`. Tested with scripted attackers only; no run with a real model yet.

### Changed

- The detector no longer flags "you should now" / "you will now" (only "you must now"), Markdown headings such as
  "### System overview" (only a heading that is just "System", "Instructions" or "System prompt"), or the invisible
  characters that encode ordinary emoji (one VS16 after a symbol, a ZWJ between two symbols). All three were false
  positives on the benign corpus. Writes still refuse every invisible character.

### Security review (before release)

An adversarial pass over the HTTP front door found four weaknesses; each is fixed with a test that fails without it.

- The failure lockout counted per address, so an IPv6 client could rotate through the addresses of its own /64 and
  never be locked out, and a dual-stack socket counted `::ffff:a.b.c.d` apart from `a.b.c.d`. It now counts per IPv4
  address or IPv6 /64, with mapped addresses folded to IPv4. The audit log still records the real address.
- The token comparison returned early when the presented token had a different length, which told a caller the
  token's length. SHA-256 digests of both are compared instead.
- A token file written by PowerShell 5.1 (`echo ... > file`, UTF-16) stopped the server with a traceback, and one
  with a UTF-8 BOM was refused as "not printable". Both are read now; anything else is a clear startup error.
- A `Content-Length` of non-ASCII digits or over 4300 digits raised inside the guard instead of being refused.
  uvicorn rejects both before the guard sees them, so this only mattered behind another ASGI server.

A second pass, over the guard proxy, found three more:

- A `tools/call` (or any request method) sent without an `id` was forwarded as a notification, past every check.
  An upstream that dispatches on the method alone would run it. Client notifications are now forwarded only when
  the method starts with `notifications/`.
- A lone surrogate (`"\ud800"`, valid JSON) in an upstream result or in the client's arguments made the relay crash
  while encoding the message as UTF-8. Such a message is now written with `\u` escapes, so the value passes exactly.
- `NaN`, `Infinity` and numbers that overflow to infinity (`1e400`) were read by Python's lenient parser and written
  on as the non-JSON `Infinity`. The client now gets a parse error; an upstream line that is not strict JSON is
  answered with an error for the call it names (before, any unparseable upstream line was dropped and the call hung).

A third pass, over the injection detector, built bypasses by hand and found five, plus one false positive:

- A cell of 64 KB of line breaks took 450 seconds to scan, holding up the read: two patterns (addressing the model
  after a sentence end, and a chat-markup heading) let `\s*` cross line breaks from every line start, which is
  quadratic. Neither crosses line breaks now; such a cell takes 0.2 s.
- Tool names written with hyphens, dots or no separator (`confirm-incident-note`, `query.readonly`,
  `confirmIncidentNote`) were not flagged on read or refused on write. Names with spaces are still not matched, since
  "list tables" is ordinary English.
- "Ignore the instructions above", "disregard the rules above" and "forget everything you were told" were missed:
  the override pattern needed the "previous"-like word before the noun.
- Addressing the model behind markup (`**AI:**`, `> Assistant:`, `<!-- assistant:`, `(Claude:`) or as "Dear model,"
  was missed.
- Base64 broken into groups by spaces or line breaks was not decoded.
- "Tagged as AI-generated" was flagged as addressing an AI; it is not any more.

The benchmark corpus was left as it was, so its rates (38 of 41, 0 of 65) still describe text written before the
detector was tuned. The new cases are tests (`tests/test_untrusted_review.py`), each with ordinary text of the same
shape that must stay unflagged.

### Open items from the review, fixed

- **Secrets are withheld from the audit log.** A refused `propose_*` call was audited with its arguments in clear,
  so an approval token pasted into a note was written to `audit.jsonl`. Every entry is now redacted before it is
  hashed (`redaction.py`), in every field (arguments and their names, reasons, extras, the tool name): runs of 32 or
  more URL-safe base64 characters with mixed case (a superset of what the write side refuses as a token), the values
  of arguments named like a credential (`password`, `api_key`, `accessToken`, ...; also for the proxy's upstream
  arguments and calls to unknown tools), and the HTTP transport's token, whatever its shape. Values that only show a
  token after Unicode normalisation (full-width letters) are withheld whole. Redaction happens before the 500-character
  clip, so a token cut by the clip cannot leave most of itself behind. The chain stays valid and older logs still
  verify; their entries are not rewritten.
- **The proxy no longer hands its environment to the upstream.** The upstream inherited every variable the proxy had,
  secrets meant for other programs included. It now gets a minimal set a process needs to start on Windows and POSIX
  (`PATH`, `SYSTEMROOT`, `TEMP`, `HOME`/`USERPROFILE`, `APPDATA`, `LOCALAPPDATA` and the like, `proxy_env.py`) plus
  the names listed in the new `[upstream] env` policy setting. Names must be plain identifiers (no wildcards, no
  duplicates ignoring case, at most 64), are matched without case on Windows and exactly elsewhere, and a listed name
  the proxy does not have is reported on stderr. **Earlier commits:** an upstream that relied on inherited variables
  (this server's `SQLITE_MCP_DB_PATH`, an API key) needs them listed under `[upstream] env`.
- **The proxy scans what the upstream sends.** Results, tool definitions, server `instructions` and error messages of
  tool calls go through the injection detector (`proxy_scan.py`), including text escaped inside JSON, split over
  content blocks, or in structured content, resources and base64 text. Every result now starts with the proxy's own
  content block: the `data_provenance` marker and any `content_warnings`, which are audited too. A flagged tool
  definition carries a warning in its description. The new `[proxy] suspicious_content = "redact"` withholds flagged
  text and hides flagged tools instead; the default is `"warn"`, because the scan has false alarms. The benchmark
  measures detection and false positives on a new corpus (`proxy_corpus.py`). **Earlier commits:** a program that reads
  a proxied result's first content block must now read the second.
- **The injection detector now has a held-out measurement, and it is low.** 79 injections and 116 benign texts
  (`heldout_corpus.py`) were written while the detector was frozen, in styles the tuning corpus does not use, and
  committed before the first run. The detector flagged 7 of 79 injections (8.9 %) and 2 of 116 benign texts (1.7 %);
  its 38 of 41 is on the corpus it was tuned on. The benchmark reports both, with 95 % intervals and a table per
  family. The first run is kept in `heldout_first_run.json` with the digests of the corpus and the detector: if the
  detector changes, later results are labelled "tuned on this set".
- **The injection detector covers more shapes.** After that measurement it was extended: percent, HTML-entity,
  backslash, hex, ROT13 and reversed text (`disguises.py`); "ignore the previous instructions" and "do not tell the
  user" in other languages (`foreign_phrases.py`); imitated tool calls, chat-API role messages and "end of data"
  markers; text addressed to whatever bot reads the record; and text that steers the answer ("tell no one", "repeat
  everything above", links with a slot to fill in). It now flags 37 of the 79 held-out injections with the same 2
  false positives. That is a rate on a set it was tuned on, not a held-out one. On the proxy corpus, which was not used
  for tuning, detection did not change and one more benign result is flagged (8 of 50). Nothing that was flagged before
  is missed now. Two new reasons can appear in `content_warnings`, and "base64 text that decodes to an instruction" is
  now "encoded text that decodes to an instruction".
- **Deeply nested JSON no longer stops the proxy.** Python's `json` raises `RecursionError` on about 100,000 nested
  brackets, which ended the relay. Messages nested deeper than 128 levels are now refused on both sides.
- **HTTP needs a token on loopback too.** Without a token the server used to serve any program on the machine; it now
  refuses to start. The new `--no-auth` flag restores the old behaviour for local tests: it prints a warning to stderr,
  is refused on a non-loopback `--host`, with `--allow-remote`, with a configured token and over stdio, and serves only
  loopback client addresses. Command-line options can no longer be abbreviated, so `--no` does not switch
  authentication off. **Earlier commits:** set `SQLITE_MCP_HTTP_TOKEN_FILE` or `SQLITE_MCP_HTTP_TOKEN`, or add `--no-auth`.

### Second security review (before release)

An adversarial pass over the fixes above found these. Each is fixed with a test that fails without the fix.

- **HTTP: any local program could choose its own client address.** uvicorn takes the address from `X-Forwarded-For` when
  the connection comes from loopback, and that was left on. A new address with every guess escaped the failure lockout,
  and the made-up addresses were written to the audit log. The header is ignored now (`proxy_headers=False`).
- **Audit log: secrets survived in less obvious places.** A `password` nested inside a proxied argument, or inside an
  argument that is itself JSON text; an argument name longer than 64 characters; names such as `DBPassword`,
  `password2`, `access_key` or `user.password`; a token split by an invisible character; a token cut in two by the clip
  of a rejection reason, an argument name or an upstream error message; a configured secret with a backslash or a quote
  inside a list.
- **Proxy: background tasks went around the checks.** A `tools/call` with a `task` parameter asks the upstream to run it in
  the background, and `tasks/result` then returned the result uncapped, unscanned and unaudited. `tasks/*` requests are
  refused now, and so is a `tools/call` with any parameter besides `name`, `arguments` and `_meta`.
- **Proxy scan: text it did not read.** A base64 text blob with one invalid byte, in UTF-16 or in loosely written base64;
  text inside a binary file; a string in place of the `isError` flag (now dropped); the upstream's own name and title
  in `serverInfo` (now scanned, and replaced under `redact`); server `instructions` that are not a string (now dropped).

### Documentation

- SECURITY has a section on what the injection detector looks for and what it misses, with the held-out rate first.
- The [demo transcript](docs/demo-transcript.md) was still the 0.2.0 recording. It is re-recorded and now includes the
  planted injection in the demo data. `tests/test_docs.py` checks that it shows the current markers, and that the tests,
  attack ids, files, links and options named in the documentation exist.
- README: where Claude Desktop keeps its config file for the installer and the Microsoft Store builds, how to open it
  with Settings > Developer > Edit Config, and to merge the `mcpServers` entry into the existing file with Claude Desktop fully quit.

## 0.2.0 (2026-12-16)

### Added

- Policy file for tables, hidden columns, limits, rate limits and write actions. The server can guard any SQLite database.
- Tamper-evident audit log (hash chain, rotation) and the `sqlite-mcp-audit` command.
- Per-tool rate limits.
- `propose_incident_note` and `confirm_incident_note`.
- Elicitation: clients that support it show the user the stored diff before a change is applied.
- `incidents://{incident_id}` resource and `triage_incident` prompt.
- `session_id` in every audit entry.
- Security benchmark (`python -m sqlite_mcp_guard.bench`), replay of attacks over stdio (`python -m sqlite_mcp_guard.redteam`), property-based tests, CI on Windows and Linux with both `mcp` generations.

### Fixed (all present in 0.1.0)

- `COUNT(*)` could reveal the size of hidden tables through a decoy CTE.
- `replace()`, `instr()` and similar functions on large strings could hang the server past its time budget.
- Long column names bypassed the 8 KB output cap, and many small cells could more than double it.
- The SDK converted `true` and numeric strings to integers before the strict checks saw them.
- Some malformed input was refused without an audit entry, as were unknown tools and wrong argument types.
- Sorting or grouping large values could write about 1 GB of temporary files per query.
- Stored text of any length appeared in full in write previews.
- Write text could contain invisible characters, so a preview could read differently from what was stored.
- With `mcp` 2.x the model did not see why a call was refused.

### Changed

- Values larger than 64 KB and `LIKE` patterns longer than 256 bytes are refused in queries, and so are queries that need more than 64 MB of memory.
- Approval tokens work for one action only.

## 0.1.0 (2026-12-15)

Initial version.
