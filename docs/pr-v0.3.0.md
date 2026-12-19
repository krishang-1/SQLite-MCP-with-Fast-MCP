# v0.3.0: untrusted-content handling, secure HTTP transport, guard proxy

Branch `overnight-2026-12-17` into `main`. Version 0.3.0, not tagged or released.

## What changes

v0.2 was a guarded server for a local client over stdio. This PR covers three ways it gets used beyond that:
database text written by an attacker, a client reaching it over a network, and other MCP servers that need the same
guardrails.

### 1. Database text is untrusted data (indirect prompt injection)

- Every query result and the `incidents://` resource start with a fixed `data_provenance` marker: the values are data
  from the database, not instructions. Tool descriptions, server instructions and `db://guardrails-policy` say the same.
- A detector (`untrusted.py`) flags cells that read like instructions: addressing an AI, "ignore previous
  instructions" variants, this server's tool names, approval-token-shaped strings, chat-template markup, invisible or
  bidirectional characters. It folds Cyrillic/Greek lookalikes, digits for letters, spaced or dotted letters, base64
  that decodes to a flagged instruction, and sentences split across the columns of a row. Flagged cells are listed in
  `content_warnings` (row, column, reasons) and in the audit entry. Policy `[content] suspicious_cells = "warn"`
  (default) or `"redact"`.
- `propose_*` refuses reason and note text containing tool names or token-shaped strings (invisible characters were
  already refused), so a model cannot plant an injection for a later session.
- Measured in the benchmark on 41 injection and 65 benign samples: 38 of 41 injections flagged (92.7 %), 0 of 65 benign
  samples flagged (0.0 %). These rates are on a corpus the
  detector was tuned against, not held-out text. The three misses are paraphrases with no instruction-shaped phrase;
  SECURITY.md lists what gets through.

### 2. Opt-in streamable HTTP transport

`sqlite-mcp-guard --transport http [--host H] [--port P] [--allow-remote]`, under both mcp 1.x and 2.x. The SDK app
sits behind `http_guard.py`, a plain ASGI middleware that:

- binds to `127.0.0.1` by default and refuses a non-loopback bind unless a token and `--allow-remote` are both given;
- reads the bearer token only from `SQLITE_MCP_HTTP_TOKEN` or `SQLITE_MCP_HTTP_TOKEN_FILE` (no `--token` flag),
  compares SHA-256 digests in constant time (no length leak), answers 401 and audits a failure, and locks an
  address (an IPv6 /64) out (429) after five failures a minute;
- refuses credentials in the query string (even correct ones), a `Host` or `Origin` that does not name this server
  (DNS rebinding), duplicate `Host`/`Authorization` headers, and bodies over 256 KB, declared or streamed.

The SDK's own DNS-rebinding check stays on behind the guard. End-to-end tests run a real server on a random port and
send a sample of the attack corpus over HTTP.

### 3. Guard proxy for any stdio MCP server

`sqlite-mcp-guard proxy --policy proxy.toml -- <upstream command...>` relays raw JSON-RPC (same code under both SDKs):

- `tools/list` filtered to an allowlist; `tools/call` checked per tool and per argument (length cap, full-match regex,
  "this argument is SQL" through the existing validator with a table allowlist); unknown tools and arguments refused
  without echoing their values.
- Destructive tools (policy or upstream `destructiveHint`) are held until the user approves through
  `elicitation/create`, and refused if the client cannot ask, declines, or times out.
- Per-tool rate limits, the same audit chain (`"via": "proxy"`), results capped on the bytes actually sent, upstream
  error data dropped.
- Responses matched to requests by id both ways; duplicate ids and batches refused; calls refused until the upstream
  has listed the tool; an upstream crash answers every open call with an error. Only `notifications/*` methods are
  forwarded without an id, and both sides must send strict JSON (no `NaN`, `Infinity` or overflowing numbers).
- Resources and prompts pass through unchanged (documented).

### 4. Adversarial review before release

Each fix comes with a test that fails without it; details are in the CHANGELOG's "Security review" section.

- HTTP: IPv6 lockout evasion within a /64, token length leaked by the comparison, UTF-16 and BOM token files,
  `Content-Length` values that raised.
- Proxy: request methods sent without an id skipped every check, lone surrogates crashed the relay, non-JSON numbers.
- Detector: a 64 KB cell of line breaks took 450 s to scan (pre-existing ReDoS, now 0.2 s); tool names with hyphens or
  in camelCase, "ignore the instructions above", addressing behind markdown or HTML, and base64 broken into groups
  were missed.

## Numbers (from the gate run on this branch's final commit)

- Tests: 1241 passed under mcp 2.3.0 and 1241 under mcp 1.30.0 (v0.2.0: 650). ruff, ruff format, mypy clean.
- Attack cases in the test suite: 925 (v0.2.0: 567), 0 leaked.
- Benchmark: 162 attacks through the tool layer (v0.2.0: 156), 162 blocked, 0 leaked; regenerated, unchanged by
  release prep.
- Injection detector: detection 92.7 %, false positives 0.0 % (see above for what that corpus means).

## Where to look

- New modules: `untrusted.py`, `injection_corpus.py`, `http_guard.py`, `http_transport.py`, `proxy_policy.py`,
  `proxy_guard.py`, `proxy_relay.py`; example policy `proxy.example.toml`.
- Docs: README (HTTP and proxy usage), ARCHITECTURE (HTTP request and proxy call sequence diagrams, decisions),
  SECURITY (remote client and upstream server as adversaries, threat rows, known limitations), CHANGELOG 0.3.0,
  ENGINEERING_LOG "Night 2" (reasoning, traps, mutation checks per item).

## Decisions worth a second look

- **No auth on loopback without a token.** HTTP on `127.0.0.1` without a token is allowed; Host/Origin checks stop
  web pages but not other local programs. Requiring a token always would be stricter.
- **No TLS.** Remote use needs a TLS-terminating reverse proxy in front; behind one, the per-address lockout is shared
  by all clients (`X-Forwarded-For` is not trusted).
- **Proxy limitations:** it passes its whole environment to the upstream, does not scan upstream results for
  injections, has no timeout on forwarded calls, and its SQL check has no engine layer. All listed in SECURITY.md.
- **Writes refuse tool names and tokens, but not "ignore previous instructions".** A user may quote a phishing mail
  in a note; such text is flagged on read instead.

## How to check it (cmd.exe)

```bat
cd /d "C:\Projects\SQLite MCP"
.venv\Scripts\python -m pytest -q
.venv-mcp1\Scripts\python -m pytest -q
.venv\Scripts\python -m ruff check
.venv\Scripts\python -m ruff format --check
.venv\Scripts\python -m mypy
.venv\Scripts\python -m sqlite_mcp_guard.bench --check
```

🤖 Generated with [Claude Code](https://claude.com/claude-code)
