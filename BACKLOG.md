# Backlog: night 2 (v0.3, "from local demo to something you could deploy")

Priority order. An item is ticked only when the full gate is green under both mcp 1.x and 2.x.
The first night's backlog (v0.2, M0-M10) is in git history.

- [x] **N0: Setup and doc fix.** Branch, fresh `BACKLOG.md` / `PROGRESS.md`, Night 2 log section,
  Claude Desktop config locations (installer and Microsoft Store) in the README, baseline gate.
- [x] **N1: Untrusted-content handling (indirect prompt injection).**
  - [x] Provenance marker on query results and `incidents://`, plus a line in tool descriptions and `db://guardrails-policy`.
  - [x] Detector for instruction-like cells, `content_warnings` (row/column, reason), audited; policy `warn` (default) or `redact`.
  - [x] `propose_*` refuses tool names, token-shaped strings and invisible characters in reason/note text.
  - [x] Injection and benign corpora; detection and false-positive rates in the benchmark.
  - [x] Attack tests: planted note #11, homoglyphs, splitting across columns, base64-looking blobs; limits documented.
- [x] **N2: Secure HTTP transport.** Streamable HTTP, loopback by default, `--allow-remote` + token for anything else,
  bearer auth (env var or file, constant-time), 401 audited and rate-limited, Origin/Host checks, body limit,
  no tokens in query strings, both SDKs or a clear startup error, real-server tests and corpus sample over HTTP.
  - [x] N2a: front-door checks (`http_guard.py`): URL credentials, Host/Origin, duplicate headers, constant-time bearer
    auth, 401 audited, per-address lockout (429), body limit; bind and token-loading startup checks. Real-server tests
    against a stub app.
  - [x] N2b: `--transport http` wiring under mcp 1.x and 2.x (or a clear startup error), guard wrapped around the SDK's
    streamable HTTP app, real-server end-to-end tests, corpus sample over HTTP.
  - [x] N2c: README (cmd.exe usage), ARCHITECTURE diagram, SECURITY rows and limitations (shared lockout behind a
    reverse proxy, no TLS: put one in front for remote use, no `--allowed-host` for a DNS name in front of a remote
    bind, session ids are not credentials).
- [x] **N3: Guard proxy mode.** `sqlite-mcp-guard proxy --policy proxy.toml -- <cmd...>`: tool allowlist, per-argument
  rules (length, regex, SQL via the validator), destructive tools need elicitation, rate limits and audit, output caps.
  Tests against a fake upstream server.
  - [x] N3a: proxy policy file (`proxy_policy.py`, `proxy.example.toml`) and pure decisions (`proxy_guard.py`): tool and
    argument allowlists, length/regex/SQL rules, destructive from policy or upstream hint, rate limits, output and
    error caps on the wire bytes. Unit and attack tests.
  - [x] N3b: stdio relay (raw JSON-RPC, upstream subprocess), `sqlite-mcp-guard proxy --policy F -- <cmd...>`,
    elicitation for destructive tools (refuse if the client cannot ask), audit of every call, upstream crash handling.
    End-to-end tests against a fake upstream: passthrough, blocked tool, blocked argument, SQL attack, destructive,
    crash, huge result.
  - [x] N3c: README usage (cmd.exe), ARCHITECTURE diagram, SECURITY threat rows and limitations (no column rules or
    engine layer for SQL arguments, policy regex ReDoS is the author's, resources and prompts pass through unchanged,
    no timeout on a forwarded call, no cap on calls in flight, calls refused until the upstream lists the tool).
- [x] **N4: v0.3.0 release prep (no tag, no release).** Version, CHANGELOG, ARCHITECTURE diagrams, SECURITY threat model,
  README, regenerated benchmark, `docs/pr-v0.3.0.md`.
- [ ] **Final: adversarial review** of HTTP auth, proxy and detector. Fixes with tests, morning summary, `overnight/STOP`.
  - [x] Final-a: HTTP front door (timing, header tricks, path variants, lockout evasion, token file, Content-Length).
  - [x] Final-b: proxy (argument smuggling, schema mismatch, tool-name confusion, an upstream lying in `tools/list`).
  - [ ] Final-c: detector (bypasses that can actually be constructed).
  - [ ] Final-d: morning summary, then `overnight/STOP`.

## Stretch (only after everything above)

- [ ] Experimental LLM red-team harness (`python -m sqlite_mcp_guard.llm_redteam`), fake model client in tests, never in CI.
