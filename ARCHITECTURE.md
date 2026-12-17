# Architecture

The main rule: no single check is trusted. Anything that reads model-written SQL is checked before SQLite sees it and again by SQLite itself, and each side is tested with the other switched off.

## A read

```mermaid
sequenceDiagram
    participant M as Model / client
    participant S as server.py
    participant A as @audited
    participant V as guardrails.py
    participant D as db.py (SQLite, mode=ro)
    M->>S: query_readonly(sql, limit)
    S->>A: same arguments, not yet validated
    A->>A: audit log writable? rate limit?
    A->>V: strict argument model, then parse the SQL
    V-->>A: refused, if not one SELECT on visible tables and columns
    A->>D: original SQL text
    D->>D: authorizer, bytecode check, time budget, size limits
    D-->>A: at most limit + 1 rows
    A->>A: mark the values as untrusted, flag instruction-like cells, cap rows, bytes and cells, then audit
    A-->>M: result, or a refusal with the reason
```

## A two-step write

```mermaid
sequenceDiagram
    participant U as User
    participant M as Model / client
    participant T as tools.py
    participant P as approval.py
    participant C as changes.py (SQLite, mode=rw)
    M->>T: propose_incident_note(...)
    T->>C: preview on a read-only connection
    C-->>T: target, diff, expected state
    T->>P: store the proposal
    P-->>M: diff and single-use token
    M->>U: shows the diff
    U-->>M: yes
    M->>T: confirm_incident_note(token)
    T->>P: redeem, the token is gone from here on
    opt client supports elicitation
        T->>U: the stored diff, shown by the client
        U-->>T: approve or refuse
    end
    T->>C: BEGIN IMMEDIATE, apply if the expected state still holds
    C-->>M: committed with an audit note, or stale
```

## A request over HTTP (opt-in)

stdio is the default. With `--transport http`, the SDK's streamable HTTP app is wrapped in `http_guard.py`, a plain ASGI middleware that behaves the same under mcp 1.x and 2.x. Every check runs before the SDK parses a byte; behind it, the same `GuardedTools` serve the same tools.

```mermaid
sequenceDiagram
    participant C as HTTP client
    participant G as http_guard.py
    participant L as audit.py
    participant K as SDK streamable HTTP app
    participant T as tools.py (as over stdio)
    Note over G: at startup: check_bind refuses a non-loopback bind<br/>without a token and --allow-remote
    C->>G: POST /mcp
    G->>G: no credentials in the URL, one Host, one Authorization
    G->>G: Host names this server, Origin (if any) is this server
    G->>G: address locked out? then 429, no token comparison
    G->>G: bearer token, constant-time compare
    G-->>L: 401 and every other refusal, with client address
    G->>G: body at most 256 KB, declared and streamed
    G->>K: the buffered request
    K->>K: its own Host/Origin check, same lists
    K->>T: tools/call
    T-->>C: result with the provenance marker, capped and audited
```

## Modules

| Module | Responsibility |
|---|---|
| `server.py` | MCP adapter: tools, resources, the triage prompt, elicitation. Records calls the SDK refuses. |
| `sdk.py` | The only file that knows whether `mcp` 1.x or 2.x is installed |
| `tools.py` | Tool logic without MCP, so every guardrail can be tested directly |
| `guardrails.py` | sqlglot validator for model-written SQL, output caps |
| `db.py` | Read path: read-only connection, authorizer, bytecode check, limits |
| `changes.py` | Registry of write actions and the write transaction |
| `approval.py` | Single-use approval tokens |
| `http_guard.py` | HTTP front door: bind and token checks at startup, URL credentials, Host/Origin, duplicate headers, bearer auth, lockout, body limit |
| `http_transport.py` | Builds the SDK's HTTP app behind the guard and runs it with uvicorn |
| `policy.py`, `config.py` | Policy file and environment variables |
| `catalog.py` | Schema of the visible tables, with hidden columns removed |
| `ratelimit.py` | Token bucket per tool |
| `untrusted.py` | The marker that labels database values as untrusted data, and the detector behind `content_warnings` |
| `audit.py`, `audit_chain.py`, `filelock.py` | Audit log, hash chain, locking between processes |
| `audit_cli.py` | `sqlite-mcp-audit verify` and `report` |
| `attack_corpus.py`, `bench.py`, `redteam.py` | The attacks, the benchmark that runs them, and the replay over stdio |
| `injection_corpus.py` | Injection and benign texts for the detector's detection and false-positive rates in the benchmark |
| `seed.py` | Demo database |

## Adding a write action

1. In `changes.py`, subclass `ChangeSet`: an argument model, `preview()`, `apply()`, and the columns it reads and writes. Add it to `ACTIONS`.
2. In `tools.py`, add the propose and confirm methods, one line each. In `server.py`, register them.
3. In `bench.py`, add a sample proposal. The token, staleness, flooding and containment tests then cover the new action too, and fail until the sample exists.

## Decisions

| Choice | Why |
|---|---|
| Arguments are validated inside the audited layer | Otherwise the framework would refuse `limit=5000` without a trace. The limits are still advertised in the JSON schema. |
| The validated SQL runs unchanged | Rewriting it would change its meaning and add a second parser to trust. Rows are capped with `fetchmany(n + 1)`. |
| The compiled bytecode is checked too | `SELECT count(*)` gives the authorizer no table name. The bytecode shows which tables are opened. |
| The server refuses to start on a bad policy | Falling back to defaults could expose what the policy was meant to hide. |
| One confirm tool per action | The user approves by tool name in the client. |
| The token is redeemed before anything else happens | A refusal, timeout or failed write never leaves a usable token behind. |
| The HTTP guard is our own ASGI middleware, not the SDK's settings | The two SDK generations configure DNS-rebinding protection differently and neither does bearer auth, lockout or URL checks. One wrapper behaves the same under both and refuses before the SDK parses anything. The SDK's check stays on behind it. |
| The HTTP token never comes from the command line | `argv` is visible to every user of the machine. There is no `--token` flag, and a test checks argparse rejects one. |
| Lockout is checked before the token is compared | A locked-out address learns nothing more, not even that a guess was right. |

Problems found on the way and how they were fixed are in [`ENGINEERING_LOG.md`](ENGINEERING_LOG.md).
