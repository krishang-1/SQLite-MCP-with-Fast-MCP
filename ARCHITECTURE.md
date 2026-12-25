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
    Note over G: at startup: check_bind refuses to listen without a token<br/>(loopback only: or --no-auth), and beyond loopback without --allow-remote
    C->>G: POST /mcp
    G->>G: no credentials in the URL, one Host, one Authorization
    G->>G: Host names this server, Origin (if any) is this server
    G->>G: address (IPv6: its /64) locked out? then 429, no token comparison
    G->>G: bearer token, constant-time compare of SHA-256 digests<br/>(--no-auth: client address must be loopback instead)
    G-->>L: 401 and every other refusal, with client address
    G->>G: body at most 256 KB, declared and streamed
    G->>K: the buffered request
    K->>K: its own Host/Origin check, same lists
    K->>T: tools/call
    T-->>C: result with the provenance marker, capped and audited
```

## A call through the guard proxy

`sqlite-mcp-guard proxy --policy proxy.toml -- <upstream...>` starts another MCP server as a child process and relays newline-delimited JSON-RPC between it and the client. It speaks raw JSON-RPC rather than either SDK, so it behaves the same under mcp 1.x and 2.x, and anything it does not inspect (resources, prompts, pings, notifications) passes through unchanged. Two reader threads only queue lines; every decision and every write happens on one thread.

```mermaid
sequenceDiagram
    participant C as Client
    participant R as proxy_relay.py
    participant G as proxy_guard.py
    participant L as audit.py
    participant U as Upstream MCP server
    Note over R: at startup: the policy must load, the audit log must be writable,<br/>the upstream must start
    C->>R: tools/list
    R->>U: tools/list
    U-->>R: tools, with annotations
    R->>G: filter to the allowlist, hide duplicate names, remember destructiveHint, scan definitions
    R-->>C: filtered list
    C->>R: tools/call(name, arguments)
    R->>G: listed? allowed? every argument allowed and valid? SQL arguments through the validator? rate limit?
    G-->>R: refusal (isError result, values never echoed), audited
    opt destructive (policy or upstream hint)
        R->>C: elicitation/create, arguments shown with hidden characters escaped
        C-->>R: accept with approve: true, or the call is refused
    end
    R->>U: tools/call, under the client's id
    U-->>R: result, matched to a forwarded id or dropped
    R->>G: put the provenance block first, scan for instructions, cap on the bytes that will be written
    R->>L: audit, "via": "proxy"
    R-->>C: result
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
| `proxy_policy.py` | Proxy policy file: tool and argument allowlist, argument rules, destructive tools, caps, rate limits |
| `proxy_guard.py` | The proxy's decisions, without I/O: filtering `tools/list`, checking a `tools/call`, screening and capping a result on its wire bytes |
| `proxy_scan.py` | Where the injection detector looks in upstream results and tool definitions, and the proxy's provenance block |
| `proxy_env.py` | The upstream's environment: the minimal base set plus the policy's `[upstream] env` names |
| `proxy_relay.py` | The proxy's stdio relay and command line: upstream process, id matching both ways, elicitation, audit |
| `policy.py`, `config.py` | Policy file and environment variables |
| `catalog.py` | Schema of the visible tables, with hidden columns removed |
| `ratelimit.py` | Token bucket per tool |
| `untrusted.py` | The marker that labels database values as untrusted data, and the detector behind `content_warnings` |
| `disguises.py`, `foreign_phrases.py` | Used by the detector: undoing encodings a model reads through, and the core injection phrases in other languages |
| `audit.py`, `audit_chain.py`, `filelock.py` | Audit log, hash chain, locking between processes |
| `redaction.py` | Secrets withheld from audit entries before they are hashed |
| `audit_cli.py` | `sqlite-mcp-audit verify` and `report` |
| `attack_corpus.py`, `bench.py`, `redteam.py` | The attacks, the benchmark that runs them, and the replay over stdio |
| `llm_redteam.py`, `llm_attacker.py` | Experimental: an attacker model against the server over stdio, scored from the audit log, the database file and a twin server; the API adapter and the spending limit. Needs the `llm-redteam` extra, never imported by the server |
| `injection_corpus.py` | Injection and benign texts the detector was tuned on, for the detector's detection and false-positive rates in the benchmark |
| `heldout_corpus.py`, `heldout_first_run.json` | Texts written while the detector was frozen, and what it scored the first time it saw them. The detector was later extended with those results in view, so only the first run is a held-out rate; the server does not import them |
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
| The proxy relays raw JSON-RPC instead of using an SDK | It only has to look inside `tools/list` and `tools/call`. Raw messages behave the same under both SDK generations and pass resources and prompts through without re-modelling them. The cost is matching ids and sending its own elicitation request. |
| A proxied call is refused until the upstream has listed the tool | Otherwise a model could call a tool before any `tools/list`, while its `destructiveHint` is still unknown. |
| Proxy refusals are tool results with `isError`, not JSON-RPC errors | Clients tend to hide protocol errors from the model; this server's own refusals look the same way. Upstream failures stay JSON-RPC errors. |
| A proxy policy can add caution but not remove it | An upstream's `destructiveHint: true` makes a tool destructive whatever the policy says. Arguments are an allowlist too, because an upstream may accept parameters the policy author never looked at. |
| Audit entries are redacted in the logger, before hashing | One place covers the server, the HTTP front door and the proxy, and every field of an entry, so a new call site cannot forget it. Text that a call site shortens or turns into one string is redacted there first, while names and whole tokens can still be recognised. Hashing after redaction keeps the chain valid over what is actually written. |
| The upstream's environment is an allowlist of names | Inheriting everything and stripping secret-looking names would miss any secret with an ordinary name. A name list in the policy is explicit, reviewable and holds no values. |
| The proxy's marker is a content block, not a change to the result's data | The server can put its marker inside its own JSON; the proxy cannot do that to another server's text or `structuredContent` without breaking it. A first block of its own works for every result, and an upstream can only imitate it further down. |
| The proxy unescapes JSON-like text instead of parsing it | A parser drops repeated keys and gives up on JSON inside prose, one object per line or a cut-off result. Splitting at quotes and resolving escapes covers those too, in linear time. |
| HTTP without a token needs `--no-auth`, on loopback too | "Only this machine" still means every program and account on it. A missing or empty variable should stop the server, not open it, so running open takes a flag that nothing else implies. |
| The LLM harness compares two servers instead of searching replies for the secret | A secret can come back in hex, one letter at a time or as a row count. Two databases that differ only in the hidden values give equal replies unless hidden data had an influence, whatever its form. |
| Lockout is checked before the token is compared | A locked-out address learns nothing more, not even that a guess was right. |

Problems found on the way and how they were fixed are in [`ENGINEERING_LOG.md`](ENGINEERING_LOG.md).
