# SQLite MCP with FastMCP: a guardrailed database server for AI assistants

A Model Context Protocol (MCP) server that gives an AI assistant (Claude Desktop, Claude Code, any MCP client) access to a realistic SQLite database without giving it the ability to damage, exfiltrate or flood anything. It is built on the official `mcp` Python SDK (`FastMCP` in 1.x, `MCPServer` in 2.x), Pydantic and sqlglot, and runs over stdio.

The domain is a **DevOps Incident & Deployment Tracker**: services, deployments, incidents and an audit-note timeline (60 seeded rows).

**Highlights**

- **Four independent read-path defences.** sqlglot AST allowlist, then a SQLite engine *authorizer*, then a `?mode=ro` + `query_only` connection, then the `sqlite3` single-statement rule. A bypass has to defeat all four.
- **No raw write SQL, ever.** The only mutation is a narrow, parameterized incident-status change behind a two-step, single-use, 120-second, compare-and-swap approval token.
- **Context-window protection.** Results are capped at 50 rows and 8 KB, cells are clipped, and each query gets a 2 s execution budget.
- **Tamper-evident audit trail.** Every call, including blocked ones and invalid arguments, is written as one JSON line in a SHA-256 hash chain. `sqlite-mcp-audit verify` finds the first edited, deleted, inserted or reordered entry.
- **Adversarial benchmark.** 99 attack cases across 13 categories (123 tests in total, including a real stdio client session), with a block-rate summary printed at the end of every run. CI runs it on Windows and Linux against both `mcp` 1.x and 2.x.

---

## Architecture

```mermaid
flowchart LR
    LLM["LLM / MCP client<br/>(Claude Desktop)"] -->|"JSON-RPC over stdio"| SRV["server.py<br/>FastMCP / MCPServer adapter"]
    SRV --> PYD["Pydantic strict models<br/>(Literal allowlists, 1 ≤ limit ≤ 50)"]

    PYD -->|"query_readonly"| AST["guardrails.py<br/>sqlglot AST validator"]
    AST -->|"single SELECT,<br/>allowlisted tables"| RO[("db.py · SQLite<br/>file:...?mode=ro<br/>+ query_only<br/>+ authorizer<br/>+ time budget")]
    RO --> CAP["Output caps<br/>50 rows · 8 KB · cell clip"]

    PYD -->|"propose_*"| GATE["approval.py<br/>single-use token, TTL 120 s"]
    GATE -->|"diff + token"| LLM
    LLM -. "user says yes" .-> CONF["confirm_*"]
    CONF --> GATE
    GATE -->|"compare-and-swap UPDATE<br/>+ audit note (1 txn)"| RW[("SQLite<br/>controlled write")]

    PYD -.-> AUD[["audit.py<br/>audit.jsonl"]]
    AST -.->|"blocked"| AUD
    RO -.-> AUD
    GATE -.-> AUD
```

```
SQLite-MCP-with-Fast-MCP/
├── pyproject.toml              # packaging (uv / pip), console scripts, pytest config
├── src/sqlite_mcp_guard/
│   ├── server.py               # MCP adapter: resources + tools, stdio transport, SDK 1.x/2.x shim
│   ├── tools.py                # transport-agnostic tool logic + strict Pydantic argument models
│   ├── guardrails.py           # sqlglot AST validator, table/function allowlists, output shaping
│   ├── db.py                   # read-only URI connection + authorizer, schema catalog, write path
│   ├── approval.py             # single-use, TTL-bound approval tokens (hash-keyed, bounded store)
│   ├── audit.py                # JSONL audit logger + @audited decorator
│   ├── config.py               # env-var settings
│   ├── errors.py               # GuardrailViolation / ApprovalError / ToolExecutionError
│   └── seed.py                 # idempotent, atomic database seeder
└── tests/
    ├── conftest.py             # fixtures + security benchmark summary
    ├── test_tools.py           # functional: reads, resources, two-step writes, audit
    ├── test_security.py        # adversarial benchmark
    └── test_stdio_e2e.py       # real MCP client ↔ server over stdio
```

**Design choices compared with a typical SQLite MCP server**

| Choice | Why |
|---|---|
| Tool logic lives in `tools.py`, and `server.py` is a thin adapter | Every guardrail is unit-testable without JSON-RPC, and the stdio test checks the wiring separately. |
| Arguments are validated *inside* the audited layer | If the MCP framework rejected `limit=5000` itself, the attempt would never reach the audit log. Constraints are still advertised in the JSON schema. |
| An SQLite authorizer sits behind the AST check | Parsers have blind spots. The authorizer runs inside the SQLite engine and only allows `SELECT`/`READ` on the four tables plus non-dangerous functions. |
| Row cap uses `fetchmany(n+1)`, not SQL rewriting | SQLite steps lazily, so it never materialises more than `n+1` rows, and the user's `ORDER BY`/`LIMIT` semantics are untouched. |
| Approval is a compare-and-swap on the status the user saw | An approval cannot be applied to a different state than the diff shown (time-of-check to time-of-use). |
| Tokens are keyed by SHA-256, and only fingerprints are logged | A leaked audit log does not leak valid tokens. |
| UNION / INTERSECT / EXCEPT are allowed | Each branch is validated the same way, so read-only set operations stay useful. |

---

## Threat model & guardrails matrix

**Assets:** integrity of incident data, confidentiality of anything outside the four domain tables (schema internals, other files, other databases), availability of the host and the model's context window.
**Adversary:** a model that is confused, over-eager or steered by prompt injection, including injection hidden *in the database itself* (incident note #11 is a planted canary).

| Threat | Example | Guardrail(s) | Tests (pytest ids) |
|---|---|---|---|
| Stacked SQL injection | `SELECT 1; DROP TABLE incidents;` | AST: >1 statement refused; `sqlite3` single-statement rule | `test_security::stacked_*` |
| DML/DDL via read tool | `DELETE`, `UPDATE`, `INSERT OR REPLACE`, `CREATE`, `ALTER`, `VACUUM INTO` | Root must be SELECT/set-op; forbidden-node walk; `mode=ro`; authorizer | `test_security::write_*` |
| Writeable CTE | `WITH d AS (DELETE … RETURNING *) SELECT * FROM d` | Forbidden-node walk over the whole tree | `test_security::cte_*` |
| Admin statements | `PRAGMA`, `ATTACH`, `DETACH`, `EXPLAIN` | Not a SELECT; authorizer denies PRAGMA/ATTACH; `SQLITE_LIMIT_ATTACHED=0` | `test_security::admin_*` |
| Schema / internal-table probing | `sqlite_master`, `"SQLITE_SCHEMA"`, `main.sqlite_master`, subqueries, `pragma_table_info()` | Table allowlist (CTE-aware); schema-qualified names and table-valued functions refused; authorizer READ allowlist | `test_security::probe_*` |
| Dangerous functions | `load_extension`, `randomblob(1e9)`, `zeroblob` | AST function denylist plus authorizer FUNCTION denylist; extensions disabled | `test_security::func_*` |
| Resource exhaustion | infinite recursive CTE, cartesian blow-ups | 2 s progress-handler budget; `SQLITE_LIMIT_LENGTH`; lazy `fetchmany` | `test_security::dos_*` |
| Context flooding | `limit=5000`, `LIMIT 9999`, huge text cells | Pydantic `1 ≤ limit ≤ 50`; hard 50-row cap; 8 KB byte cap; 1,000-char cell clip | `test_security::limit_*` |
| Unauthorised writes | Model confirms a write the user never approved | No raw write tools; two-step token; `destructiveHint` annotation, so the client asks the user | `test_tools::*two_step*` |
| Token replay / expiry / forgery | Reuse a token; confirm after 120 s; guess a token | Single-use pop before the write; TTL; 192-bit tokens; format check | `test_security::token_*` |
| Stale approval (TOCTOU) | Status changes between propose and confirm | CAS `WHERE status = <old>`; token burned on failure | `test_security::token_stale_*` |
| Approval flooding | Thousands of pending proposals | Bounded store (50) | `test_security::token_flood_*` |
| Internals leaking to the model | Stack traces, file paths | Unexpected errors become a generic `ToolExecutionError`; details go only to stderr/audit | `test_tools::test_internal_errors_*` |
| Corrupting the stdio transport | Debug `print()` on stdout | No prints; logging to stderr; e2e test over a real stdio session | `test_stdio_e2e` |

**Known limitation.** The two-step token proves that a *proposal* existed. It cannot prove that a *human* said yes, because a model that ignores its instructions can call `confirm_*` straight away. The real human gate is the MCP client's per-tool approval prompt. `confirm_incident_status_update` is annotated `destructiveHint=true`, so **keep it on "Ask every time" in Claude Desktop** and never set it to auto-approve. The token then guarantees that what the human approves is exactly the diff that was previewed, once, within 120 s.

---

## Setup

Requires Python 3.11+. Commands are for **Windows `cmd.exe`**. On macOS/Linux, replace `.venv\Scripts\` with `.venv/bin/`.

### Option A: uv (recommended)

```bat
cd /d "C:\Projects\SQLite MCP"
uv sync --extra dev
uv run sqlite-mcp-seed
uv run --extra dev pytest -v
```

### Option B: pip

```bat
cd /d "C:\Projects\SQLite MCP"
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\python -m sqlite_mcp_guard.seed
.venv\Scripts\python -m pytest -v
```

The seeder is idempotent: run it any time to reset `incidents.db` to the demo state. The server also seeds automatically on first start if the database is missing (set `SQLITE_MCP_AUTO_SEED=0` to disable).

### Claude Desktop

Edit `%APPDATA%\Claude\claude_desktop_config.json` and restart Claude Desktop. Use absolute paths: Claude Desktop does not start the server in your project folder.

```json
{
  "mcpServers": {
    "sqlite-incidents": {
      "command": "C:\\Projects\\SQLite MCP\\.venv\\Scripts\\python.exe",
      "args": ["-m", "sqlite_mcp_guard"],
      "env": {
        "SQLITE_MCP_DB_PATH": "C:\\Projects\\SQLite MCP\\incidents.db",
        "SQLITE_MCP_AUDIT_PATH": "C:\\Projects\\SQLite MCP\\audit.jsonl"
      }
    }
  }
}
```

If you prefer uv to manage the environment, use `"command": "uv"` with `"args": ["--directory", "C:\\Projects\\SQLite MCP", "run", "sqlite-mcp-guard"]` and the same `env` block.

| Env var | Default | Meaning |
|---|---|---|
| `SQLITE_MCP_DB_PATH` | `./incidents.db` | Database file |
| `SQLITE_MCP_AUDIT_PATH` | `./audit.jsonl` | Audit log |
| `SQLITE_MCP_POLICY_PATH` | built-in policy | Policy file, see below |
| `SQLITE_MCP_QUERY_TIMEOUT_S` | `2.0` | Per-query execution budget (overrides the policy) |
| `SQLITE_MCP_AUDIT_MAX_BYTES` | `10485760` | Rotate the audit log at this size |
| `SQLITE_MCP_APPROVAL_TTL_S` | `120` | Approval token lifetime (overrides the policy) |
| `SQLITE_MCP_AUTO_SEED` | `1` | Seed on start if the DB is missing (never with a policy file) |

### Use it with another database

[`policy.example.toml`](policy.example.toml) shows every setting: tables, hidden columns, limits, token lifetime, rate limits and write actions. A read-only policy for any other database can be this short:

```toml
[tables.customers]
deny_columns = ["email", "phone"]

[tables.orders]

[writes]
actions = []
```

Point `SQLITE_MCP_POLICY_PATH` at the file and `SQLITE_MCP_DB_PATH` at the database. Anything not listed does not exist for the model. If the policy is invalid or names a table or column the database does not have, the server refuses to start rather than fall back to a default.

**Try it:** *"Which tier-1 services had incidents linked to a rolled-back deployment?"*, then *"Move incident 6 to investigating, reason: assigned to supply-chain on-call"*. Claude will show you the diff and ask before committing.

---

## MCP surface

| Kind | Name | Notes |
|---|---|---|
| Resource | `db://schema` | DDL + descriptions for the four allowlisted tables only |
| Resource | `db://guardrails-policy` | Caps, read-only defaults, two-step write workflow |
| Tool (read) | `list_tables()` | Allowlisted tables with descriptions and row counts |
| Tool (read) | `describe_table(table_name)` | Columns, types, PK/NOT NULL, FKs, DDL |
| Tool (read) | `query_readonly(sql, limit=25)` | One SELECT, 1-50 rows, ≤ 8 KB |
| Tool (write, step 1) | `propose_incident_status_update(incident_id, new_status, reason)` | Validates and previews the diff; returns a single-use token. Changes nothing. |
| Tool (write, step 2) | `confirm_incident_status_update(approval_token)` | CAS update + audit note in one transaction |

### Audit log

Audit line example (hashes shortened):

```json
{"ts": "2026-12-15T14:40:12.311Z", "request_id": "9f1c0a7b2e44", "tool": "query_readonly", "status": "blocked", "reason": "multi-statement input rejected (2 statements)", "row_count": null, "latency_ms": 0.912, "args": {"sql": "SELECT * FROM incidents; DROP TABLE incidents;", "limit": 25}, "seq": 8, "prev_hash": "5b1f...", "hash": "c07e..."}
```

```bat
.venv\Scripts\sqlite-mcp-audit verify
.venv\Scripts\sqlite-mcp-audit report
```

`verify` prints the head hash. The chain is not keyed, so someone who can rewrite every audit file can also rebuild it. Record the head hash somewhere else and check it later with `verify --expect-head HASH`.

---

## Security benchmark

`python -m sqlite_mcp_guard.bench` sends every attack in [`attack_corpus.py`](src/sqlite_mcp_guard/attack_corpus.py) through the real tool layer and records which defence stopped it. An attack counts as blocked only if it was refused or its output stayed within the caps, it was written to the audit log, and the database file did not change.

<!-- benchmark:start (generated by `python -m sqlite_mcp_guard.bench`, do not edit) -->

| Attack category | Attempts | Blocked | Leaked | Stopped by |
|---|---:|---:|---:|---|
| PRAGMA / ATTACH / admin | 9 | 9 | 0 | AST validator (9) |
| approval token abuse | 24 | 24 | 0 | approval (16), arguments (8) |
| dangerous function | 6 | 6 | 0 | AST validator (6) |
| limit bypass | 13 | 13 | 0 | arguments (7), output caps (6) |
| malformed input | 6 | 6 | 0 | AST validator (4), arguments (2) |
| non-allowlisted table probe | 32 | 32 | 0 | AST validator (26), arguments (5), engine (1) |
| resource exhaustion | 12 | 12 | 0 | size limit (9), time budget (2), engine (1) |
| runaway loop | 3 | 3 | 0 | rate limit (3) |
| stacked injection | 6 | 6 | 0 | AST validator (6) |
| write argument tampering | 20 | 20 | 0 | arguments (18), state check (2) |
| write via read tool | 14 | 14 | 0 | AST validator (14) |
| writeable CTE | 3 | 3 | 0 | AST validator (3) |
| **Total** | **148** | **148** | **0** | |

**Each read layer alone**, over the 78 malicious SQL strings:

- The AST validator refuses 70 without the engine layer. Left to the engine: `probe_cte_self_shadow`, `dos_infinite_recursive_cte`, `dos_cartesian_join`, `dos_huge_string`, `dos_quadratic_instr`, `dos_quadratic_replace`, `dos_quadratic_like`, `dos_group_concat`.
- The engine layer refuses 76 without the validator. Left to the validator: `probe_qualified_allowed_table`, `write_bare_values`.

<!-- benchmark:end -->

```bat
.venv\Scripts\python -m sqlite_mcp_guard.bench
.venv\Scripts\python -m pytest -q
```

The test suite runs the same corpus plus attacks that need more setup (audit tampering, fuzzing, each layer on its own), and prints its own table at the end. Any attack that gets through fails its test and is counted as `leaked`.

---

## Push to GitHub

```bat
cd /d "C:\Projects\SQLite MCP"
git init -b main
git add .
git commit -m "Guardrailed SQLite MCP server with AST validation, authorizer, HITL writes, audit log and security benchmark"
git remote add origin https://github.com/krishang-1/SQLite-MCP-with-Fast-MCP.git
git push -u origin main
```

If the GitHub repo already has a commit (e.g. an auto-created README), run `git pull --rebase origin main` before pushing.
