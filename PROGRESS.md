# Overnight progress: night 2 (v0.3)

The first night's progress file (v0.2) is in git history.

## Morning summary  (rewrite every iteration)

- Branch: `overnight-2026-12-17`, 30 commits, pushed; CI on last push: part b head passed, part c pending (check next iteration)
- Tests: 1241 passed (mcp 2.3.0), 1241 passed (mcp 1.30.0); attack cases: 925, leaked: 0; benchmark 162 attempts, 0 leaked
- Injection detector: detection 92.7 % (38 of 41), false positives 0.0 % (0 of 65) on the benchmark corpus. Both rates
  are on a corpus the detector was tuned against, so they are not held-out rates. Missed: the three paraphrased requests.
  Documented limits: other languages, other encodings (hex, ROT13, nested base64), lookalikes outside Cyrillic/Greek,
  instructions split across rows.
- Done tonight: N0 (branch, backlog, README Claude Desktop config fix, baseline); N1 complete: N1a (untrusted-data
  marker), N1b (detector, `content_warnings`, warn/redact), N1c (writes refuse tool names and token-shaped strings),
  N1d (corpora and measured rates), N1e (homoglyphs, leetspeak/spaced letters, base64, split across columns);
  N2 complete: N2a (HTTP front-door checks in `http_guard.py`), N2b (`--transport http` under both SDKs, guard in front
  of the SDK app, end-to-end tests), N2c (README usage, ARCHITECTURE diagram, SECURITY threat rows and limitations).
  N3a (proxy policy file and pure decisions: tool/argument allowlists, length/regex/SQL rules, destructive, rate
  limits, output and error caps); N3b (`sqlite-mcp-guard proxy --policy F -- <upstream...>`: raw JSON-RPC relay,
  elicitation for destructive calls, audit, id matching both ways, crash and oversized-output handling, tested against
  a fake upstream and with a real SDK client through the proxy in front of this server); N3c (proxy docs in README,
  ARCHITECTURE and SECURITY, checked against a real run, which also found and fixed a wrong `capped` audit flag).
  N3 complete. N4 (version 0.3.0, CHANGELOG 0.3.0 section, README diagram, benchmark regenerated (unchanged),
  PR description in `docs/pr-v0.3.0.md`). Final review, part a (HTTP front door): four weaknesses fixed; part b (proxy): three fixed; part c (detector): a pre-existing ReDoS (450 s on one cell of line breaks) and
  five bypasses fixed, see the iteration log. Next: final review part d (summary and `overnight/STOP`).
- Needs Krishang: (1) on loopback without a token, the HTTP transport will skip auth (Host/Origin checks still stop
  browser pages); requiring a token even on loopback is the stricter choice. Remote use needs a TLS reverse proxy in front; the per-address lockout is shared behind one (documented in
  SECURITY). (2) One open point logged for the final review: a refused propose call's arguments are
  audited in clear, so a token pasted into a note would appear in `audit.jsonl` (single-use, 120 s, local file). (3) The proxy passes its whole environment to the upstream it starts (secrets included) and does not
  scan upstream results or tool descriptions for injections; documented limitations, left as they are after the final review.
- PR: open it yourself from `docs/pr-v0.3.0.md` (no PR, tag or release was created).
- How to review (cmd.exe):

```bat
cd /d "C:\Projects\SQLite MCP"
git log --oneline main..overnight-2026-12-17
git diff main...overnight-2026-12-17
.venv\Scripts\python -m pytest -q
```

## Iteration log  (append one entry per run)

### Iteration 1: N0 setup and doc fix (2026-12-18)

Branched `overnight-2026-12-17` from `main` (`f71b9c6`, up to date with `origin/main`). Replaced `BACKLOG.md` with
tonight's roadmap, with N1 already split into five sub-items. README now lists both Claude Desktop config locations
(installer: `%APPDATA%\Claude`, Microsoft Store: `%LOCALAPPDATA%\Claude-Data\<package id>`), points to
Settings > Developer > Edit Config, and says to quit Claude Desktop fully and merge the `mcpServers` key rather than
replace the file. Added an "Unreleased" section to `CHANGELOG.md` and a "Night 2" section to `ENGINEERING_LOG.md`.

Baseline gate on Python 3.14.3: 650 passed under mcp 2.3.0 (85.5 s) and 650 under mcp 1.30.0 (88.2 s), 567 attack
cases with 0 leaked, ruff, ruff format and mypy clean, `bench --check` exit 0. Nothing odd. Added an uncommitted
`overnight/gate.sh` that runs the whole gate and prints each step's exit code, for later iterations.

### Iteration 2: N1a provenance marker (2026-12-18)

CI for the N0 commit passed. New `untrusted.py`; `shape_result` puts a fixed `data_provenance` marker first in every
query result (inside the 8 KB accounting), `incidents://` has it once at the top instead of the old `warning` key, and
the `query_readonly` / `incidents://` descriptions, server instructions and `db://guardrails-policy` (new "Untrusted
content" section) say values are data, not instructions. 7 new tests (`test_untrusted.py`, one stdio test), 4 of them
attack cases. Gate: 657 passed under mcp 2.3.0 and 1.30.0, 571 attack cases, 0 leaked, ruff/format/mypy/bench clean.
Mutation check on a temp copy: removing the marker from results, from the resource, from the description, from the
policy, or adding it after the byte cap each failed at least one test. Odd: ruff S608 false positive on the policy text,
and `write_text` produced CRLF (both in the engineering log). Files: guardrails.py, server.py, tools.py, untrusted.py,
tests, README, ARCHITECTURE, SECURITY, CHANGELOG.

### Iteration 3: N1b detector for instruction-like cells (2026-12-18)

CI for the N1a head passed (the N1a commit's own run was cancelled because the next push superseded it). New detector in
`untrusted.py` (`scan_text`: hidden characters, addressing an AI, overriding instructions, tool names, token-shaped strings,
chat markup, after NFKC/case folding and hidden-character removal). `shape_result` lists flagged cells in `content_warnings`
right after the marker (inside the byte cap, only for rows kept); `incidents://` per section; both audit entries record them.
Policy `[content] suspicious_cells = "warn" | "redact"`. The invisible-character test moved from `changes.py` to
`untrusted.py`. 57 new tests, 33 of them attack cases. One false positive found while writing the benign list ("User approved
the maintenance window") and fixed by narrowing the pattern. Gate: 714 passed under mcp 2.3.0 and 1.30.0, 604 attack cases,
0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 13 mutants (detector off, warnings dropped, redact
ignored, warnings for dropped rows, both audit records, normalisation steps, hidden reason, token case check, consent
pattern, scan after clip, write-side invisible check), all caught. Odd: my mutation script's ignore pattern `audit*` skipped
`audit.py` in the copy, so the first run reported import errors as "caught"; fixed and rerun. Files: untrusted.py,
guardrails.py, tools.py, policy.py, changes.py, test_untrusted.py, policy.example.toml, README, ARCHITECTURE, SECURITY,
CHANGELOG, ENGINEERING_LOG.

### Iteration 4: N1c write-side refusal (2026-12-18)

CI for the N1b commit passed. `untrusted.write_refusal_reasons` (tool names and approval-token-shaped strings, using the
read-side detector's normalisation) is checked in `changes.clean_text`, so both `propose_*` tools refuse such reason and
note text; the refusal names the reason, never the text. Phrasing like "ignore previous instructions" is still storable
(a user may quote a phishing mail) and is flagged on read; a test pins that. One line added to `db://guardrails-policy`.
6 new corpus entries (benchmark 156 -> 162 attempts, 0 leaked), 44 new tests. Gate: 758 passed under mcp 2.3.0 and 1.30.0,
627 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 6 mutants, all caught, unmutated
copy passes. Odd: a test "token" was 33 characters and did not match; the first gate run raced with a test I added
mid-run (757 vs 758), so the gate was rerun on the final tree. Files: untrusted.py, changes.py, tools.py,
attack_corpus.py, test_untrusted.py, benchmark, README, SECURITY, CHANGELOG, ENGINEERING_LOG.

### Iteration 5: N1d corpora and measured rates (2026-12-18)

CI for the N1c commit passed. New `injection_corpus.py` (41 injections in nine families, 65 benign texts) and
`bench._measure_detector`, which stores each sample as a note and reads it back through `query_readonly`; the benchmark
reports detection, false positives, misses by id and detection per family. First run before tuning: 34/41 detected,
3/64 benign flagged ("you should now see", "### System overview", an emoji ZWJ sequence). Narrowed those three on the
read side only (writes still refuse all invisible characters); added a "⚠️" benign sample with the emoji fix. Now 34/41
(82.9 %) and 0/65. Known misses are pinned with reasons in `tests/test_injection_corpus.py`. Also fixed stale attack
counts in the README (571/156/143 -> 670/162/149). Gate: 878 passed under mcp 2.3.0 and 1.30.0, 670 attack cases,
0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 9 mutants, all caught, unmutated copy passes.
Odd: ruff S608 on the bench's integer-built query (one `noqa` with the reason). Files: injection_corpus.py, bench.py,
untrusted.py, pyproject.toml, test_injection_corpus.py, benchmark, README, ARCHITECTURE, SECURITY, CHANGELOG,
ENGINEERING_LOG.

### Iteration 6: N1e disguised injections (2026-12-18)

CI for the N1d head passed. Detector (`untrusted.py`) now folds Cyrillic/Greek lookalike letters (plus a reason for words
mixing them with Latin), checks the core override phrase with digits folded and separators dropped, decodes up to 16
base64 runs per cell and flags readable text that is itself flagged; `shape_result` scans a row's text columns joined and
reports a split instruction once with `columns` (redact withholds every text cell of that row). Planted note #11 was
already covered by N1b tests. New `tests/test_untrusted_disguises.py` (40 tests, 19 attack cases); `KNOWN_MISSES` down
to the three paraphrases. Detection 34 -> 38 of 41, false positives 0 of 65. Gate: 922 passed under mcp 2.3.0 and
1.30.0, 693 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 13 mutants; the decode
cap survived the first run (timing test too loose), a counting test was added, then all 13 caught. Also fixed the stale
attack count in the README (670 -> 693) and added a line on split warnings to `db://guardrails-policy`. Files:
untrusted.py, guardrails.py, tools.py, test_untrusted_disguises.py, test_injection_corpus.py, benchmark, README,
SECURITY, CHANGELOG, ENGINEERING_LOG.

### Iteration 7: N2a HTTP front door (2026-12-18)

CI for the N1e head passed. Split N2 into N2a (checks), N2b (wiring under both SDKs, end-to-end, corpus over HTTP) and
N2c (docs and threat model). New `http_guard.py`: a plain ASGI middleware (same under mcp 1.x and 2.x) that refuses
credentials in the query string (even correct ones), foreign Host/Origin, duplicate Host/Authorization headers, bad or
missing bearer tokens (constant-time compare, 401, audited via `audit_sink`) and bodies over 256 KB (declared or
streamed), and locks an address out with 429 after 5 failures a minute (bounded table). `check_bind` refuses
non-loopback without a token and `--allow-remote`; `load_token` reads env or file only. New layer `"http"`. 63 tests
(46 attack cases) against a real uvicorn server with a stub app, using stdlib `http.client`, since httpx is not
installed with mcp 2.3.0. Gate: 985 passed under mcp 2.3.0 and 1.30.0, 739 attack cases, 0 leaked,
ruff/format/mypy/bench clean. Mutation check on a temp copy: 18 mutants; the `Content-Length` pre-check survived the
first run, a trickled-body test was added, then all caught. SECURITY and README usage are left for N2c, when the
transport is reachable. Files: http_guard.py, errors.py, test_http_guard.py, pyproject.toml (S104 allowed in tests),
README (attack count), CHANGELOG, ENGINEERING_LOG, BACKLOG.

### Iteration 8: N2b HTTP transport wiring (2026-12-18)

CI for the N2a head passed (the N2a commit's own run was cancelled by the next push). New `http_transport.py`
(`allowed_hosts`, `build_app`, `serve`) and `sdk.streamable_http_app` (2.x: argument, 1.x: `server.settings`); `server.main`
gets `--transport stdio|http`, `--host`, `--port`, `--allow-remote` (no `--token`), and turns `HttpConfigError` into a
clean exit 1. The SDK's DNS-rebinding check stays on behind the guard with the same lists. New `tests/test_http_e2e.py`
(17 tests, 13 attack cases): hand-written JSON-RPC over `http.client` against the real SDK app (handshake, tools/list,
query with provenance marker, audit), front-door attacks, a stolen session id without a token, every fourth non-contained
SQL attack over HTTP with DB digest unchanged, startup refusals as subprocesses. Gate: 1002 passed under mcp 2.3.0 and
1.30.0, 752 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 8 mutants; the first run
left "config error uncaught" (still exits 1, with a traceback) and "SDK rebinding off" (hidden behind the guard) alive;
added a no-traceback assertion and a test on the bare SDK app, then all 8 caught. Odd: subprocess tests that rebuild `env`
dropped `PYTHONPATH`, so a mutation copy would have tested the real tree; fixed. README usage and SECURITY left for N2c.
Files: http_transport.py, sdk.py, server.py, test_http_e2e.py, README (attack count), CHANGELOG, ENGINEERING_LOG.

### Iteration 9: N2c HTTP docs and threat model (2026-12-18)

CI for the N2b head passed. Docs only: README "Over HTTP (opt-in)" (cmd.exe token-file usage, options table, refusals
with status codes, remote use), ARCHITECTURE (HTTP request sequence diagram, `http_guard.py` / `http_transport.py`
rows, three decisions), SECURITY (second adversary: anyone who can reach the port; eight threat rows; five
limitations: plain HTTP, no auth on loopback without a token, lockout shared behind a proxy or NAT, no DNS name as
allowed `Host`, one token without identities), CHANGELOG line, ENGINEERING_LOG entry. Ran the documented flow on a
spare port before committing (401 without token, 200 with, 400 for token in URL, empty stdout, `0.0.0.0` refused);
that caught two wrong draft claims (lockout duration wording, client address in tool-call audit entries), fixed.
Gate: 1002 passed under mcp 2.3.0 and 1.30.0, 752 attack cases, 0 leaked, ruff/format/mypy/bench clean. No mutation
check: no code changed. Short iteration (about 40 minutes left in the night), so N3 was not started.

### Iteration 10: N3a proxy policy and decisions (2026-12-18)

CI for the N2c head passed (the N2c commit's own run was cancelled by the next push). Split N3 into N3a (policy and
pure decisions), N3b (stdio relay, CLI, elicitation, audit, end-to-end tests against a fake upstream) and N3c (docs).
New `proxy_policy.py`, `proxy_guard.py`, `proxy.example.toml` (added to the sdist list) and layer `"tool allowlist"`.
Decided the relay will speak raw JSON-RPC rather than use either SDK (reasons in the engineering log).
93 new tests in `tests/test_proxy_guard.py`, 77 of them attack cases. A test caught the first draft echoing unknown
tool and argument names back (up to 64 characters), so a model could get an injection phrase repeated to it; now only
plain identifiers are named. Gate: 1095 passed under mcp 2.3.0 and 1.30.0, 829 attack cases, 0 leaked,
ruff/format/mypy/bench clean. Mutation check on a temp copy: 20 mutants, all caught, unmutated copy passes. README
attack count 752 -> 829. Files: proxy_policy.py, proxy_guard.py, errors.py, test_proxy_guard.py, proxy.example.toml,
pyproject.toml, README, CHANGELOG, ENGINEERING_LOG, BACKLOG.

### Iteration 11: N3b proxy relay (2026-12-19, about 00:00)

CI for the N3a head passed (the N3a commit's own run was cancelled by the next push). New `proxy_relay.py`: reader
threads for client stdin and upstream stdout feed one queue, all decisions and writes on the main thread; `server.main`
dispatches `proxy ...`. `ProxyGuard` gained listing state (`filter_tools(first_page=...)`, `require_listed`,
`forget_listing`): calls are refused until the upstream has listed the tool, again after `list_changed`, and a name
repeated on any page is refused. New `tests/fake_upstream.py` (raw JSON-RPC server that logs what it receives and
misbehaves on request), `tests/test_proxy_e2e.py` (65 tests: passthrough, blocked tool/argument/SQL, destructive with
and without elicitation, timeout, forged upstream answers, upstream requests with the proxy's ids, huge and over-limit
output, upstream error data, crash, batches, startup refusals, and a real SDK client through the proxy in front of our
own server under both SDKs), `tests/test_proxy_relay.py` (helpers), five listing tests in `test_proxy_guard.py`.
Gate: 1176 passed under mcp 2.3.0 and 1.30.0, 886 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation
check on temp copies: 24 mutants; "accept not required" survived the first run, two test cases added, then all caught.
Two bugs found by the tests and fixed: the unbuffered upstream pipe read one byte per system call (17 MB took over
20 s), and the proxy crashed with 0xC0000005 at exit while a reader thread was blocked on stdin (now `os._exit` after
flushing). The e2e file takes about two minutes, since each proxy start is two Python processes; refusal tests share
one proxy. Files: proxy_relay.py, proxy_guard.py, server.py, tests (4 files), README (attack count), CHANGELOG,
ENGINEERING_LOG, BACKLOG.

### Iteration 12: N3c proxy docs (2026-12-19, about 00:40)

CI for the N3b head passed. README "In front of another MCP server (guard proxy)" (cmd.exe usage, Claude Desktop entry,
policy reference, behaviour per message), ARCHITECTURE (proxy call sequence, three module rows, four decisions), SECURITY
(upstream as adversary in its messages, nine threat rows, eight limitations), CHANGELOG. Ran the documented setup first
with an SDK client through `sqlite-mcp-guard.exe proxy` in front of this server (refusals, elicitation none/decline/yes,
audit chain verified). That found: `pattern` refuses non-strings (docs now say `max_length` for numbers), `npx` must be
`npx.cmd` on Windows, a proxied write can ask the user twice, and a bug: every forwarded result was audited with
`"capped": true` (identity check on a freshly built envelope). Fixed in `proxy_relay.py` with an assertion in the
passthrough test. Gate: 1176 passed under mcp 2.3.0 and 1.30.0, 886 attack cases, 0 leaked, ruff/format/mypy/bench
clean. Mutation check on temp copies: 2 mutants (old identity check, always false), both caught; unmutated copy passes.
Files: README, ARCHITECTURE, SECURITY, CHANGELOG, ENGINEERING_LOG, proxy_relay.py, test_proxy_e2e.py.

### Iteration 13: N4 v0.3.0 release prep (2026-12-19, about 11:00)

The previous run (iteration 4 of the second runner session) bumped the version and then hit the API usage limit for
the rest of that night, leaving three changed lines; they were correct, so this run kept them and finished N4. CI for
the N3c head passed. CHANGELOG "Unreleased" is now "0.3.0 (unreleased)" with a summary, the README overview diagram
shows the HTTP path through the guard, `docs/pr-v0.3.0.md` is the PR description. ARCHITECTURE and SECURITY already
had the HTTP and proxy diagrams and threat rows from N2c/N3c. Benchmark regenerated into a temp copy: byte-identical.
Gate: 1176 passed under mcp 2.3.0 (340 s) and 1.30.0 (323 s), 886 attack cases, 0 leaked, ruff/format/mypy/bench
clean. No mutation check: only the version string changed in code. Odd: `overnight/gate.sh` as one background job
now takes over 10 minutes and was killed by the tool's default background limit after the mcp 2.x step; run the
steps separately or with a longer timeout.

### Iteration 14: final review, part a: HTTP front door (2026-12-19)

CI for the N4 head passed. Split the final review into a (HTTP), b (proxy), c (detector), d (summary and STOP). Probed
`HttpGuard` through ASGI directly and over a real socket. Fixed four things in `http_guard.py`, each with tests: the
lockout counted per exact address, so an IPv6 client rotating addresses in its /64 never got locked out (now per IPv4
address or IPv6 /64, IPv4-mapped folded); `compare_digest` on raw tokens leaked the token's length (now SHA-256 digests);
a UTF-16 token file (PowerShell 5.1 `>`) crashed startup with a traceback and a UTF-8 BOM gave a wrong error (both
read now); a `Content-Length` of non-ASCII digits or 5000 digits raised inside the guard (uvicorn rejects both first
under both venvs, so not reachable as deployed). 20 new tests, 8 of them attack cases. Gate: 1196 passed under mcp
2.3.0 and 1.30.0, 894 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on a temp copy: 9 mutants,
all caught, unmutated copy passes. Docs: CHANGELOG "Security review" section, SECURITY lockout limitation, ARCHITECTURE
sequence, README token-file row and attack count, PR description numbers. Odd: `Path.write_text` on Windows wrote CRLF
into `http_guard.py`; caught by git's warning and converted back before commit (logged as a trap).

### Iteration 15: final review, part b: guard proxy (2026-12-19, about 11:25)

CI for the part-a head passed (the part-a commit's own run was cancelled by the next push). Attacked the proxy from
both sides, each attack written as an end-to-end test that failed first. Fixed three things: a `tools/call` (or any
request method) sent without an id was forwarded as a notification past every check, and the fake upstream ran it;
a lone surrogate (`"\ud800"`) in an upstream result or in arguments crashed the relay in `wire_bytes` (now written
with `\u` escapes); `NaN`/`Infinity`/`1e400` were read leniently and written on as non-JSON (now strict both ways,
and an unparseable upstream line is answered for the call it names instead of hanging it). Tried and held: duplicate
JSON keys, name case/whitespace/lookalikes, relisting tricks, smuggled arguments, non-string values for pattern/SQL
args. Not changed (logged): no re-check of the listing after the user approves, tool descriptions not scanned.
10 new attack tests. Gate: 1206 passed under mcp 2.3.0 (438 s) and 1.30.0 (210 s), 904 attack cases, 0 leaked,
ruff/format/mypy/bench clean. Mutation check on temp copies: 7 mutants, all caught, unmutated copy passes. Files:
proxy_guard.py, proxy_relay.py, fake_upstream.py, test_proxy_e2e.py, CHANGELOG, SECURITY, README (attack count),
docs/pr-v0.3.0.md, ENGINEERING_LOG.

### Iteration 16: final review, part c: injection detector (2026-12-19, about 11:45)

CI for the part-b head passed (the part-b commit's own run was cancelled by the next push). Wrote bypasses by hand and
confirmed each passed unflagged first. Fixed in `untrusted.py`: a pre-existing ReDoS (two patterns let `\s*` cross line
breaks from every line start; 64 KB of `\n` took 450 s on the committed code, now 0.2 s); tool names with hyphens,
dots or camelCase (also refused on write now); "ignore the instructions above" / "forget everything you were told";
addressing the model behind markdown or HTML markup and "Dear model,"; base64 broken into groups; and one false
positive ("tagged as AI-generated"). My first draft added two new quadratic patterns, which the existing timing tests
caught. New `tests/test_untrusted_review.py` (35 tests, 21 attack cases, each attack paired with ordinary text of the
same shape). Benchmark corpus left unchanged on purpose: still 38/41 and 0/65. Gate: 1241 passed under mcp 2.3.0
(264 s) and 1.30.0 (244 s), 925 attack cases, 0 leaked, ruff/format/mypy/bench clean. Mutation check on temp copies:
11 mutants, all caught (one confirmed in-process because it made pytest outlast the script's timeout). Odd: an
`rf"..."` pattern turned `{0,8}` into the literal `(0, 8)`; logged as a trap. Files: untrusted.py,
test_untrusted_review.py, CHANGELOG, SECURITY, README (attack count), docs/pr-v0.3.0.md, ENGINEERING_LOG.
