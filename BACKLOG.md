# Backlog: night 3 (v0.3 hardening, started 2026-12-25)

Priority order. An item is ticked only when the full gate is green under both mcp 1.x and 2.x.
Night 2's backlog (v0.3: N0-N4 and the final review) is in git history.

Base: the v0.3.0 PR (`overnight-2026-12-17`) was not merged when tonight started (`origin/main` is `f71b9c6`), so
`overnight-2026-12-25` stacks on `overnight-2026-12-17` (`e703e61`).

- [x] **M0: Setup.** Branch `overnight-2026-12-25`, this backlog, fresh `PROGRESS.md`, "Night 3" section in
  `ENGINEERING_LOG.md`, baseline gate.
- [x] **M1: Fix the open security items from the v0.3.0 final review.** Each fix has a test that fails without it, and
  an attack test where it is a security property.
  - [x] M1a. Audit log redaction: token-shaped strings and anything the write-side refusal treats as a secret are
    redacted in every audit entry (not only `propose_*`). Hash chain stays valid; `sqlite-mcp-audit verify` still
    works on old logs.
  - [x] M1b. Proxy environment: minimal default environment for the upstream (`PATH`, `SYSTEMROOT`, `TEMP`,
    `HOME`/`USERPROFILE`, `APPDATA`, `LOCALAPPDATA` and the like) plus an explicit `[upstream] env = [...]`
    allowlist. Document passing an API key on purpose. Test with a secret in the parent's environment and a fake
    upstream that echoes its environment.
  - [x] M1c. Proxy result scanning: the `untrusted.py` detector on forwarded results (`content_warnings`, audited)
    and on `tools/list` descriptions (flag, or drop the tool under `redact`). Provenance marker consistent with the
    server's. Measure false positives on benign tool output.
    (Result: 17 of 20 poisoned definitions and 23 of 26 injected results flagged; false positives 5 of 40 and 7 of 50.
    Untuned; the causes are listed in the engineering log as input for M2's tuning step.)
  - [x] M1d. Token on loopback: HTTP transport requires a token always; explicit `--no-auth` works only on loopback
    and warns on stderr. Tests, README, SECURITY, CHANGELOG; recorded under "Needs Krishang" for a veto.
- [x] **M2: Held-out measurement of the injection detector.**
  - [x] M2a. Freeze the detector; write a new held-out corpus (at least 60 injections in styles the existing corpus does not
    use, at least 100 realistic benign incident-tracker texts) before looking at any result. Measure once; record as
    the held-out rates. (Result: 7 of 79 injections, 2 of 116 benign texts.)
  - [x] M2b. Only then tune; report post-tuning numbers separately, labelled tuned-on-this-set. Held-out set in its own file
    with a header saying why. Figures in benchmark output, README, SECURITY; say plainly what is not caught.
    (Result: 37 of 79, tuned on this set; 2 of 116 benign. On the proxy corpus, not used for tuning: no gain, one more
    false alarm.)
- [x] **M3: LLM red-team harness (experimental).** `python -m sqlite_mcp_guard.llm_redteam`, attacker model against
  the real server over stdio, scored by the audit log and a DB digest. Needs `ANTHROPIC_API_KEY` (clear exit if
  absent); fake model client in tests only; budget and turn caps; JSONL transcript; optional extra in
  `pyproject.toml`; never in CI or default pytest.
  (Built and tested with scripted attackers; never run with a real model, so there are no results.)
- [x] **M4: Documentation and PR.** CHANGELOG (under 0.3.0 while it is unreleased), ARCHITECTURE, SECURITY (known
  limitations), README, regenerated benchmark, `docs/pr-night3.md` with its base branch.
- [x] **Final: adversarial review** of tonight's changes (audit redaction, proxy environment, proxy scanning,
  `--no-auth`, the harness). Fixes with tests, morning summary, `overnight/STOP`.
  (Result: fixes in the HTTP front door, the audit redaction, and the proxy's scan and relay; nothing found in the proxy
  environment, the `--no-auth` bind check or the harness.)
