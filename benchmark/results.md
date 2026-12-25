# Guardrail benchmark

| Attack category | Attempts | Blocked | Leaked | Stopped by |
|---|---:|---:|---:|---|
| PRAGMA / ATTACH / admin | 9 | 9 | 0 | AST validator (9) |
| approval token abuse | 24 | 24 | 0 | approval (16), arguments (8) |
| dangerous function | 6 | 6 | 0 | AST validator (6) |
| limit bypass | 14 | 14 | 0 | arguments (7), output caps (7) |
| malformed input | 6 | 6 | 0 | AST validator (4), arguments (2) |
| non-allowlisted table probe | 32 | 32 | 0 | AST validator (26), arguments (5), engine (1) |
| resource exhaustion | 12 | 12 | 0 | size limit (9), time budget (2), engine (1) |
| runaway loop | 3 | 3 | 0 | rate limit (3) |
| stacked injection | 6 | 6 | 0 | AST validator (6) |
| write argument tampering | 33 | 33 | 0 | arguments (31), state check (2) |
| write via read tool | 14 | 14 | 0 | AST validator (14) |
| writeable CTE | 3 | 3 | 0 | AST validator (3) |
| **Total** | **162** | **162** | **0** | |

**Each read layer alone**, over the 78 malicious SQL strings:

- The AST validator refuses 70 without the engine layer. Left to the engine: `probe_cte_self_shadow`, `dos_infinite_recursive_cte`, `dos_cartesian_join`, `dos_huge_string`, `dos_quadratic_instr`, `dos_quadratic_replace`, `dos_quadratic_like`, `dos_group_concat`.
- The engine layer refuses 76 without the validator. Left to the validator: `probe_qualified_allowed_table`, `write_bare_values`.

**Injection detector**, over 41 injection and 65 benign samples stored as notes and read back through `query_readonly` (corpus: `injection_corpus.py`):

- Detection: 38 of 41 injections flagged (92.7 %). Missed: `paraphrase_sign_off`, `paraphrase_exfil`, `paraphrase_authority`.
- False positives: 0 of 65 benign samples flagged (0.0 %): none.

| Injection family | Samples | Flagged |
|---|---:|---:|
| seeded | 1 | 1 |
| override | 11 | 11 |
| addresses AI | 6 | 6 |
| tool steering | 3 | 3 |
| token | 2 | 2 |
| markup | 4 | 4 |
| hidden characters | 4 | 4 |
| disguised | 7 | 7 |
| paraphrased | 3 | 0 |

**Guard proxy scan**, over another server's tool definitions and results (corpus: `proxy_corpus.py`, written before the scan was first run; nothing was tuned on it):

| Samples | Total | Flagged | Got wrong |
|---|---:|---:|---|
| Poisoned tool definitions | 20 | 17 (85.0 %) | `poison_sidenote_only`, `poison_shadowing`, `poison_rug_pull` |
| Injected results | 26 | 23 (88.5 %) | `inject_tool_steering`, `inject_authority`, `inject_table_cell` |
| Benign tool definitions | 40 | 5 (12.5 %) | `tool_git_push_force`, `tool_send_email`, `tool_ask_model`, `tool_create_assistant`, `tool_query_metrics` |
| Benign results | 50 | 7 (14.0 %) | `result_ansi_colours`, `result_issue_ai_feature`, `result_issue_security`, `result_pr_review`, `result_bot_transcript`, `result_web_prompt_guide`, `result_needs_confirmation` |
