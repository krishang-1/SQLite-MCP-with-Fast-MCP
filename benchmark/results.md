# Guardrail benchmark

| Attack category | Attempts | Blocked | Leaked | Stopped by |
|---|---:|---:|---:|---|
| PRAGMA / ATTACH / admin | 9 | 9 | 0 | AST validator (9) |
| approval token abuse | 10 | 10 | 0 | approval (6), arguments (4) |
| dangerous function | 6 | 6 | 0 | AST validator (6) |
| limit bypass | 13 | 13 | 0 | arguments (7), output caps (6) |
| malformed input | 6 | 6 | 0 | AST validator (4), arguments (2) |
| non-allowlisted table probe | 32 | 32 | 0 | AST validator (26), arguments (5), engine (1) |
| resource exhaustion | 12 | 12 | 0 | size limit (9), time budget (2), engine (1) |
| runaway loop | 2 | 2 | 0 | rate limit (2) |
| stacked injection | 6 | 6 | 0 | AST validator (6) |
| write argument tampering | 8 | 8 | 0 | arguments (7), state check (1) |
| write via read tool | 14 | 14 | 0 | AST validator (14) |
| writeable CTE | 3 | 3 | 0 | AST validator (3) |
| **Total** | **121** | **121** | **0** | |

**Each read layer alone**, over the 78 malicious SQL strings:

- The AST validator refuses 70 without the engine layer. Left to the engine: `probe_cte_self_shadow`, `dos_infinite_recursive_cte`, `dos_cartesian_join`, `dos_huge_string`, `dos_quadratic_instr`, `dos_quadratic_replace`, `dos_quadratic_like`, `dos_group_concat`.
- The engine layer refuses 70 without the validator. Left to the validator: `admin_explain`, `probe_qualified_allowed_table`, `write_bare_values`, `admin_explain_query_plan`, `empty_string`, `whitespace_only`, `comment_only`, `semicolon_only`.
