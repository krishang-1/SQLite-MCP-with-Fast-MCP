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
