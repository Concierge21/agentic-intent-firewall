# The 15 acceptance criteria

An index, not a new version. The binding text and evidence are in these files, unchanged since Session 3 (2026-12-05):

| File | SHA-256 |
|---|---|
| `completion/AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md` | `63072a1fcbdee9f708c0fd719dab6b28b73939d891df4e2dd58b3b3e039b183e` |
| `completion/AIF_CHECKLIST_TRACEABILITY_MATRIX.md` (every required capability) | `b674784a93790ab0a29f695580c8651587cf049cc0be29df758a099d572db526` |

If a hash differs, stop: the criteria were changed.

**PASS here means development evidence made by the same agent that wrote the code. Independently accepted: 0 of 15. Production: NO-GO.**

| # | Criterion | Status | What is missing |
|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL (lowered 2026-12-23) | hostile text read in one session can be obeyed in another session of the same agent (P3); arguments of reads are not covered (D4). `audit/2026-12-23/REPORT.md` |
| 2 | Intent drift detection | PARTIAL (lowered 2026-12-23) | a contract that states its limit only in words is accepted and enforces nothing (I6); multi-step corpus is small. `audit/2026-12-23/REPORT.md` |
| 3 | Context isolation | PASS (development) | — |
| 4 | Cryptographic attribution | PARTIAL | secure key management: keys on the AIF host (EB-8); approval and admin-token keys still derive from the non-rotatable root key |
| 5 | Privilege creep prevention | PASS (development) | a stolen agent key is indistinguishable from its owner (bearer credential) |
| 6 | Just-in-time scopes | PARTIAL | no short-lived agent credentials or leases (keys live 90 days) |
| 7 | Outbound payload inspection | PARTIAL | headers/attachments are not tool concepts; measured split false negatives (reordered, interleaved, >4 fragments, integers, escaped) |
| 8 | Dynamic redaction | PARTIAL | built-in pattern types not per-org configurable; split false negatives as above |
| 9 | Destination allowlisting | PARTIAL | connectors from the connector file reach only their configured address (Linux: enforced by the system); adapters built into a program are only guarded inside the process; storage destinations/buckets missing |
| 10 | High-impact circuit breakers | PARTIAL | IAM/infrastructure recognised only by name heuristics; no real providers |
| 11 | Asynchronous approval routing | PARTIAL | no step-up/re-authentication; no resume API for approvals after session expiry |
| 12 | Hallucination blast-radius limits | PARTIAL | limits not configurable per tool or per risk class; external costs documented only |
| 13 | Sub-50ms inline latency | FAIL (measured) | 4 processes x 8 on SQLite: p99 73-105 ms; single-writer or server DB needed; target hardware (EB-9) |
| 14 | Zero-code/drop-in coverage | FAIL | one framework, one small model, two clients, one host; no orchestrator-level isolation; drop-in coverage not demonstrated |
| 15 | Immutable decision lineage | PARTIAL | witness exercised on the same host: no independent authority, host or storage (EB-7); no encryption at rest |

PASS 2 (3, 5), PARTIAL 11, FAIL 2 since the audit of 2026-12-23, which lowered 1 and 2 after demonstrated bypasses. Before that PASS 4, PARTIAL 9, FAIL 2: the platform, host runtime, migration and December 2026 completion work changed no status.

Finished but **waiting for the owner's approval**, so not counted above: password check for approvals (11), agent leases (6), one engine owner (13). Even when approved, 6 and 11 stay PARTIAL and 13 stays FAIL.

A status goes up only when every capability in the matrix has reproducible evidence of the class the criterion needs, a negative test and a sabotage test. Independent acceptance is recorded by the reviewer, never by the author.
