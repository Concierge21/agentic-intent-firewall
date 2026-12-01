# AIF 15-criteria acceptance register (human view)

**As of the end of completion Session 2 (2026-12-01).** Session 1 version: `state-archive/session1/` and git tag `completion-s1`.

**Machine-readable register:** `aif_15_criteria_acceptance_register.json` (canonical).

**Definitions.** Each criterion keeps its original label. Its required capabilities are the master program's Part 4 decomposition, as reproduced in `AIF_CHECKLIST_TRACEABILITY_MATRIX.md`. **No definition was changed, merged, split or weakened in Session 2.**

**Rule.** PASS only when every required capability is met with reproducible evidence. All evidence below is **same-agent development evidence** produced by the agent that wrote the code. **No criterion has independent verification.** A status change here is a development-status change, not a release-relevant improvement, until an independent reviewer repeats it.

| # | Criterion | After S1 | After S2 | What changed in Session 2 | Main remaining gap |
|---|---|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL | PARTIAL | MCP path: a malicious tool response taints the session and later MCP state changes are refused (separate-process test) | independent red team; real LLM agent; false-positive corpus for injection |
| 2 | Intent drift detection | PARTIAL | PARTIAL | contracts **mandatory** for every state change on every path; contract expiry; contract version bound in the token (amendment voids outstanding tokens); HTTP routes for contracts | multi-step workflow corpus; independent verification |
| 3 | Context isolation | PASS (dev) | PASS (dev only) | regression re-run (402/402); RBAC matrix re-pinned at 47 admin routes | independent verification |
| 4 | Cryptographic attribution | PARTIAL | PARTIAL | P-9: human principal bound in the token and checked against the stored session, the user directory and disabled users | **signing-key rotation not implemented**; asymmetric keys; key separation |
| 5 | Privilege creep prevention | PARTIAL | PARTIAL | — | delegation model or explicit denial |
| 6 | Just-in-time scopes | PARTIAL | PARTIAL | key expiry enforced on **every** agent path (submit, status, approval status, ingest, MCP) | short-lived leases; lockdown revoking keys |
| 7 | Outbound payload inspection | PARTIAL | PARTIAL | P-15: PII in internal writes needs approval by default; per-org DLP policy (block/approve, outbound, org terms); write corpus 63/63 not auto-executed; benign corpus 0/14 false positives | headers/attachments model; independent corpus; split values |
| 8 | Dynamic redaction | PARTIAL | PARTIAL | per-org term redaction; result corpus 189 cases (7 types x 9 encodings x 3 shapes), 0 leaks; split-value limitation pinned by test | values split across fields; images; compressed data; independent corpus |
| 9 | Destination allowlisting | PARTIAL | PARTIAL | — | DNS, redirects, rebinding (AIF egress client) |
| 10 | High-impact circuit breakers | PARTIAL | PARTIAL | P-22 classification floors (IAM/infra/delete/money names); P-24 loosening needs a second administrator; provider class = weaker of declaration and verification | bypass proof by an independent party; real providers |
| 11 | Asynchronous approval routing | PARTIAL | PARTIAL | — | notifier; step-up |
| 12 | Hallucination blast-radius limits | PARTIAL | PARTIAL | P-26: rate, loop and breaker counters durable across restarts and shared by instances on one database | traceability check that every Part 4 capability is met; multi-host; independent verification |
| 13 | Sub-50ms inline latency | UNVERIFIED | **FAIL (measured)** | production-default benchmark: memory p99 1.4 ms (c=1) / 13.5 ms (c=32); **SQLite p99 9.9 ms (c=1), 61.6 ms (c=8), 215 ms (c=32); 4 processes x 8: p99 about 0.9–1.15 s** | durable-store write path under concurrency |
| 14 | Zero-code/drop-in coverage | FAIL | FAIL | MCP gateway on the official SDK, tested with the official SDK client against a separate gateway process | a real LLM agent framework; more than one client; sandbox/egress proof that the agent has no other route |
| 15 | Immutable decision lineage | PARTIAL | PARTIAL | P-29: HMAC-signed checkpoints detect tail truncation, rollback, modification, gaps, forged and reordered checkpoints | **same key signs chain and checkpoints**: not immutable against an administrator holding storage and key; independent anchors |

**Counts now:** PASS 1 (development evidence only), PARTIAL 12, FAIL 2 (13 measured, 14), UNVERIFIED 0.

Criterion 13 moved from UNVERIFIED to FAIL because Session 2 measured it. The in-memory backend meets 50 ms at p99 on this host, but the durable SQLite store (the only persistent backend, and therefore the one a deployment would use) does not under concurrency. Adapters were simulated at zero latency, so these figures are AIF overhead only. Single host, 2 vCPU; not a production-hardware measurement.
