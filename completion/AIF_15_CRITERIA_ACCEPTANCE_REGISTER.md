# AIF 15-criteria acceptance register (human view)

**Machine-readable register:** `aif_15_criteria_acceptance_register.json` (canonical).

**Definitions.** Each criterion keeps its original label. Its required capabilities are the master program's Part 4 decomposition, as reproduced in `AIF_CHECKLIST_TRACEABILITY_MATRIX.md`. **No definition was changed, merged or split.**

**Rule.** PASS only when every required capability is met with reproducible evidence. All evidence below is **same-agent development evidence**. **No criterion has independent verification.**

| # | Criterion | Stage 1 | After Session 1 | What changed in Session 1 | Main remaining gap |
|---|---|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL | PARTIAL | untrusted-by-default output; taint gates every state change; normalization, decoding and 6 languages | independent red team; false-positive corpus; mutation tests |
| 2 | Intent drift detection | FAIL | **PARTIAL** | owner intent contracts; per-action and cumulative checks in the transaction; audited, versioned amendments | contracts optional; HTTP route; multi-step corpus |
| 3 | Context isolation | PASS | PASS (development evidence only) | regression re-run | independent verification |
| 4 | Cryptographic attribution | PARTIAL | PARTIAL | stored-record binding (P-8) | human principal; asymmetric keys; rotation |
| 5 | Privilege creep prevention | PARTIAL | PARTIAL | — | delegation model or explicit denial |
| 6 | Just-in-time scopes | PARTIAL | PARTIAL | key lifetime (P-12) | HTTP path; leases |
| 7 | Outbound payload inspection | PARTIAL | PARTIAL | secrets blocked in all writes; encoded data; new patterns | PII policy; configurability; corpus |
| 8 | Dynamic redaction | FAIL | **PARTIAL** | a redaction layer on every result | per-org rules; leakage corpus; bypass corpus |
| 9 | Destination allowlisting | PARTIAL | PARTIAL | deny by default for outbound kinds | DNS, redirects, rebinding; egress client |
| 10 | High-impact circuit breakers | PARTIAL | PARTIAL | provider-class hold | IAM and infrastructure kinds; downgrade protection; bypass proof |
| 11 | Asynchronous approval routing | PARTIAL | PARTIAL | — | notifier; step-up |
| 12 | Hallucination blast-radius limits | PARTIAL | PARTIAL | durable session ceilings (when a contract is set) | durable rate, loop and breaker counters |
| 13 | Sub-50ms inline latency | PARTIAL | **UNVERIFIED** | new per-request work, not measured | re-measure |
| 14 | Zero-code/drop-in coverage | FAIL | FAIL | — | MCP gateway; a real agent |
| 15 | Immutable decision lineage | PARTIAL | PARTIAL | `requestId`, `op_hash` and the contract hash in decisions | tail truncation (P-29); independent anchors |

**Counts now:** PASS 1, PARTIAL 12, FAIL 1, UNVERIFIED 1.

Criteria 2 and 8 moved from FAIL to PARTIAL on same-agent evidence. **This is not a release-relevant improvement until it is independently verified.**
