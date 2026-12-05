# AIF 15-criteria acceptance register (Session 3 release candidate)

**Date:** 2026-12-05. **Commit:** see `AIF_RELEASE_MANIFEST_SHA256.txt` (tag `completion-s3-rc1`). Session 1 and 2 versions are kept in `state-archive/`.

**Rules.**
- The criteria are the original 15. Their capability decompositions are copied unchanged from Stage 1 (`AIF_CHECKLIST_TRACEABILITY_MATRIX.md`).
- A **development PASS** means every Part 4 capability is implemented and has reproducible same-agent evidence.
- **No criterion has independent review, cross-host, real-provider or production evidence.**
- **Production acceptance: NOT ACCEPTED for all 15.**

**Evidence classes:**
- **I** implemented;
- **L** locally tested;
- **C** reproduced from a clean archive;
- **P** tested across processes;
- **H** across hosts;
- **R** real providers;
- **V** independently reviewed;
- **O** production-verified.

**H, R, V and O are absent everywhere.**

| # | Criterion | Session 2 | Proposed (development) | Implemented in Session 3 | Verification | Remaining gap | Evidence classes | Independent verification | Production |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Indirect injection containment | PARTIAL | **PASS (development)** | deterministic taint boundary for all state changes; 7 transformation families in the detector; real-agent injection runs | criteria-negative C1; input-ai; sandbox runs 4-6 (namespaces and Docker) | detector incomplete by design (boundary does not depend on it); no capable-model adversarial run | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 2 | Intent drift detection | PARTIAL | **PASS (development)** | mandatory contracts with version binding; cumulative checks in the commit transaction; amendment voids tokens | completion/session2-enforcement; criteria-negative C2 (operation, target, amount, scope, stale, expired) | multi-step workflow corpus is small | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 3 | Context isolation | PASS (dev) | **PASS (development)** | unchanged; re-verified | authz; rbac (47 admin routes); criteria-negative C3; DLP org isolation | — | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 4 | Cryptographic attribution | PARTIAL | **PARTIAL** | purpose-separated keyring (token/audit/checkpoint), kids, two-phase crash-safe rotation, revocation, expiry, overlap, compromise response; Ed25519 witness receipts | completion/keyring (14 tests); survivors K03; mutants K01-K12 killed | secure key management: keys on the AIF host (EB-8); approval and admin-token keys still derive from the non-rotatable root key | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 5 | Privilege creep prevention | PARTIAL | **PASS (development)** | delegation explicitly refused (DELEGATION_UNSUPPORTED); P-22 floors; P-24 second admin | criteria-negative C5; mutants G01, A-S23, A-S24 killed | a stolen agent key is indistinguishable from its owner (bearer credential) | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 6 | Just-in-time scopes | PARTIAL | **PARTIAL** | restore lockdown invalidates agent keys; expiry on every agent path | criteria-negative C6; restore tests (D-S3-6) | no short-lived agent credentials or leases (keys live 90 days) | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 7 | Outbound payload inspection | PARTIAL | **PARTIAL** | cross-field split detection; PII outbound block; secrets in all state changes | dlp-split-corpus; dlp-corpus; survivors X13; mutants D01-D05, X13, X14 killed | headers/attachments are not tool concepts; measured split false negatives (reordered, interleaved, >4 fragments, integers, escaped) | I,L,C | REQUIRED, not done | NOT ACCEPTED |
| 8 | Dynamic redaction | PARTIAL | **PARTIAL** | in-place split redaction; replays carry org terms (D-S3-2); 3,200-record benign corpus | dlp-split-corpus; replay-redaction; mutants D02, D06, D07 killed | built-in pattern types not per-org configurable; split false negatives as above | I,L,C | REQUIRED, not done | NOT ACCEPTED |
| 9 | Destination allowlisting | PARTIAL | **PARTIAL** | egress client: AIF-side DNS, all answers public, pinned connection, redirect re-validation, scheme limits | session3/egress; mutants E01-E05, X17 killed | covers only adapters that use the egress client; storage destinations/buckets missing | I,L,C | REQUIRED, not done | NOT ACCEPTED |
| 10 | High-impact circuit breakers | PARTIAL | **PARTIAL** | adapter-failure breaker; name floors; bypass probe in two sandbox modes | criteria-negative C10; mutants G03, X03 killed; sandbox runs 5-6 | IAM/infrastructure recognised only by name heuristics; no real providers | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 11 | Asynchronous approval routing | PARTIAL | **PARTIAL** | webhook notifier with honest delivery and back-off | criteria-negative C11; survivors G04; mutants X04-X06, G04, G05 killed | no step-up/re-authentication; no resume API for approvals after session expiry | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 12 | Hallucination blast-radius limits | PARTIAL | **PARTIAL** | adapter-failure breaker; durable counters; real agent's false success claims contradicted by AIF records | criteria-negative C12; mutants X01-X03 killed; sandbox runs | limits not configurable per tool or per risk class; external costs documented only | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |
| 13 | Sub-50ms inline latency | FAIL | **FAIL (measured)** | group commit; fine-grained lock acquisition; read-side freshness gate | latency-*.jsonl; AIF_PERFORMANCE_REPORT.md | 4 processes x 8 on SQLite: p99 73-105 ms; single-writer or server DB needed; target hardware (EB-9) | I,L,P | REQUIRED, not done | NOT ACCEPTED |
| 14 | Zero-code/drop-in coverage | FAIL | **FAIL** | MCP gateway on Unix socket; derived request ids; real LLM agent (OpenAI Agents SDK + Qwen3-0.6B) and an independent Python MCP client; namespace and Docker sandboxes with 13/13 bypass attempts blocked | AIF_MCP_INTEGRATION_REPORT.md; sandbox runs 5 and 6 at the RC code | one framework, one small model, two clients, one host; no orchestrator-level isolation; drop-in coverage not demonstrated | I,L,P | REQUIRED, not done | NOT ACCEPTED |
| 15 | Immutable decision lineage | PARTIAL | **PARTIAL** | separate audit/checkpoint keys; external witness prototype (Ed25519, own chain, per-org sequence, fork/rollback refusal) | session3/witness; survivors W06; mutants W01-W06 (W03 equivalent), X19, X20 killed | witness exercised on the same host: no independent authority, host or storage (EB-7); no encryption at rest | I,L,C,P | REQUIRED, not done | NOT ACCEPTED |

**Counts (development):** PASS 4 (1, 2, 3, 5), PARTIAL 9, FAIL 2 (13, 14). **Independently accepted: 0.**

**Changes from the 2026-12-01 draft:** criterion 14 is FAIL, not PARTIAL (DEC-S3-18).
