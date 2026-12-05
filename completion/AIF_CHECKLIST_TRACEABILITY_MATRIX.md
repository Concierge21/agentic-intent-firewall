# AIF checklist traceability matrix: Session 3

**Scope.** Every required capability of the master program's Part 4 decomposition, as listed in the Stage 1 matrix, with its status at the end of Session 3. The Stage 1 baseline is `AIF_CHECKLIST_TRACEABILITY_MATRIX.md` in the outputs folder, unchanged. **Capability wording is copied from Stage 1; nothing was reworded, merged, split or dropped.**

**Status values:**
- **Met:** implemented at the enforcement boundary, with reproducible same-agent evidence.
- **Partial:** a material gap remains.
- **Missing:** not implemented.
- **Deployment:** cannot be met by code alone.
- **N/A (denied):** the feature is deliberately unsupported and explicitly refused, which the capability itself allows.

**Evidence classes:**
- **I** = implemented;
- **L** = locally tested;
- **C** = reproduced from a clean archive;
- **P** = tested across processes;
- **H** = across hosts;
- **R** = against real providers;
- **V** = independently reviewed;
- **O** = production-verified.

No capability has H, R, V or O evidence. C (clean-archive reproduction) applies to the whole suite: see `evidence/session3/reproducible-build-s3-rc1-clean-clone.log`.

Test paths are under `repo/aif/test/`; logs are under `evidence/session3/`.

## 1. Indirect injection containment → proposed **PASS (development)**
| Capability | S3 status | Evidence (class) |
|---|---|---|
| Explicit trust boundaries for browser content, documents, email, API responses and tool results | Met | output untrusted unless labelled (Completion C1); `security/input-ai.test.ts`; agent sandbox run 4 (I, L, P) |
| An agent cannot grant trust to its own untrusted input | Met | `session3/criteria-negative.test.ts` "C1: the agent cannot clear taint…" (L) |
| Taint affects every action category, including ordinary writes | Met | any untrusted content → `TAINTED_STATE_CHANGE` approval; detected injection → BLOCK; `criteria-negative` C1; sandbox run 4 "after taint" (L, P) |
| Defined enforcement for reads, writes, payments, exports, deletes, network and external messages | Met | `enforcement.test.ts`, `input-ai.test.ts` (L) |
| Resistance to encoded, obfuscated, multilingual and homoglyph manipulation | Met (boundary) / Partial (detector) | the **boundary** is deterministic taint, independent of detection: a novel leetspeak injection still → approval. The **detector** covers 7 transformation families (`criteria-negative` C1) and is not complete (documented) (L) |
| The pattern detector is not the sole boundary | Met | as above (L) |
| Approval or block for high-impact actions when trust is uncertain | Met | unlabelled = untrusted (C1) (L) |
| Malicious tool output and indirect injection tested | Met | corpus + a **real LLM agent** in the sandbox (runs 4, 5, and 6 in Docker, at the RC code) (L, P) |

## 2. Intent drift detection → proposed **PASS (development)**
| Capability | S3 status | Evidence |
|---|---|---|
| An explicit owner-authorized intent contract per session | Met | mandatory (DEC-S2-01); `completion/session2-enforcement.test.ts` (L) |
| Record objective, resources, allowed operations, destinations, limits and scope | Met | `src/intent.ts`; completion tests (L) |
| Compare every proposed action with the authorized intent | Met | inspection on every path; `criteria-negative` C2 scope drift (L) |
| Detect cumulative deviations across steps | Met | cumulative limits re-checked inside the commit transaction (C3); completion tests (L, P) |
| Approval or block for material deviation | Met | `criteria-negative` C2 (amount, target, stale, expired) (L) |
| An auditable explanation | Met | decision audit with contract version and reasons (L) |
| Objective changed only through authenticated, audited owner procedures | Met | amendment route + version binding (`INTENT_CONTRACT_CHANGED`) (L) |
| No pretended inspection of hidden reasoning | Met | unchanged (I) |

## 3. Context isolation → **PASS (development)**, unchanged
All four capabilities are Met: `security/authz.test.ts`, `http/rbac.test.ts`, `criteria-negative` C3, and DLP org isolation (`session3/dlp-split-corpus.test.ts`) (L, P).

## 4. Cryptographic attribution → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Attribute org, human, agent, session, key version and execution | Met | claims `org, agent, session, hp, jti, epoch`; token **kid** (L) |
| Identity claims bound into signed execution authorization | Met | P-9 (S2) (L) |
| Asymmetric signing and independent verification evaluated | Met (evaluated) | DEC-S3-01 (tokens HMAC, verifier is AIF); witness receipts Ed25519 (L) |
| Key rotation, revocation and secure key management | **Partial** | rotation and revocation **Met** (`completion/keyring.test.ts`, 14 tests). **Secure key management: Partial** (keys in a 0600 directory on the same host; no HSM/KMS; approval and admin-token keys still derive from the non-rotatable root key) |
| Prevent identity substitution and token replay | Met | (L, P) |
| Execution authorization checked against the stored record | Met | (S1) (L) |
| Forgery, tampering, replay and cross-tenant tests | Met | keyring forgery, cross-purpose, algorithm confusion and downgrade tests (L) |

## 5. Privilege creep prevention → proposed **PASS (development)**
| Capability | S3 status | Evidence |
|---|---|---|
| Explicit agent identity and delegation boundaries | Met | one key per agent; delegation explicitly refused (DEC-S3-11) (L) |
| Controlled parent/sub-agent delegation, where implemented | N/A (denied) | not implemented; refused with `DELEGATION_UNSUPPORTED` (L) |
| Parent authorization and bounded child scopes | N/A (denied) | as above |
| Delegated actions attributed to the originating principal and agent | N/A (denied) | as above |
| An agent cannot borrow another agent's permissions | Met | `NO_GRANT`; cross-org agent refused (`criteria-negative` C3, C5) (L). **Residual:** a stolen agent key is indistinguishable from its owner (the same as any bearer credential) |
| Unauthorized or unregistered delegation rejected | Met | `criteria-negative` C5 (L) |
| If unsupported, explicitly denied rather than claimed | Met | as above (L) |

## 6. Just-in-time scopes → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Short-lived agent credentials or authorization leases | **Missing** | agent keys expire after 90 days (not short-lived); no leases |
| Expiration, rotation, revocation, scope limitation | Met | (L) |
| Execution tokens single-use and short-lived | Met | (L, P) |
| Expiry enforced across processes and restarts | Met | (P) |
| No credential revival through restore or stale state | Met | **S3:** the restore lockdown invalidates agent keys (`criteria-negative` C6; `http/restore.test.ts`) (L, P) |
| Expiry, concurrency and revocation tests | Met | (L, P) |

## 7. Outbound payload inspection → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Inspect complete structured outbound operations | Met | all arguments, including split values (L) |
| Destinations, headers, bodies, arguments, attachments, metadata | **Partial** | headers and attachments do not exist as tool concepts; adapters do not forward agent-supplied headers |
| Ordinary writes covered | Met | P-15 (L) |
| Detect secrets, personal data, configurable proprietary data | Met | patterns + org terms (L) |
| Detection of encoding, spacing, obfuscation | Met (bounded) | 189-case corpus + split corpus (L) |
| Policy for unknown destinations and high-risk payloads | Met | (L) |
| No claim of perfect DLP | Met | measured false negatives published (`AIF_DLP_VERIFICATION_REPORT.md`) |

## 8. Dynamic redaction → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| A response-inspection and redaction layer | Met | (L) |
| Inspect tool results before they return to the agent | Met | including stored-outcome replays (D-S3-2) (L) |
| Define where the layer sits | Met | (I) |
| Configurable classifications and rules | **Partial** | org terms and policy are configurable; built-in pattern types are not per-org configurable |
| Preserve useful structure | Met | minimal-run split redaction (L) |
| Original sensitive data never in audit | Met | (L) |
| Tested with realistic synthetic data | Met | 3,200-record benign corpus; split corpus (L) |
| Model-provider traffic boundary documented | Met | (I) |

## 9. Destination allowlisting → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Org-level allowlists, deny by default | Met | inspection + egress client (L) |
| Inspect actual destinations | Met for egress-client adapters | `session3/egress.test.ts` (L) |
| DNS resolution, redirects, IPv4/IPv6, private and reserved ranges | Met for egress-client adapters | (L) |
| DNS rebinding and TOCTOU | Met for egress-client adapters | pinned connection test (L) |
| Validate the actual connection destination | Met for egress-client adapters | (L). Adapters that do not use it are not covered |
| Storage destinations and buckets | **Missing** | |
| Explicit policy authorization for external destinations | Met | (L) |
| Internal-network and metadata-service tests | Met | (L) |

## 10. High-impact circuit breakers → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Secure, auditable tool registry and classification | Met | (L) |
| Unknown tools never receive ordinary-write privileges | Met | (L) |
| Identify financial, destructive, IAM, infrastructure and export actions | **Partial** | IAM and infrastructure are recognised by **name floors** (heuristic, P-22); there are no IAM or infrastructure kinds |
| Controls enforced before the adapter executes | Met | plus the S3 adapter-failure breaker (L) |
| Classifications protected against unauthorized modification | Met | P-24 (L) |
| Misclassified and unregistered tools tested | Met | (L) |
| No direct execution path bypasses AIF | Met in code; demonstrated for one sandbox on one host | the network, credential and secret bypass probe found nothing (sandbox runs 3–4) (L, P). **Not** a deployment-level proof |

## 11. Asynchronous approval routing → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Approver notification with delivery status and retries | Met | webhook notifier (`criteria-negative` C11) (L) |
| Binding to arguments, destination, amount, requester, org, policy version | Met | (L) |
| Separation of duties and single use | Met | (L, P) |
| Re-authentication or step-up | **Missing** | |
| Approved, rejected, expired, revoked, delayed, UNKNOWN outcomes | **Partial** | "delayed" (approval after session expiry) still has no resume API |
| Safe resubmission without duplicate execution | Met | the independent client's approved refund was paid once (sandbox run 4) (L, P) |
| Never executes because a notification was sent or a page opened | Met | (L) |
| Consistent dashboard and API behaviour | Partial | (Lim. D-1 unchanged) |
| All attempts and decisions audited | Met | (L) |

## 12. Hallucination blast-radius limits → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Durable rate limits, loop detection, circuit breakers | Met | + adapter breaker (L, P) |
| Consistent across processes | Met | (P) |
| No reset on restart | Met | (P) |
| Durable financial reservations and reconciliation | Met | (L, P) |
| Configurable by org, agent, tool, risk | **Partial** | per agent and per grant; not per tool or per risk class |
| Observed amounts versus costs outside AIF | Partial | documented only |
| Concurrent, restart and abnormal-behaviour tests | Met | (L, P); a real agent hallucinated success twice and AIF's records contradict it (sandbox run 4) |

## 13. Sub-50 ms inline latency → **FAIL (measured)**
| Capability | S3 status | Evidence |
|---|---|---|
| Under 50 ms for the defined path under documented workloads | **Not met** | SQLite p99 1×1 7.3–7.7, 1×8 18–25, 1×32 44–46 ms (met); **4 processes × 8: 73–105 ms (not met)** |
| p50, p95, p99 | Met | `latency-*.jsonl` |
| Single-process, concurrent, multi-process | Met (measured) | all rows |
| Realistic SQLite and adapter overhead | Partial | SQLite real; adapters zero-latency |
| Throughput, hardware, duration, error rate | Met | performance report §2–3 |
| Bottlenecks identified | Met | cross-process writer serialization and cache invalidation (strace, `time`, profiling hook) |
| No security control disabled | Met | production defaults; `synchronous=FULL`; anchor on |
| No single-client result as proof of scale | Met | |

See `AIF_PERFORMANCE_REPORT.md`.

## 14. Zero-code / drop-in coverage → **FAIL** (unchanged; DEC-S3-18 overrides the 2026-12-01 draft's PARTIAL)
| Capability | S3 status | Evidence |
|---|---|---|
| Agent connectivity layer | Met | REST + MCP (L) |
| Standards-based MCP gateway or proxy | Met | official SDK; stdio and Unix socket (L, P) |
| Calls routed through AIF before the tool executes | Met | (L, P) |
| Reusable adapter architecture | Met | simulated, HTTP provider and egress adapters (L) |
| Discovery, schema validation, identity, policy, authorization, audit | Met | (L, P) |
| Prevent bypass through credentials or network access | Met for one sandbox, one host | namespaces (run 5) **and Docker `--network none`, cap-drop ALL, no state mounted (run 6)**; 13/13 bypass attempts blocked in both (P). **Not** a deployment or orchestration proof |
| An actual agent and a sandboxed tool | Met (one framework, one small model) | OpenAI Agents SDK + Qwen3-0.6B, unmodified; plus an independent Python MCP client (P) |
| What is automatic versus configured stated clearly | Met | `AIF_MCP_INTEGRATION_REPORT.md` |
| No claim of universal zero-code | Met | not claimed |

**Why FAIL:** "coverage" was shown for one framework and one protocol client on one host. That falls short of the drop-in claim the criterion names. The mandate also forbids inferring coverage from a single demonstration.

## 15. Immutable decision lineage → **PARTIAL**
| Capability | S3 status | Evidence |
|---|---|---|
| Policy version, rules, identity, intent reference, action, destination, risk, approval, result, reconciliation | Met | (L) |
| Strengthened cryptographic verification | Met | separate audit and checkpoint keys; Ed25519 receipts (L) |
| Detect tampering, truncation, deletion, reordering | Met | including against a key-holding AIF administrator, **when the witness is independent** (`session3/witness.test.ts`) (L, P) |
| Independently stored checkpoints or anchors | **Partial** | protocol implemented and tested with a separate process; **no independent authority, host or storage** exists here |
| Key separation, rotation, independent verification | Met | (L) |
| Prevent unauthorized modification and disclosure | Partial | append-only triggers, RBAC; **no encryption at rest** |
| No "tamper-proof" claim for a same-host chain | Met | |
| No invented prompts or reasoning | Met | |
| Tamper-evident distinguished from independently protected | Met | DEC-S3-09 |
