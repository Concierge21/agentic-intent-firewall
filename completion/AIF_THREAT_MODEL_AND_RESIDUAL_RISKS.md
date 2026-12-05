# AIF threat model and residual risks (Session 3)

Supersedes `AIF_SECURITY_THREAT_MODEL.md` (kept for history) and extends `AIF_OPEN_RISKS_AND_EXTERNAL_BLOCKERS.md`. Same-agent analysis; not independently reviewed.

## 1. Assets
- downstream systems and money (provider effects);
- organization data in tool results and arguments;
- authority:
  - grants, intent contracts, approvals, policy;
  - agent keys, admin tokens;
  - signing keys (keyring, root key);
- decision lineage (audit chain, checkpoints, witness receipts);
- availability of enforcement.

## 2. Actors and trust assumptions
| Actor | Trusted for | Not trusted for |
|---|---|---|
| Agent (LLM) and its tools' content | nothing | every claim, label, instruction, approval id, trust level, delegation claim |
| Tool/provider results | data only | instructions; trust is assigned by the operator's tool label (default untrusted) |
| Org administrators (by role) | their permission set within their org | other orgs; key custody (CLI-only); weakening classification alone (P-24 needs a second admin) |
| Approver | decisions on bound approvals | approving their own requests (SoD) |
| Auditor | reading | any write (checkpoint creation needs `integration:manage`) |
| Host operator (root) | everything on the host | **out of scope for prevention**: can read keys, DB and audit. Mitigations are detection only (witness, if independent) |
| Witness operator | holding the witness key and log | must be a **different** authority for criterion 15 independence (EB-7) |
| Providers | executing what AIF dispatched | exactly-once semantics unless verified P1/P2 (none verified) |

## 3. Trust boundaries
1. **Agent → AIF.** REST, or MCP over stdio or a Unix socket. Every call is authorized, inspected, contained and audited.
2. **AIF → provider.** Only adapters. Credentials live in AIF. The egress client validates real connections for adapters that use it.
3. **AIF → storage.** SQLite with a rollback anchor (local), append-only triggers, guarded writes.
4. **AIF → keys.** Keyring directory (0600, CLI custody), or the legacy root key.
5. **AIF → witness.** A separate key and log. Independent only when separately administered.
6. **Sandbox boundary** (deployment). Network and mount namespaces, uid and empty environment, as demonstrated in Session 3. Production would use a container platform or network policy.

## 4. Threats and controls (Session 3 deltas in bold)
| Threat | Control | Residual |
|---|---|---|
| Indirect prompt injection | untrusted-by-default taint; any untrusted content → state changes need approval; detected injection → BLOCK; normalizer | detector incomplete (boundary is deterministic); approval fatigue |
| Intent drift / changed operations | mandatory contract; binding of approvals; EIJ `op_hash`; **derived MCP ids** | deliberate repetition needs explicit ids |
| Token forgery / replay | HMAC tokens, **kid**, single use (2 layers), stored-record check | **same-host key custody** (EB-8) |
| Cross-purpose key misuse / algorithm confusion / downgrade | **purpose-separated keys, domain separation, fixed alg, v2-only in keyring mode** | — |
| Compromised signing key | **rotation, revocation, `compromise()`; history signed after the compromise rejected** | compromise detection is external; approval and admin-token keys derive from the root key (not rotatable) |
| Credential revival via restore | lockdown: kill switch, approvals, admin tokens, **agent keys** | passwords and disabling done after the backup are forgotten (documented) |
| Delegation abuse | **explicitly refused** | a stolen agent key acts as its agent |
| Data exfiltration in writes/outbound | DLP views, **split values**, org terms, P-15 | measured false negatives (reordered, interleaved, more than 4, integer, escaped) |
| Sensitive data to the agent | structure-preserving redaction; **replays redacted (D-S3-2)** | images, compressed data |
| SSRF, DNS rebinding, redirect abuse | syntactic check + **egress client** (DNS, pinning, per-hop redirects) | only for adapters using it; storage destinations not modelled |
| Runaway agent / blast radius | durable rate, loop and violation breakers; spend (3 layers); **adapter-failure breaker** | per-tool/per-risk limits not configurable |
| Duplicate provider effects | EIJ (single node), stable idempotency key, P-class policy, reconciliation for verified P1–P3 | **not restore-safe; no multi-host; no real provider verified** |
| Audit tampering by a storage-only attacker | hash chain, signed checkpoints (separate key) | — |
| Audit tampering by a host/key holder | **witness cross-verification** (detects truncation, rewrite) | **only if the witness is independent (EB-7)**; on one host, none |
| Approval spoofing / notification abuse | signed, bound approvals; **notifier carries no arguments and never executes** | no step-up authentication |
| Database contention / denial of service | **group commit, fine-grained lock acquisition** | 4-process latency still above 50 ms (criterion 13) |
| Agent bypassing AIF (direct provider access) | **sandbox demonstrated** (netns, uid, empty env) | deployment-specific; one host; not orchestration |
| Supply chain (agent environment) | pinned versions and a lock file; model hashes vs the publisher's manifest | the **model's upstream provenance is not verified**; npm/pip packages are not audited |

## 5. Residual risks (ranked)
| # | Risk | Severity | Owner/blocker |
|---|---|---|---|
| R1 | No independent review of any criterion | critical (release) | EB-3, EB-4 |
| R2 | Multi-host exactly-once / Q63 not built | critical (for HA claims) | EB-1 |
| R3 | No real provider verified (all P-classes stubbed) | high | EB-2 |
| R4 | Key custody on the AIF host | high | EB-8 |
| R5 | No independent audit anchor | high | EB-7 |
| R6 | Criterion 13 fails for 4 processes × 8 on this host | high (for that workload) | EB-9 |
| R7 | Criterion 14 coverage limited to one framework, one host | medium | EB-10 |
| R8 | DLP false negatives (§4) | medium | — |
| R9 | No step-up authentication for approvals | medium | — |
| R10 | Approval and admin-token keys not rotatable (root key) | medium | Session 4 work |
| R11 | Restore forgets post-backup password changes and disabling | medium | documented runbook |
| R12 | OI-S3-1: one unreproduced intermittent failure in a money test at RC2 | medium (watch) | — |
| R13 | Agent-model provenance unverified | low (sandboxed, synthetic data) | — |
| R14 | Historical secret residue in the environment (QR15-8) | low here; not cleaned (not authorized) | owner |
