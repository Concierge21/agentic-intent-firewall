# Q63 gap and architecture report (Session 3)

**Status: Q63 OPEN, and BLOCKED by EB-1 (no multi-host environment) and EB-3/EB-4 (no independent reviewer or assessor).**

This report assesses the code at the Session 3 release candidate against the Revision 17 findings and the R17RD design (`AIF_R17RD_FULL_REMEDIATION_DESIGN_REPORT.md`, Part 4). It is same-agent work.

> **Established warning (preserved).** AIF cannot guarantee exactly-once external side effects merely by maintaining a local execution journal. An already-dispatched request may still take effect late unless the downstream provider enforces suitable fencing or equivalent controls.

## 1. Q63 property by property (R17RD Part 4 split)
| Code | Property | Single-node status at the S3 RC | Multi-host status | Evidence |
|---|---|---|---|---|
| Q63-a | a consumed authorization token is never consumed again | **Implemented** (single-use CAS; layer isolation shows both layers) | not built | `session3/layer-isolation.test.ts`; `executions.test.ts` (L, P) |
| Q63-b | no `seq` is reissued | not applicable to the single-node design (no handed-out sequences; the EIJ is keyed by `(org, requestId)`) | **not built** (needs REA/CKP) | — |
| Q63-c | no dispatch outside the current term and epoch | agent **epoch** checked inside the dispatch transaction; **no terms** (no failover) | **not built** (needs DCS terms, FENCE) | — |
| Q63-d | at most one AIF dispatch per `(org, rid)` across crashes, failovers and restores | **across crashes and restarts: implemented** (EIJ dispatch CAS in the same transaction as token consumption; triggers refuse re-dispatch). **Across restores: NOT guaranteed** (a restore loses later EIJ rows; the lockdown expires authorizations and now invalidates agent keys, but an identical post-restore request could be dispatched again). **Across failovers: not built** | not built | `completion/*`, `sqlite/multiprocess.test.ts` (L, P) |
| Q63-e | at most one provider effect per `(org, rid)` | **only as a consequence of Q63-d** for P3/P4; P1/P2 would add a provider-side guarantee | — | **no real provider verified** (`AIF_PROVIDER_CAPABILITY_MATRIX.md`) |
| Q63-f | no provider effect after a newer term | **IMPOSSIBLE to guarantee for P2–P4** (R17RD); P1 only, with provider fencing | — | needs owner acceptance per provider |
| Q63-g | every late effect is detected and reported | P1–P3 via `reconcileUnknown` + `queryOutcome` (stub-tested); P4: manual HOLD | — | `completion/provider-boundary.test.ts` (stubs) |
| Q63-h | every ambiguous outcome ends HELD or resolved | **Implemented**: UNKNOWN is never re-dispatched; identical retries are refused; P4 needs a human resolution with a note | — | sandbox run 4: UNKNOWN + its retry refused (P) |

## 2. Components named by Revision 17 / R17RD
| Mechanism | Purpose | Status |
|---|---|---|
| Synchronous replication | no acknowledged write lost on primary failure | **not built** (single SQLite file) |
| Failover with old-primary fencing | the old primary can never accept writes after promotion | **not built** |
| Independent reservation authority (REA) | sequences/terms not reissued after rollback | **not built** |
| Epoch changes | agent credential epochs | **implemented** (agents); **terms not built** |
| Checkpoint recovery (CKP) | restore cannot resurrect consumed state | **partial:** the rollback anchor (local) detects restores; the S3 witness prototype detects audit truncation/rollback with a separate key; **no independent CKP authority** |
| Execution intent journaling (EIJ) | at most one dispatch per logical request | **implemented, single node** (not replicated) |
| Provider-side fencing | late effects of an old dispatch refused by the provider | **depends on providers**; the adapter contract forwards a stable idempotency key; `verifyProvider` tests P1 fencing **against stubs only** |
| Late requests | a request delayed in transit applies after a newer one | handled only by provider fencing (P1); **not preventable by AIF** |
| UNKNOWN outcomes | — | implemented (HOLD, no re-dispatch, reconciliation for verified P1–P3) |
| Reconciliation | — | implemented for stubs; no real provider |

## 3. Architecture required to close Q63 (outline, not built)
1. **Replicated durable store with synchronous commit** (for example PostgreSQL with synchronous standbys and quorum commit). SQLite cannot provide it.
2. **A consensus-backed term/epoch authority** (DCS: etcd or Consul) that issues monotonically increasing terms. Every dispatch carries `(term, epoch)`.
3. **Fencing of the old primary** at the storage layer (STONITH or a lease, plus a term check in every write transaction).
4. **REA:** an external reservation and sequence authority that survives restores of the main store.
5. **CKP:** checkpoints of EIJ heads and REA state at an independently administered anchor. The S3 witness protocol is a candidate, but it needs a separate authority (§4).
6. **Provider classes verified independently** per provider and operation, and the owner's signed acceptance of Q63-f as impossible below P1.
7. **The test plan** QA-1 … QA-34 and FR-18 … FR-34 executed in a multi-host environment, with an independent reproduction (IV-1 … IV-3).

## 4. What an independent anchor needs (criterion 15 and CKP)
- a host and storage administered by a **different** authority than AIF's database, audit and keys;
- the witness private key held only there; AIF and its verifiers hold only the public key;
- append-only storage the AIF administrator cannot rewrite (for example object storage with retention lock, or a transparency log run by another party);
- monitoring that compares the witness log with AIF's receipts on a schedule, alerting on any divergence.

None of this exists in this environment. **No paid or external service was created** (mandate).

## 5. Verdict
**Q63 remains OPEN.**
- Q63-a and Q63-h are implemented single-node. Q63-d holds across crashes and restarts, but **not across restores or failovers**.
- Q63-b and Q63-c are not built. Q63-e depends on providers. Q63-f is impossible below P1. Q63-g is stub-tested only.
- Closing Q63 needs EB-1, real providers (EB-2), independent review (EB-3, EB-4) and the owner's acceptance record.
