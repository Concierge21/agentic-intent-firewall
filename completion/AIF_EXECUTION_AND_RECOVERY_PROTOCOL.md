# AIF execution and recovery protocol (as implemented, Session 1)

This describes the code in `repo/aif` at the Session 1 commit. It separates what is implemented from what is only designed.

## 1. Execution path (single node)

| Step | What happens | Where | Boundary |
|---|---|---|---|
| E0 | authenticate the agent; check freshness (rollback anchor) | `authorize()` | database (local) |
| E1 | inspect: agent and key age, session, tool, grant, scope, arguments, SSRF, destination allowlist, DLP (with decoded views), taint, injection, **intent contract**, **request-id journal lookup**, **provider class**, policy, risk | `inspect()` | local |
| E2 | commit in one transaction: re-check agent, session, duplicates, idempotency, spend and the **cumulative contract**; consume any approval; record usage; open the ledger record; sign a token bound to `rid` and `op_hash` | `claim()` / `commitSync()` | database transaction |
| E3 | execute in one transaction: verify the token; **check the stored record matches** (tool, argsHash, agent, session); re-check agent and organization; `PENDING → EXECUTING`; **EIJ dispatch compare-and-set on `(org, rid)`** | `execute()` | database transaction |
| E4 | adapter call with `executionId`, the client `idempotencyKey`, `requestId` and `stableIdempotencyKey` | adapter | **provider (outside AIF)** |
| E5 | outcome: SUCCEEDED, FAILED or UNKNOWN in the ledger, plus COMPLETED, FAILED or UNKNOWN in the EIJ; the untrusted-output taint; **redaction** of the result before it is returned | `execute()` | local |

## 2. Guarantees, separated (R17RD categories)

| Guarantee | Single-node status in this build | Needs |
|---|---|---|
| Stale database writes | n/a on a single node: there is no failover term. The rollback guard refuses restored or copied databases | multi-host G-HA (Q63): **not built** |
| Stale authorization issuance | a token is bound to the agent epoch; rotation, suspension or the kill switch invalidates it (E3 re-check) | — |
| Stale GATE execution | E3 re-checks the agent and organization inside the transaction that consumes the token | REA terms for multi-host: **not built** |
| Stale provider requests (an effect after the authority changes) | **NOT PREVENTED.** A request already handed to the adapter completes even if the kill switch is set afterwards. Only P1 providers can prevent it | provider support |
| Duplicate external effects | AIF never dispatches the same `(org, rid)` twice (EIJ compare-and-set plus trigger). An UNKNOWN outcome is never re-dispatched. **Provider-side deduplication** depends on P2 or P1 | provider support for an independent guarantee |
| Restore safety of request identity | **NOT ACHIEVED.** The EIJ is in the same database. Mitigation: the rollback guard refuses stale copies (recovery mode) | an independent journal (R17RD OD-RD-1/2) |

## 3. UNKNOWN and reconciliation
- A timeout or ambiguous failure gives UNKNOWN in both the ledger and the EIJ. Spend and idempotency stay reserved, and the identical operation is blocked.
- `resolveExecution(SUCCEEDED|FAILED, note)` settles the ledger **and** the EIJ entry for that execution.
- A late adapter success settles both as COMPLETED.

## 3a. Session 2 additions
- **Stored outcome.** On COMPLETED the redacted result (at most 64 KB) is written once to the journal. An identical retry by the same agent (same `op_hash`) gets it back with `REQUEST_REPLAYED`; nothing runs again. Different agent or changed operation: refused. Not restore-safe.
- **Request status.** `GET /v1/agent/requests/:requestId` (agent) and `GET /v1/intents` (administrators, `execution:read`).
- **Reconciliation from the provider.** `reconcileUnknown` calls `queryOutcome` **only** for an adapter whose effective class is P1–P3 (weaker of declaration and verified attestation). P4: manual HOLD; `resolveExecution` by an authorized human with a note remains the only way out.
- **In flight vs. unknown.** A retry while the journal is DISPATCHED is refused with `REQUEST_OUTCOME_UNKNOWN` and told to wait and query; an administrator acts only if the execution becomes UNKNOWN.
- **Tamper resistance.** Triggers refuse re-dispatch, rewrites, outcome changes and deletes of journal rows (migration 7).

## 4. What is not implemented (multi-host, Q63)

DB-P, DB-S1, DB-S2, the DCS, REA, CKP, FENCE, the watchdog, epochs, terms, block reservation and floors. **None of them exists in code.** The R17 G-HA and R17RD designs remain designs. The parameters L, δ, W, B, G, D_max, K and T_ckp are **not measured**: there is no multi-host environment, so no measurement is possible here (`AIF_OPEN_RISKS_AND_EXTERNAL_BLOCKERS.md`).
