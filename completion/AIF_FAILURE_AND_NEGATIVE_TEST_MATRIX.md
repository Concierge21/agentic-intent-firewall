# AIF failure and negative-test matrix

## Sources of the definitions
- **FR-1 to FR-17 and NC-R1 to NC-R11:** `REVISION17_FAILURE_AND_RECOVERY_MATRIX.md` (R17 archive `51e5a75b…a01e`).
- **FR-18 to FR-34, NC-R12 to NC-R21 and CR-1 to CR-9:** `AIF_R17RD_REVISED_FAILURE_MATRIX.md` (R17RD zip `b438bc52…cd35`).
- **QA-1 to QA-20:** R15 `Q63_ACCEPTANCE_REQUIREMENTS.md` (`9243025a…3972`).
- **QA-21 to QA-26:** R16 `REVISION16_Q63_ARCHITECTURE_DECISION.md`.
- **QA-27 to QA-34:** the R17RD proposal. It names them only as "FR-18 to FR-34 executed in the environment". **No further definition exists, and none is invented here.**

The definitions are **not copied again**; the files above are the source. This matrix tracks **status only**.

## Status, Session 1

| Group | Requires | Status | Reason |
|---|---|---|---|
| FR-1 to FR-14 (multi-host failover, fencing, REA, DCS, split brain) | the multi-host G-HA environment | **BLOCKED** | no multi-host environment; G-HA, REA, CKP, DCS and FENCE are not implemented (external blocker EB-1) |
| FR-15 (stale epoch) | epochs | **BLOCKED** | epochs are not implemented |
| FR-16 (replayed authorization, same epoch) | single-node logic | **COVERED (single-node, same-agent)** | the existing `TOKEN_REPLAYED` tests plus the HTTP concurrency tests (10 concurrent executes, exactly one adapter call) pass in run 3 |
| FR-17 (simultaneous authorization attempts) | single-node logic | **COVERED (single-node)** | the existing multiprocess tests plus the new EIJ race test (one dispatch per `requestId`) |
| FR-18, FR-19 (CKP) | CKP | **BLOCKED** | — |
| FR-20 to FR-22 (standby and DCS loss) | multi-host | **BLOCKED** | — |
| FR-23 (GATE pause before consumption) | multi-host terms | **BLOCKED** (single-node analogue: an agent or org change between authorize and execute is re-checked inside the execute transaction; covered by the existing tests) | — |
| FR-24 (pause after consumption, before dispatch) | REA | **BLOCKED** | — |
| FR-25 to FR-27 (stale send, in-flight, delayed request) | provider P1 or P2 | **NOT TESTABLE without a provider**; the single-node rule (an AIF dispatch happens at most once) is tested | — |
| FR-28 (accepted, then timeout) | — | **COVERED (single-node)** | the existing UNKNOWN tests, plus the EIJ test "UNKNOWN never re-dispatched" |
| FR-29 (ambiguous provider outcome) | — | **PARTIAL** | an ambiguous error gives UNKNOWN (existing tests); reconciliation by provider class is not designed (Batch E) |
| FR-30, FR-31 (restore with lost consumption; duplicate after restore) | an independent journal | **OPEN / BLOCKED** | the EIJ shares the database. The single-node mitigation is the rollback guard refusing stale copies (existing restore tests) |
| FR-32 (old GATE resumes) | multi-host | **BLOCKED** | — |
| FR-33 (EIJ total loss) | multi-host | **BLOCKED** | — |
| FR-34 (same `rid`, changed operation) | — | **COVERED (single-node)** | the new test `REQUEST_CONFLICT` |
| NC-R12 to NC-R21 (negative controls) | the corresponding mechanisms | **NOT RUN** | mutation tests are a Session 2 task |

## Work-order additions (Session 1 status)

| Scenario | Status |
|---|---|
| Pauses at every dispatch boundary | single-node: the begin and dispatch happen in one transaction (no gap); a multi-host pause is BLOCKED |
| Failover during authorization or execution | BLOCKED (EB-1) |
| Delayed provider request | NOT TESTABLE without a provider |
| Provider accepts, then times out | COVERED (UNKNOWN; no re-dispatch) |
| Ambiguous provider outcome | PARTIAL |
| EIJ loss and restoration | BLOCKED |
| CKP loss and unavailability | BLOCKED |
| Synchronous standby loss | BLOCKED |
| DCS loss | BLOCKED |
| Old GATE resumption | BLOCKED |
| Repeated `rid` with a changed operation hash | COVERED |
| Idempotency key expiry | NOT TESTABLE without a P2 provider |
| Provider fencing rejection | NOT TESTABLE without a P1 provider |
| Falsely declared provider capability | **PLANNED for Session 2** (a stub declared P2 that does not deduplicate) |
| Network partition, stale processes | multi-host: BLOCKED; single-host multiprocess: existing tests pass |
