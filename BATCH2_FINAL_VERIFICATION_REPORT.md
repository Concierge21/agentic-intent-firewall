# AIF — Batch 2 Final Verification Report

**Decision: CONDITIONAL PASS — BATCH 2 COMPLETE WITH DOCUMENTED LIMITATIONS** (reasoning in section 15)
**Date:** 2026-11-05 · **Verifier:** Claude (claude-opus-5-5), the same assistant that built Batch 2. This is not independent of the author. Every result below was re-executed in this session, and the external-payment and restore experiments use a new harness that does not rely on the Batch 2 tests.
**Scope:** verification only. No shipped source, test or checksum was changed. Batch 3 was not started.

---

## 1. Project and archive identification

| Item | Value |
|---|---|
| Archive verified | `aif-enforcement-core-batch2.zip`, 153,843 bytes, 52 files |
| sha256 before verification | `c7058f6700520837f2fada47564f32563c43f8a6e0abef556689f0fdfad94920` |
| sha256 after verification | identical (section 16) |
| Working copy | fresh extraction into an isolated directory. After all runs, 0 of 52 files differ from the zip (checked twice: after the mutation runs and at the end) |
| Is it Batch 2? | **Yes.** `src/sqlite/{db,migrations,stores,index}.ts`, `src/ports.ts`, `src/backend.ts` and the `test/sqlite/*` suites are present (Batch 1 has none of these). `src/http/*` and `src/bootstrap.ts` (only in the WIP zip) are absent. HANDOFF.md states "Batch 2 COMPLETE; Batch 3 NOT started" |
| Original test files | byte-identical to `aif-enforcement-core.zip` (3 files) and to `aif-enforcement-core-batch1.zip` (5 files), compared inside the zips, independent of HANDOFF's recorded hashes |

## 2. Environment

| Item | Value |
|---|---|
| OS | Ubuntu 24.04.5 LTS, Linux 6.18.44 x86_64, 2 vCPU, 8 GB RAM, ext4 (cloud sandbox VM) |
| Node.js | v22.23.4 (documented minimum 22.18.0: **met**) |
| npm | 10.9.9 |
| TypeScript | 5.9.3 |
| SQLite (bundled with `node:sqlite`) | 3.53.4 |
| Installed dependencies | dev only: `typescript@5.9.3`, `@types/node@22.20.5` (`undici-types@6.21.0`). No runtime dependencies |
| Python (mutation scripts) | 3.13.18 |

No environment problem blocked any test.

## 3. Commands executed (all in the isolated copy)

```
npm install
sha256sum -c <14 checksums extracted from HANDOFF.md>        + byte comparison against the two earlier zips
node -e '<print checksum() of MIGRATIONS>'                   (vs HANDOFF section 16)
npx tsc --noEmit
npm test
npm run test:sqlite
node repro/batch1-repro.ts .
node --import ./test/support/sqlite-default.ts repro/batch1-repro.ts .
python3 repro/mutation-check.py
python3 repro/mutation-check-sqlite.py
harness/spot-mutants.py            (which tests catch 7 of the mutants)
node --test test/sqlite/multiprocess.test.ts       x6
node --test test/sqlite/crash.test.ts              x6
node --test test/sqlite/persistence.test.ts test/sqlite/transactions.test.ts   x3
harness/run-payment-scenarios.ts   x3   (new: external provider + AIF crash)
harness/backup-restore.ts          x1   (new: restore with / without lockdown)
probes: preload really selects SQLite; skip-pattern matches exactly one test; pragmas; WAL/SHM file modes; 35 tx() bodies scanned for await/async
```
Full outputs are in `verification/logs/` of the delivered verification bundle.

## 4. Expected vs actual

| Check | Expected (previous report) | Actual (this run) | Result |
|---|---|---|---|
| `npm test` | 127/127 | **127 tests, 127 pass, 0 fail, 0 cancelled, 0 skipped** (38.5 s) | PASS |
| `npm run test:sqlite` | 67/67 | **67 tests, 67 pass, 0 fail** | PASS |
| Strict type-check | exit 0 | **exit 0**, no output | PASS |
| Test-file checksums | 14/14 match | **14/14 OK** | PASS |
| Migration checksums | 3 match | **3/3 match** HANDOFF section 16 | PASS |
| Batch 1 reproductions | 0/6 flaws | **0 of 6** on memory **and 0 of 6** on SQLite | PASS |
| Batch 1 mutation check | 10/10 caught | **10/10 caught**, none survived (51 s) | PASS |
| Batch 2 mutation check | 14/14 caught | **14/14 caught**, none survived (62 s) | PASS |

Details worth knowing:
- `test:sqlite` excludes one test with `--test-skip-pattern`. Node then reports it as neither run nor skipped ("skipped 0"). I confirmed the pattern matches exactly one test: `enforcement.test.ts:207`, the in-memory audit-tamper test. Its SQL-level equivalents run in `persistence.test.ts`. 68 − 1 = 67.
- I confirmed the preload really switches every Firewall to SQLite (probe: `backend.kind` is `sqlite` with the preload, `memory` without).
- **Mutant spot-check.** A "caught" mutant only means some test failed, so I checked which tests fail for S1, S4, S6, S7, S9, S13 and S14. Each fails a relevant test. Two observations (not code defects):
  - **S1** (approval compare-and-set removed) is caught only by the store unit test. The 8-process "one approval" test still passes without it, because the claim transaction and the ledger also stop the duplicate. That is defense in depth, but no end-to-end test depends on this CAS by itself.
  - **S7** (unlocked audit append) was caught this time by the approval and token race tests, not by the "audit chain under concurrent writers" test. The earlier report showed one failing test, this run two. How it gets caught depends on timing.

## 5. Pass/fail counts (all independently executed in this session)

| Suite | Runs | Tests per run | Failures |
|---|---|---|---|
| full `npm test` | 1 | 127 | 0 |
| `test:sqlite` | 1 | 67 | 0 |
| multi-process | 6 | 10 | 0 (60/60) |
| `kill -9` crash | 6 | 5 | 0 (30/30) |
| persistence + transactions | 3 | 25 | 0 (75/75) |
| external-payment harness (new) | 3 | 32 checks | 0 unexpected (96/96) |
| backup/restore harness (new) | 1 | 14 checks | 0 unexpected (all behaved as predicted, including the unsafe behavior in section 10) |

## 6. Checksum verification

All 14 test files listed in HANDOFF.md section 16 match. The 3 original and 2 Batch 1 test files are also byte-identical to the copies inside the earlier zips. The 3 frozen migration checksums match.

## 7. Multi-process results (8 child processes on one SQLite file, started behind a barrier; 6 runs)

| Property | Runs passing | Observed |
|---|---|---|
| One approval consumed at most once | 6/6 | exactly 1 execution, 1 payment per run |
| One execution token cannot be replayed | 6/6 | exactly 1 execution |
| One idempotency key, one execution (identical and conflicting copies) | 6/6 | exactly 1 |
| Concurrent spend never exceeds the daily limit (100) | 6/6 | reservations ≤ limit |
| Same operation under different keys while running | 6/6 | 1 runs |
| Concurrent approvers | 6/6 | 1 decision recorded |
| Audit chain under 6 concurrent writers | 6/6 | no gap, no fork, verifies |
| Revocation and kill switch across processes | 6/6 | enforced immediately |
| Taint across processes | 6/6 | enforced |
| Policy publish by 5 processes; cached policy invalidated in another process | 6/6 | contiguous versions, chain intact, observer sees the new version |

Invariant violations observed: **0**. Caveat: these numbers come from assertions inside the shipped tests, written by the same author. The independent harness (section 9) confirmed the token-replay, idempotency and unresolved-execution invariants across separate processes with an external ledger.

## 8. Crash-recovery results (`kill -9`, 6 runs; restart tests 3 runs)

| Property | Result |
|---|---|
| Interrupted payment becomes UNKNOWN on the next start | 6/6 (also confirmed independently, section 9) |
| Reserved spend not released while UNKNOWN | 6/6 |
| Unsafe retries refused | 6/6 |
| Uncommitted transaction rolls back; write lock released | 6/6 |
| Committed audit records survive termination; chain intact | 6/6 |
| Authorization issued before restart usable exactly once after it | 3/3 |
| Unused authorization expires after restart and releases spend | 3/3 |
| Random worker kills during a payment stream: every committed claim has audit + ledger + reservation | 6/6 |

**This proves process-crash recovery only.** `kill -9` does not discard the OS page cache. Power-loss durability was **not tested** and cannot be claimed.

## 9. External payment success followed by an AIF crash (new harness, not part of the shipped code)

**Setup.** The provider is a separate OS process (`verification/harness/provider.ts`) reached over localhost HTTP. It has its own durable SQLite ledger (`synchronous=FULL`) and, in idempotent mode, a durable idempotency table. It commits before it replies and keeps running while AIF crashes and restarts. AIF runs in separate processes (`aif-proc.ts`) on the shipped core, unmodified, with a file database. The payment adapter forwards `ctx.idempotencyKey` as the provider key. "Crash after success" means the adapter receives the provider's success response and then `SIGKILL`s its own process before AIF can record SUCCEEDED. The tool used is the catalog's `issue_refund` (financial, outbound money).

| Scenario | What happened (identical in all 3 runs) | Provider ledger |
|---|---|---|
| **A** durable-idempotent provider, crash after success | Restart: **UNKNOWN**, spend 50 kept. Retry, same key: DENIED (`DUPLICATE_OPERATION`, `UNRESOLVED_EXECUTION`). Retry, new key: DENIED (`UNRESOLVED_EXECUTION`). Second restart: still UNKNOWN; audit verifies. An operator looks the forwarded key up at the provider (found) and resolves SUCCEEDED; spend stays 50. A direct provider replay with the same provider key returns the original charge (`replayed:true`) | **1 charge** |
| **A′** same, operator **wrongly** resolves FAILED | Spend released. Retry with the same AIF key: DENIED (key consumed forever). Retry with a new AIF key: EXECUTED, and the forwarded provider key is new too, so **the idempotent provider charges again** | **2 charges** |
| **B** provider without idempotency, crash after success | Restart: UNKNOWN, spend kept. Retries with same and new key: both DENIED. Provider lookup by key impossible (501), so AIF **cannot establish the outcome** and stays UNKNOWN, including across another restart. Only a wrong human FAILED resolution re-opens the path, and the retry then charges twice | 1 charge (2 after the wrong resolution) |
| **C** AIF crashes **before** calling the provider | Restart: UNKNOWN although nothing was charged (AIF cannot tell the two cases apart; conservative). Provider lookup says not found; correct FAILED resolution; retry executes once | 1 charge |
| **D1** delayed provider (1.5 s) vs AIF timeout (0.3 s), AIF alive | `FAILED_CLOSED` with `executionState: UNKNOWN` (not "cancelled"); the late success is recorded as SUCCEEDED; spend 50; same-key retry DENIED | 1 charge |
| **D2** delayed provider, AIF killed at 0.8 s while UNKNOWN (plain and idempotent) | The provider still commits. Restart: UNKNOWN (the late result died with the process); spend kept; retry DENIED; another restart keeps UNKNOWN | 1 charge |

**Conclusions**
- **With no human error, no scenario produced a second charge.** Whenever AIF lost track of the outcome it kept the execution UNKNOWN, kept the reservation and refused automatic retries (same or new key) across any number of restarts.
- **AIF does not and cannot guarantee exactly-once external payment execution.** It guarantees at most one *automatic* attempt per logical operation. Settling an UNKNOWN is a manual operator decision; there is no adapter reconciliation hook (no automatic lookup of the outcome at the provider).
- **Provider idempotency only helps if the retry carries the same provider key.** AIF's idempotency key is consumed forever and the adapter forwards it as the provider key, so any AIF-mediated retry after a FAILED resolution goes out under a new provider key. A wrong FAILED resolution therefore double-charges even with an idempotent provider (A′). See defect D-2.
- **The safe operator procedure is evidence-based resolution:** look the forwarded key up at the provider, then resolve SUCCEEDED or FAILED. It works when the provider supports lookup by key (A, C). It does not exist when the provider has no such lookup (B).

## 10. Backup and restore results (scratch databases only; the live database was never restored over)

| Check | Result |
|---|---|
| Online backup created, file mode 0600 | PASS |
| Backup refuses to overwrite | PASS |
| `verifyDatabase(backup)` ok (integrity, schema, audit and policy chains) | PASS |
| Restored older DB verifies ok, although it is 4 audit entries behind live | as documented: **a rollback is invisible to `verify`**; only an externally recorded audit head reveals it |
| **Restore without lockdown: does AIF refuse normal enforcement?** | **FAIL — no.** Nothing marks or detects a restored database. On the restored copy an **already-consumed approval executed again** and an **already-used idempotency key executed again** |
| Lockdown run: kill switch on, open approvals revoked, audit entry written | PASS (2 orgs, 1 approval revoked; every payment refused `ORG_SUSPENDED`) |
| After lifting the kill switch: old approval replay | refused (`APPROVAL_REVOKED`) — PASS |
| After lifting: gap-period idempotency keys and spend | still **forgotten** (key `k-50` executed again; spend 50 instead of 800) — as documented: lockdown does not reconstruct state; downstream reconciliation is manual |

The checklist requirement "AIF cannot resume normal enforcement before the required lockdown/reconciliation procedure" is **not met**. The lockdown is mandatory in the documentation (README and HANDOFF section 8) but is **not enforced by the code**. Defect D-1.

## 11. Defects discovered (documented, NOT fixed)

| ID | Severity | Defect | Evidence | Recommendation |
|---|---|---|---|---|
| **D-1** | **High** (operational safety) | A restored older backup is accepted for normal enforcement. The mandatory lockdown is procedural only, so one skipped step lets a consumed approval and a used idempotency key execute again (double payment). The docs say "MANDATORY" but never state that the code does not enforce it | `backup-restore.ts` R1, R3 | Fail closed: make `backupDatabase` write a marker into the snapshot (e.g. a `restore_required` flag or generation number) that `openSqliteBackend` refuses to serve, for enforcement, until `postRestoreLockdown` clears it. Add a CLI `restore` that copies + clears WAL/SHM + locks down in one step. Optionally compare against an externally anchored audit head at startup. Add tests and a mutant |
| **D-2** | Medium (design; adapter scope) | No reconciliation hook: UNKNOWN can only be settled by a human. After a FAILED resolution the retry must use a new AIF key, which becomes a new provider key, so provider-side idempotency cannot catch a wrong resolution | harness A′, B6 | Add an optional adapter `lookupOutcome(executionId, idempotencyKey)` used to propose or auto-settle UNKNOWN. Let adapters forward a stable logical-payment reference that survives resolution. Require evidence (and possibly a second approver) for a FAILED resolution of a financial execution. Belongs with real adapters (Batch 5), but the resolution guard could come earlier |
| **D-3** | Low | `new Firewall()` accepts a 16-character signing key and does not reject placeholders; the CLI (`loadSigningKey`) requires ≥ 32 characters and rejects placeholders | `src/gateway.ts:121` vs `src/config.ts:13` | Apply the same rule in the library (or document the difference) |
| **D-4** | Low (test strength) | Approval CAS removal (S1) is caught only by a unit test; the concurrent-audit test does not detect an unlocked audit append (S7 caught only through timing-dependent race tests) | spot-check | Add an end-to-end test that defeats the other guards to isolate the CAS, and a deterministic audit-append race test |

No defect was found in the core concurrency, replay, idempotency, spend or crash-recovery invariants.

## 12. Environment-related failures

None. No test was blocked or retried. (The harness's first launch failed because of a bug in my own spot-check loader script, not the product; it was fixed and rerun, and is documented in the logs.)

## 13. Classification of results

- **Independently executed and passed:** everything in sections 4-9; backup/verify/lockdown behavior in section 10.
- **Independently executed and failed:** "AIF cannot resume normal enforcement before lockdown" (D-1).
- **Blocked by environment:** none.
- **Not performed:** power-loss / OS-crash durability; multi-host and network-filesystem operation (unsupported by design); benchmarks (not required by this verification; the numbers in HANDOFF section 11 are **inherited, not re-measured**); the 10x repetition of the six-process migration race (it ran once inside `npm test`, which passed); real payment providers (none exist; simulation only).
- **Inherited only:** benchmark figures; the claim that the tree was rebuilt by replay after the sandbox reset (HANDOFF section 3). The rebuilt code is what was verified here.

## 14. Remaining limitations (confirmed accurate in HANDOFF section 13 / README)

- **Single host, local disk only:** no replication, no NFS, no PostgreSQL.
- **Power loss untested.**
- **`node:sqlite` is experimental** in Node 22.
- **Writers are serialized;** a lock wait over 5 s fails closed.
- **Per-process state:** rate limits, loop windows, breaker counters and baselines are not shared or persisted.
- **Unbounded growth:** only finished ledger rows are pruned.
- **Audit tail truncation** is undetectable without an external head anchor (confirmed again by the restore test).
- **One HMAC key, no rotation, no encryption at rest:** files and WAL/SHM are 0600, which is the only protection.
- **Downstream deduplication** depends on the provider and adapter; AIF guarantees no external exactly-once (confirmed, section 9).
- **`staleExecutionMs`** must be consistent across processes.
- **No protection** against agents that reach protected systems directly.
- **No production-readiness or compliance claim is made, and none is supported by this evidence.**
- **To add (D-1):** "post-restore lockdown is not enforced by code".

Code review findings: all 35 `tx()` bodies are synchronous (no transaction spans an `await`). Effective pragmas are `synchronous=FULL`, `foreign_keys=ON`, `journal_mode=WAL`, `busy_timeout=5000`. Every compare-and-set and constraint in HANDOFF section 5/6 is present in the code and mutation-tested. The policy cache revalidates against the database head (S14).

## 15. Decision

**CONDITIONAL PASS — BATCH 2 COMPLETE WITH DOCUMENTED LIMITATIONS.**

**What passed:** everything Batch 2 set out to deliver, re-executed in this session:
- durable state behind ports;
- atomic compare-and-set claims;
- cross-process safety (0 violations in 6 × 10 multi-process tests);
- crash recovery (0 violations in 6 × 5 `kill -9` tests);
- migrations;
- both mutation suites (24/24).

AIF never auto-retried an unresolved payment in any external-provider scenario.

**Why not a full PASS:** D-1. Restore safety depends on an operator remembering a manual step. When the step is skipped, single-use approvals and idempotency keys are violated, which I reproduced. This is isolated to the backup-restore operation and does not affect normal operation, concurrency or crash recovery, so it does not invalidate the implemented scope. That is why the result is not FAIL. If you treat restore safety as part of Batch 2's required guarantees, read this as FAIL until D-1 is fixed.

**Conditions:**
1. **Fix D-1 before Batch 3 exposes any administrative operation over HTTP** (recommended as a short Batch 2.1, or as the first mandatory item of Batch 3, with tests and a mutant).
2. Track D-2 for the adapter batch; consider the FAILED-resolution evidence guard earlier.
3. D-3 and D-4 are minor and can go with D-1.

## 16. Archive integrity at the end

The original zip's sha256 is unchanged (`c7058f67...4920`). All 52 zip files are byte-identical in the working copy. The only additions are this report and the `package-lock.json` that `npm install` creates. Harness and logs are delivered separately.

## 17. Exact recommended next steps

1. **Batch 2.1 (small, before Batch 3):**
   - D-1: restore marker + fail-closed open + CLI `restore` + tests + mutant.
   - D-3: unify the key rule.
   - D-4: two stronger tests.
   - Add "lockdown not enforced" to the limitations until D-1 lands.
   - Keep all existing test files byte-identical (add new tests only).
2. Then Batch 3 per HANDOFF section 15. Add to it: the HTTP execution-status endpoint must expose UNKNOWN, and the resolve endpoint must require an evidence note (D-2 groundwork).
3. Before any production use: power-loss testing on the real disk, an external audit-head anchor, a key-rotation plan, a retention policy, and a real provider adapter with lookup-by-key.

## 18. Proposed resume prompt for Batch 3 (not executed)

> Resume AIF. Read HANDOFF.md and BATCH2_FINAL_VERIFICATION_REPORT.md first. Do not trust any claim until you have re-run HANDOFF section 15 step 1 and shown me the real output (expected: 127/127, 67/67, tsc clean, 14/14 checksums, repro 0/6 on both backends, mutation checks 10/10 and 14/14).
> **Step 0 (mandatory, before any HTTP work): close defect D-1** from the verification report. A database restored from an older backup must fail closed for enforcement until `postRestoreLockdown` has run (a marker written by `backupDatabase`, a CLI `restore` command, new tests including multi-process, and a new mutant). Also fix D-3 (same signing-key rule in the library and the CLI) and add the two tests for D-4. Do not modify any existing test file; add new ones and record their checksums.
> Then do exactly the Batch 3 instructions in HANDOFF.md section 15: HTTP API with authenticated agent and admin access, deny-by-default RBAC, tenant isolation, input validation, rate limiting, timeout/disconnect semantics. Also expose the execution state (including UNKNOWN) and require an evidence note for resolving executions. No dashboard, no real integrations, no PostgreSQL.
> Reproduce or demonstrate each risk before relying on a fix. Report real results and failures, never claim anything untested, and update HANDOFF.md before you stop, even if context runs low.
