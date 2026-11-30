# AIF — Batch 2.1 Security Closure: Final Verification Report

**Decision: PASS — Batch 2.1 closes D-1, D-3 and D-4 with evidence. D-2 remains a documented limitation.** Reasoning in section 13. Batch 3 was not started.
**Date:** 2026-11-05 · **Author and verifier:** Claude (claude-opus-5-5). The same assistant wrote and verified this work, so this is not an independent review. Every number below was produced in this session by the commands listed, and the full logs ship alongside this report.

---

## 1. Identification

| Item | Value |
|---|---|
| Starting point | `aif-enforcement-core-batch2.zip`, sha256 `c7058f6700520837f2fada47564f32563c43f8a6e0abef556689f0fdfad94920`. **Preserved unchanged** (hash re-checked at the end) |
| Work location | a separate copy (fresh extraction). The Batch 2 code was also kept as an untouched second copy for before/after reproductions and benchmarks |
| Deliverable | `aif-enforcement-core-batch2.1.zip` (this tree) |
| Owner decision taken during the batch | Two Batch 2 tests asserted the D-1 vulnerability itself. The owner chose: **full fix, update only those two tests** (section 6) |

## 2. Environment

Ubuntu 24.04.5 LTS (Linux 6.18.44 x86_64, 2 vCPU, ext4 cloud VM), Node v22.23.4, npm 10.9.9, TypeScript 5.9.3, SQLite 3.53.4 (`node:sqlite`, experimental), Python 3.13.18. Dev dependencies only (`typescript`, `@types/node`); no runtime dependencies. **No test was blocked by the environment.**

## 3. Reproduction BEFORE any code change (`repro/batch2_1-repro.ts`)

Run against the unmodified Batch 2 code, then against this tree:

| ID | Scenario | Batch 2 | Batch 2.1 |
|---|---|---|---|
| R1 | old backup restored over the live path: already-used approval pays again | **VULNERABLE** (EXECUTED, 1 payment) | OK: refused at open, `RESTORE_RECOVERY_REQUIRED` |
| R2 | fresh in-place restore, a restart, then the same | **VULNERABLE** | OK: refused |
| R3 | old backup restored to a **new path** | **VULNERABLE** | OK: refused |
| R4 | a **separate OS process** on a restored copy | **VULNERABLE** | OK: refused |
| R5 | `verifyDatabase()` on the rolled-back database | **VULNERABLE** (ok: true) | OK: ok false, freshness `ROLLBACK` |
| R6 | one 16-character key: library vs CLI | **VULNERABLE** (library accepts, CLI refuses) | OK: both refuse |
| | **Summary** | **6 of 6 show the defect** | **0 of 6** |

(Repro script mistake, fixed before the baseline was recorded: the first draft of R2 reused the file R1 had already modified.)

## 4. Design: fail-closed restore and its trust model (D-1)

**Why not a marker inside the database.** Restoring an older copy restores an older but internally consistent marker. A database cannot prove its own freshness, so freshness is judged against something the restore did not roll back.

**Mechanism** (`src/sqlite/anchor.ts`):
- **Lineage and generation.** Every protected database gets a random 128-bit lineage id and a generation counter, in table `aif_lineage`. Triggers forbid deleting the row, changing the lineage, or lowering the generation.
  - The table lives outside the versioned migrations because the Batch 2 frozen-migration test pins the list to `[1, 2, 3]`.
- **The external anchor.** One small SQLite file per lineage, `<AIF_ANCHOR_DIR>/<lineage>.anchor.db`:
  - the directory is created 0700 and refused if it is group/world writable or has another owner;
  - the file is 0600, every row is checksummed, and recovery events are logged.
  - A copy opened anywhere on the host carries the same lineage id, so it finds the same anchor.
- **Write protocol.** Every transaction that changes something runs three steps under the anchor's own SQLite write lock. That lock serializes all writers of a lineage on this host, even when they use different files.
  1. Announce the next generation.
  2. Commit the database.
  3. Confirm the generation.

  A crash between steps leaves a state that the same file recognises (same device and inode). The same state seen from another file is refused as `FORK_SUSPECTED`.
- **Where it is checked:**
  - at open (refused unless the `recovery` option is set);
  - at the start of every transaction;
  - again under the anchor lock before commit;
  - by the gateway before any work (`FAILED_CLOSED` / `RESTORE_RECOVERY_REQUIRED`, no adapter call);
  - on autocommit writes outside a transaction.

  Restarting AIF or starting another process therefore cannot bypass it. Unlocked checks read the database, then the anchor, then the database again, so they see a consistent view (section 9.1).
- **Statuses.** Only `FRESH` enforces. Everything else fails closed:
  - `ROLLBACK`, `DIVERGED`, `FORK_SUSPECTED`, `ANCHOR_BEHIND` (the anchor itself was rolled back);
  - `ANCHOR_MISSING`, `ANCHOR_INVALID` (unreadable, corrupted, edited, or another lineage's anchor), `ANCHOR_INSECURE`;
  - `UNANCHORED`.
- **New vs. existing databases.** Only an **empty** database is anchored automatically, since there is nothing to lose. A non-empty database without lineage (pre-2.1) is `UNANCHORED`: it is never adopted silently, and only an explicit recovery adopts it, with a lockdown.
- **Recovery.** `Db.recoveryTx` (used by `postRestoreLockdown`, `cli.ts lockdown`, `cli.ts restore`) is the only transaction allowed while blocked. It runs the lockdown and re-anchors that file as authoritative in one database transaction. Every other copy of the lineage is then refused, including the superseded original. A recovery that fails part-way leaves the database blocked.
- **CLI.**
  - `AIF_ANCHOR_DIR` is required and must not be the database directory.
  - `restore --from` verifies the backup, renames it into place atomically, removes `-wal`/`-shm` and runs the lockdown.
  - `anchor-status` and `verify --allow-stale` (integrity of an older file without failing on freshness) are added.

**Trust model and limits (stated plainly):**
- **The anchor is not tamper-proof.**
  - Whoever can write the anchor directory can delete it (fail closed) or forge it.
  - The checksum detects corruption and naive edits, but not a deliberate rewrite: a test demonstrates that a forged anchor with a recomputed checksum blesses an old copy.
  - Restoring the database together with its anchor from the same moment defeats the check.
  - So the anchor directory must be outside the database directory, excluded from database backups, never restored with them, and ideally on separate storage with tighter access.
- **The anchor is not keyed with the signing key.** An existing Batch 2 test reopens a database with a different key and expects per-object failures (`TOKEN_INVALID`, `APPROVAL_SIGNATURE`). A keyed anchor would have refused that open wholesale and broken an unauthorized test.
- **Single host only.** Another host with its own anchor directory knows nothing about this host's anchors.
- **Raw `Db` handles** (tests, tooling) have no guard; only `openSqliteBackend` attaches it. Raw-SQL edits that do not advance the generation are covered by the signed audit chain, not by the anchor.
- **Edge window.** A crash in the microseconds between a commit and its confirmation, followed by an in-place restore of the state just before that commit, cannot be distinguished from a crash before the commit.

## 5. D-3 and D-4

- **D-3.** `src/keys.ts` is the single rule, used by `new Firewall()` and by the CLI's `loadSigningKey()`:
  - at least 32 characters (or 32 bytes for a Buffer);
  - no known placeholder phrases (change-me, placeholder, replace-me, your-key, ...);
  - no key made only of words like secret/password/test/aif.

  Two existing tests constrained the rule: it must accept `test-signing-key-0123456789abcdef` (used by every test) and `'k'.repeat(32)` (one test), so it cannot reject low-variety keys and cannot measure entropy. The CLI no longer rejects keys merely for starting with "test"/"secret"/"aif"; it rejects keys made only of such words, and known placeholder phrases anywhere. `test/keys.test.ts` checks that the library, CLI env and CLI key file agree on 18 keys.
- **D-4.** `test/sqlite/deterministic.test.ts` forces each dangerous interleaving explicitly, with no timing and no randomness:
  - approval compare-and-set as the last line of defense (a stale APPROVED view passes every other check);
  - the audit append's lock spans read-last to insert (another connection's append is blocked);
  - `BEGIN IMMEDIATE` (no commit between a transaction's first read and its writes);
  - the consistent freshness view (section 9.1).

  The superseded-copy check (S29) is forced deterministically in `rollback.test.ts`. The mutation script has a deterministic-only pass: S1, S3, S7 and S29 are each caught with no race test involved.

## 6. The two Batch 2 tests whose expectations changed (owner-authorized)

Both are in `test/sqlite/persistence.test.ts` and asserted the vulnerability itself. Titles and scenarios are kept; the assertions now require the safe behavior, which is stronger than before.
1. **`backup: an online snapshot verifies, is independent of later changes, serves requests when restored, and tampering is detected`.**
   - Was: the older backup opened and served a read.
   - Now: it is refused at open, and `verify` reports `ROLLBACK` (integrity passes with `allowStale`). In recovery mode it can be inspected, but a read and a payment both return `FAILED_CLOSED` / `RESTORE_RECOVERY_REQUIRED` with no adapter call. After `postRestoreLockdown` and lifting the kill switch it serves again, and the superseded original is then refused.
2. **`restore is DANGEROUS without lockdown ...`.**
   - Was: the naive restore paid with the already-used approval (`EXECUTED`, 1 payment).
   - Now: the naive restore is refused at open; a recovery-mode copy still shows the approval APPROVED but cannot pay (0 payments). The lockdown half of the test is unchanged apart from opening with `recovery: true`.

The diff touches only lines inside these two tests. The checksum changed from `aaedd89ce10b085cb554fa59b8c7520cc06722fc3d98a986047075e213ea2d07` to `e374b16bed437fa1a805213fd60624f28f29174b60865b2e3b3a4e9278de9ca7`. All other 13 Batch 2 test files are byte-identical (`sha256sum -c`: 13 OK, 1 expected mismatch). No test was removed, skipped or weakened.

## 7. Commands executed and results (final battery on the fixed tree; every repeated run's log kept)

| Check | Expected | Actual |
|---|---|---|
| `npx tsc --noEmit` | exit 0 | **exit 0** |
| `npm test` ×3 | all pass | **157/157, 157/157, 157/157** (127 existing + 30 new) |
| `npm run test:sqlite` ×2 | 67/67 | **67/67, 67/67** |
| per-suite counts | | enforcement 29, advanced 10, concurrency 19, executions 10, keys 2, crash 5, deterministic 4, migrations 6, multiprocess 10, persistence 15, rollback-multiprocess 5, rollback 19, stores 13, transactions 10 |
| checksums | 13 unchanged + 1 authorized change | **13 OK, 1 mismatch = `persistence.test.ts`** (authorized); the 3 original and 2 Batch 1 test files are also unchanged |
| Batch 1 reproductions | 0/6 | **0/6 memory, 0/6 SQLite** |
| Batch 2.1 reproductions | 0/6 | **0/6** (6/6 on the Batch 2 code) |
| Batch 2 restart evidence | unchanged | **identical** to `repro/RESULTS-batch2-restart.txt` |
| multi-process suite (Batch 2) ×6 | green | **6/6** |
| `kill -9` crash suite ×10 | green | **10/10** (plus 8/8 and 15/15 in separate runs after the 9.1 fix) |
| rollback multi-process ×6 | green | **6/6** |
| rollback (in-process) ×3 | green | **3/3** |
| deterministic ×5 | green | **5/5** |
| transactions ×3, persistence ×3 | green | **3/3, 3/3** |
| migrations ×5 | green | **4/5**: one failure, see D-5 (section 9.2) |
| mutation check, Batch 1 | none survived | **10/10 caught** |
| mutation check, SQLite (S1-S30) | none survived | **30/30 caught**, plus deterministic-only **S1, S3, S7, S29 caught** (2 min 29 s) |
| external-payment harness (D-2) on this tree | unchanged | **32/32 as expected**, 0 unexpected |
| clean extraction of the ZIP | | see section 14 |

**Multi-process (real OS processes, barrier-released):**
- 6 processes on a restored database: all refused at open, 0 payments, in 2 rounds.
- In recovery mode no process can pay.
- After one process completes recovery, 6 new processes open and the lockdown kill switch holds (`ORG_SUSPENDED`).
- A long-running process on the original is refused on its next request once a restored copy has been recovered by another process.
- 8 processes × 30 writes on one current database: 240 writes, 0 refused; the anchor ends exactly at the database generation, with nothing pending.
- Two current copies attacked by 8 processes with the same approval: **exactly 1 payment**, and every process on the losing copy refused as not-current (6/6 runs).

**Anchor failure modes, each refused (fail closed), each with a test:** missing anchor (never re-created), missing anchor directory, corrupted file, edited generation, another lineage's anchor, group/world-writable directory, anchor readable by others, the anchor itself rolled back, an unanchored non-empty database. Also tested: an empty database is legitimately new; in-memory SQLite is unaffected.

**Attempted enforcement before recovery completes (all refused):**
- authorize/submit;
- `execute` of a token issued before the backup;
- deciding a pending approval;
- kill switch, agent registration;
- raw store writes inside and outside transactions (registry, audit, spend).

Reads, audit queries and `verifyAudit` still work for inspection.

## 8. Backup and restore results

The online backup is 0600, refuses to overwrite and verifies.
- **Restored older backup:** refused at open (in place, at a new path, after restarts, and by other processes), and `verify` fails with `ROLLBACK`.
- **Failed recovery:** a recovery that fails part-way (anchor write failure, or the database commit failing after the anchor write) leaves the database refused; a later recovery succeeds.
- **CLI end to end:** `backup` → activity → `verify` of the older backup exits 2 (`--allow-stale` exits 0) → `restore --from` gives freshness ROLLBACK before and FRESH after, with a lockdown of 2 orgs → `verify` exits 0 → enforcement shows `ORG_SUSPENDED` until reconciliation → `anchor-status` logs the event.
- **Unchanged from Batch 2 (documented):** lockdown does not reconstruct gap-period idempotency keys or spend. Downstream reconciliation is manual.

## 9. Defects found during Batch 2.1

### 9.1 A race in the new code (found by my first verification battery, FIXED)
- **Symptoms:** in the first battery, one full run had a Batch 2 multi-process test fail on a losing process's refusal code (the invariant, exactly one execution, held), and 2 of 5 crash-suite runs failed.
- **Cause found:** the unlocked freshness read (used by the gateway's early refusal) read the database generation and then the anchor. A commit-and-confirm by another process on the same file in between looked like `ROLLBACK`, a spurious fail-closed refusal (never an allow).
- **Fix:** a consistent view (database, then anchor, then database again). A deterministic regression test fails on the old logic and passes on the fix. Mutant S30.
- **Not proven:** the original failures could not be reproduced on demand with the old code (20 token-race rounds, 6 crash runs), and the first battery did not keep the crash logs, which was my mistake. So their cause is plausible, not proven.
- **After the fix:** 0 failures in 33 crash-suite runs and 6 + 6 multi-process runs.

### 9.2 D-5: a pre-existing intermittent startup failure (NOT fixed, documented)
- **Symptom:** in 1 of 5 runs of `migrations.test.ts`, one of six processes creating the same brand-new database at the same instant failed with `database is locked` at `PRAGMA journal_mode=WAL`. That is in the Batch 2 `Db` constructor, which Batch 2.1 did not change. The Batch 2 test helper then left the other workers waiting, which hung that run.
- **Conditions:** it happened while orphaned workers that I had left running were busy-waiting (my mistake). Not reproduced in 32 later runs: 16 on the Batch 2 code and 16 on this tree, idle and under 4-core synthetic load.
- **Impact:** a process fails to open (fail closed; no data impact).
- **Recommendation:** retry the WAL switch with backoff, and make the test helper kill workers on failure. Out of Batch 2.1's scope.

### 9.3 Tooling
- One mutant run hung in the first full battery (multi-process tests leave workers behind when they fail). Python's timeout then aborted the script, so which mutant it was is unknown. The script now kills hung runs, counts a hang as a detected failure, and kills that copy's workers. The re-run completed: 30/30, no hang.
- Orphaned processes distorted one benchmark run, which I discarded (section 10).

### 9.4 Test-authoring mistakes (my new tests only, fixed before the final runs)
- A helper that returned no backend.
- A multi-process test mixing the fake test clock with real-clock workers.
- Two assertions expecting the wrong outcome shape (`DENIED` instead of `PENDING_APPROVAL` + `APPROVAL_REUSED`).

## 10. Benchmarks (cost of the protection)

`npm run bench:sqlite`, Batch 2 vs Batch 2.1, two runs in reverse order on an idle machine. The first measurement, taken while orphaned processes were running, was discarded. The table shows the second run; the first was consistent.

| Path | Batch 2 | Batch 2.1 |
|---|---|---|
| file DB, FULL, full-path refund | 389/s (p50 2.25 ms) | **219/s** (p50 4.08 ms, p99 17.4 ms) |
| file DB, FULL, full-path read | 443/s | **186/s** |
| file DB, NORMAL, full-path refund | 779/s | **221/s** |
| 4 processes, FULL | 351/s | **176/s** |
| in-memory, `:memory:` SQLite | unchanged | unchanged |

Rollback protection roughly halves file-database throughput with FULL. NORMAL loses more, because the anchor is always written with FULL. The 50 ms decision-path target is still met here, but this VM is not production storage. Possible optimizations, not done: anchor sync following the database's mode (safe: lost anchor writes after power loss produce fail-closed refusals, not false acceptance), and fewer unlocked freshness reads per request.

## 11. Remaining limitations

- **D-2 (unchanged):** AIF cannot guarantee exactly-once external payments. It guarantees at most one automatic attempt per logical operation. Settling an UNKNOWN execution is a human decision, and a wrong FAILED resolution can double-charge even an idempotent provider. Re-confirmed on this tree: 32/32.
- **The anchor's trust model:** not tamper-proof; single host; must not be restored with the database (section 4).
- **D-5** (section 9.2).
- **Performance cost** (section 10).
- **Migration 4:** the frozen-migration test pins migrations to `[1, 2, 3]`. Adding migration 4 for Batch 3 needs the owner's authorization.
- **Inherited from Batch 2 (still true):** single host / local disk, power loss untested, `node:sqlite` experimental, per-process rate/loop/breaker/baseline state, unbounded growth, audit tail truncation within a database, no encryption at rest, no key rotation, deployment-dependent bypass resistance.
- **No production-readiness or compliance claim** is made or supported.

## 12. Classification

- **Independently executed and passed:** everything in sections 3 and 5-8 except the items below.
- **Executed and failed:** `migrations.test.ts`, 1 of 5 runs in the final battery (D-5, pre-existing; not reproduced in 32 follow-up runs). In the first battery, before the 9.1 fix, 1 full run and 2 crash runs failed.
- **Blocked by environment:** none.
- **Not performed:** power-loss testing, multi-host testing, real payment providers, an independent (non-author) review.
- **Inherited without re-running:** nothing for Batch 2.1. All Batch 2 suites were re-run.

## 13. Decision: PASS

Each defect is closed with reproduce-then-fix evidence:
- **D-1:** 6/6 reproductions before, 0/6 after. Fail-closed at open, per transaction, at commit and in the gateway, across paths, restarts and processes. 30 new tests and 16 new mutants, all caught.
- **D-3:** one rule, with library and CLI parity tested on 18 keys.
- **D-4:** the S1, S3 and S7 protections, plus the new S29 and S30, are each caught by a deterministic test.

Everything else required by this batch passed: 157/157 three times, 67/67 twice, a clean type-check, all checksums (with exactly the one authorized change), Batch 1 reproductions 0/6 on both backends, 10/10 and 30/30 mutation checks, repeated multi-process, crash and rollback suites, and D-2 behavior unchanged.

The decision is PASS and not FAIL because:
- the race in my new code was found and fixed with a deterministic regression test;
- the one remaining intermittent failure is in Batch 2 code this batch did not touch, fails closed, and did not recur in 32 runs (documented as D-5, with a recommended fix).

**If you require every pre-existing intermittent failure to be fixed before closure, treat D-5 as a blocker and this result as FAIL until it is fixed.**

## 14. Clean extraction of the delivered ZIP

A staging ZIP of this tree was extracted into an empty directory and checked from scratch:
- `npm install` added 3 packages; `tsc` exit 0.
- **All 20 test-file checksums OK** (section 15).
- `npm test` **157/157**; `npm run test:sqlite` **67/67**.
- Batch 1 reproductions **0 of 6**; Batch 2.1 reproductions **0 of 6**.

The final ZIP differs from that staging ZIP only in documentation: two added documents (this report and a copy of `BATCH2_FINAL_VERIFICATION_REPORT.md`), and a one-line correction in `HANDOFF.md` (migrations repeated runs 4/5, not 5/5). Every code and test file is byte-identical (compared file by file). The Batch 2 ZIP's sha256 is still `c7058f6700520837f2fada47564f32563c43f8a6e0abef556689f0fdfad94920`.

## 15. Test-file checksums (Batch 2.1)

```
4ca2c89c90dee8b091539b8ed6e4aa893ea0b8d41b4d5f2f6fef66362fc222ce  test/advanced.test.ts
10bcd3efd4733b69ef7c08d5c6de188221fd8a1b09b0b31c2fb6762cc330b54f  test/concurrency.test.ts
81dcf25402cb9a1b54c0048743eb63079a3f4085fddb4f316f81bdc3f23cc446  test/enforcement.test.ts
59b613502c5d1f6104f1256f7273d301ba3c2c9b0468a243f186f20448effcbc  test/executions.test.ts
360e45688ded5d0ad5792e8313e8ebc28739d30d74f82f98649a9f3259f495e1  test/helpers.ts
e78fbdb175e4acfbd781c8e0064480898cfcfb6604d42fc1ef3ab768f4435a39  test/keys.test.ts
12c95e59096bc291fa1ab340002634fccf213456c4c9abe3b080a7ebce1899e3  test/sqlite/crash.test.ts
7cc49e7afe3b35a99482fabcae66b9f20c25b48325b40cec3ed14334260bd53d  test/sqlite/deterministic.test.ts
d05b72a78d04c90760f9b95c377db3e87518ae7942da0df6f01f5769129cf7dc  test/sqlite/migrations.test.ts
68da3291f886a7641ab1a6996f8e4312ec2994a46e1e103d1f2607c2e266455b  test/sqlite/mp.ts
cbb4dba2fd5c577f68d24d76f3e866f8ec6ffc18b2b60d0f415912aa5389b8bf  test/sqlite/multiprocess.test.ts
e374b16bed437fa1a805213fd60624f28f29174b60865b2e3b3a4e9278de9ca7  test/sqlite/persistence.test.ts
a820af62b3038a5f9b58a6e13185b72ab43e76c30af8ddee4a79cecc3a1bca51  test/sqlite/rb.ts
909ba0601d57a5001d1878bc9e96121d3f37df0b834b38c96e3a2bdcefd1bcab  test/sqlite/rollback-multiprocess.test.ts
a4c0dfea6de6f4f659e958fc4a9e6d3da9dad7eb7a36fe5602c6ecde7278f9c9  test/sqlite/rollback.test.ts
0bd55da80088e70dbc22b33ca5c12acb6337a0a3a556d3fb72f6e2482bab60ae  test/sqlite/stores.test.ts
8f1dd843c9a893ad6809ca927be42af008c3b797fca543f510136bb2f4ace0f3  test/sqlite/transactions.test.ts
3f713a382c6534aeb99d44bad368bd58aaa291f355dfcb68143977fb81ac02b1  test/workers/rollback-worker.ts
ef8853f83fe8a474052373a03ed7300644820b801d31297960436017c7c483e6  test/workers/worker.ts
1bce40290c2c72490615a0bd943960e0ed894f367d77d8b99be632f591874c11  test/support/sqlite-default.ts
```
Changed with owner authorization: `test/sqlite/persistence.test.ts` (section 6). New in 2.1: `test/keys.test.ts`, `test/sqlite/deterministic.test.ts`, `test/sqlite/rb.ts`, `test/sqlite/rollback.test.ts`, `test/sqlite/rollback-multiprocess.test.ts`, `test/workers/rollback-worker.ts`. All others are unchanged since Batch 2 (or earlier).

## 16. Proposed resume prompt for Batch 3 (not executed)

> Resume AIF at Batch 3. Read HANDOFF.md (start with the Batch 2.1 chapter), BATCH2_FINAL_VERIFICATION_REPORT.md and BATCH2_1_FINAL_VERIFICATION_REPORT.md first. Do not trust any claim until you have re-run HANDOFF section 15 step 1 and shown me the real output (expected: 157/157, 67/67, tsc clean, all checksums in section 16, Batch 1 and Batch 2.1 reproductions 0 of 6, mutation checks 10/10 and 30/30).
> Before HTTP work, ask me whether to fix D-5 first (concurrent first open of a new database failing at the WAL switch) and whether you may change the frozen-migration test to admit migration 4.
> Then do exactly the Batch 3 instructions in HANDOFF section 15: HTTP API with authenticated agent and admin access, deny-by-default RBAC, tenant isolation, input validation, rate limiting, timeout/disconnect semantics, an execution-status endpoint that exposes UNKNOWN, and an evidence note required to resolve executions. Open every database through openSqliteBackend with an AIF_ANCHOR_DIR outside the database directory, and never bypass the rollback guard. No dashboard, no real integrations, no PostgreSQL. Do not claim exactly-once external payments (D-2).
> Keep every existing test file byte-identical unless I authorize a change. Reproduce or demonstrate each risk before relying on a fix, report real results and failures, and update HANDOFF.md before you stop.
