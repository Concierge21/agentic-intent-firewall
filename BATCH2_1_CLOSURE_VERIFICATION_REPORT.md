# AIF — Batch 2.1 Closure: Verification Report (D-5 and migration 4)

**Decision: BATCH 2.1 CLOSED.** D-5 is reproduced, root-caused, fixed and regression-tested. Migration 4 is added and verified on fresh installs, on a real Batch 2.1 database, under concurrent upgrades and through backup and restore. Every failure seen along the way is listed in section 8. Batch 3 was not started, and no HTTP work was done.
**Date:** 2026-11-05/06 · **Author and verifier:** Claude (claude-opus-5-5). The same assistant built and verified this work, so this is not an independent review. Every result below comes from commands run in this session, and the logs ship separately.

## 1. Identification

| Item | Value |
|---|---|
| Starting point | `aif-enforcement-core-batch2.1.zip`, sha256 `4722e694500de3883dca4735ad8d0fa91305fd99f593776cbcdfbe10e7d61977`. **Unchanged** |
| Also unchanged | `aif-enforcement-core-batch2.zip`, sha256 `c7058f6700520837f2fada47564f32563c43f8a6e0abef556689f0fdfad94920` |
| Work location | a separate fresh extraction, plus an untouched copy of the Batch 2.1 code for before/after measurements |
| Deliverable | `aif-enforcement-core-batch2.1-closed.zip` (sha256 in the delivery message) |
| Start-state check | tsc 0, 157/157, Batch 2.1 checksums 20/20 OK |
| Environment | Ubuntu 24.04.5, Node 22.23.4, npm 10.9.9, TypeScript 5.9.3, SQLite 3.53.4, 2 vCPU. No environment problems |

## 2. D-5: reproduction BEFORE changing code (`repro/d5-repro.ts`)

N processes released by a barrier create the same brand-new database. They use either the `Db` constructor ("db") or the full `openSqliteBackend` ("backend"), with a 20 s busy timeout.

| Code | Mode | Processes x rounds | Failed opens | Error | Time to fail |
|---|---|---|---|---|---|
| Batch 2.1 | db | 8 x 40 | **7/320** (first run), **6/320** (final battery) | `database is locked` (5) | **0-2 ms** |
| Batch 2.1 | backend | 12 x 30 | **17/360** (first run), **3/360** (final battery) | `database is locked` (5) | **0-17 ms** |
| fixed | db | 8 x 40 | **0/320** (twice) | | |
| fixed | backend | 12 x 40 | **0/480** (twice) | | |

The failures took milliseconds against a 20,000 ms busy timeout, so SQLite never waited for the lock.

## 3. Root cause (shown deterministically: `test/sqlite/init.test.ts`, test 1)

- **Switching to WAL needs the write lock.** A file that other connections can already see must take it to change journal mode.
- **SQLite won't wait for it here.** When another connection holds that lock, SQLite returns `SQLITE_BUSY` at once and does not call the busy handler. This is SQLite's deadlock-avoidance rule for a connection that must upgrade from a read lock.
- **Measured (scratch probe and test 1):**
  - converting a fresh file while another connection holds the write lock fails in **0 ms** despite `busy_timeout=800`/`2000`;
  - a file that is already in WAL mode accepts the pragma instantly, even while the lock is held;
  - the general rule, shown separately: a reader asking for the write lock fails in 0 ms, while a connection without a read lock waits the full 804 ms.
- **The Batch 2 constructor** (unchanged in Batch 2.1) created the file at its final path and converted it there. Concurrent creators collided exactly at that conversion.

## 4. Fix (structural; no delays, no retries, no weakened assertions)

- **`publishNewDatabaseFile()`.** A new database is built in a private temporary file in the same directory (mode 0600), switched to WAL, optionally initialized, closed, checked to be fully checkpointed and fsynced. It is then published with `link(2)`, which fails if the target exists; the loser keeps and opens the winner's file. Nothing half-initialized is ever visible at the target path.
- **`ensureWal()`.** An existing WAL file is never converted. A foreign non-WAL file that someone else has locked fails closed with an explicit message: it never pretends to have waited.
- **Rollback anchors** are created the same way, so they no longer convert visible files.
- **A second race the fix uncovered** (1/360 opens after the first part of the fix): the freshness check read "has no lineage" and "is empty" separately. A process anchoring the database in between made it look like data without lineage (`UNANCHORED`, fail closed). Both are now read from one snapshot. The anchor comparison stays outside that snapshot, so the Batch 2.1 consistent-view fix still holds.
- **Kept:** every transaction, rollback-guard, crash and multi-process guarantee. All earlier suites and mutants pass (section 7).
- **New requirement:** a filesystem with hard links (local POSIX). Otherwise opening fails closed with an explicit message.

**Regression tests (`test/sqlite/init.test.ts`, 9):**
- Deterministic:
  - the SQLite mechanism itself;
  - a new file appears only complete (already WAL, 0600, no temporary file left);
  - losing the publish race is harmless;
  - an existing database is opened without conversion while another connection holds the write lock;
  - the foreign non-WAL file fails closed;
  - the one-snapshot rule;
  - "another process grabs the lock the instant the file appears": it passes with the fix and **fails with the old in-place creation** (checked by reverting that one line in a temporary copy).
- Multi-process:
  - 10 processes × 8 rounds through the raw constructor;
  - 10 processes × 8 rounds through the full backend open: one lineage, one anchor, each migration once.
- Mutants: S31 (old in-place creation), S32 (overwrite on a lost race), S33 (no snapshot), S34 (silently ignore a refused conversion). All caught.

## 5. Migration 4: `admin_tokens` (schema only; issuing and verification is Batch 3)

- **Fields:** `id`, `org_id`, `user_id`, `token_hash`, `label`, `created_at`, `expires_at`, `revoked_at`, `revoked_by`, `last_used_at`.
- **Constraints:**
  - the hash is unique and exactly 64 lowercase hex characters;
  - a composite foreign key binds the token to a user **of its own organization**;
  - it must expire after it is created;
  - identity fields are immutable, and expiry can only be shortened;
  - revocation records who revoked it and is permanent;
  - rows are never deleted;
  - there is an index on `(org_id, user_id)`.
- **Checksum** `5807ded06af8b09f5abd4c7d8a3f047320a1174296dbcdbdb22dfda261000415`. Migrations 1-3 keep their pinned checksums.

**Tests (`test/sqlite/migration4.test.ts`, 7):**
- **Fresh install:** every constraint, including rejection of a cross-tenant token. Writes to the table are guarded writes.
- **Upgrade of a real Batch 2.1 database** (`test/fixtures/batch2.1-db`, written by the Batch 2.1 code via `repro/make-batch2.1-fixture.ts`; it holds a consumed approval, a pending approval, idempotency keys, 800 of spend, an UNKNOWN payment with its incident, a tainted session, two policy versions and the audit chain):
  - every row of every existing table is byte-identical, and migrations 1-3 are untouched;
  - migration 4 is one guarded write (generation +1; anchor consistent, nothing pending);
  - audit and policy chains verify, spend is 800, and the approvals keep their states;
  - the consumed approval cannot pay, `k-20` is refused as a duplicate, the UNKNOWN payment still blocks a retry, and **0 payments** are made;
  - a restart applies nothing.
- **Six processes upgrading at once, 3 rounds:** all succeed, migration 4 is recorded once, records are intact, the anchor is consistent, and verify is ok.
- **Backup taken before the upgrade:**
  - strict verify fails (`schema.pending [4]`, freshness `ROLLBACK`), and `allowStale` passes;
  - a read-only open refuses it explicitly;
  - CLI `restore` takes it from ROLLBACK to FRESH, with migration 4 applied during recovery, 2 orgs locked down, the consumed approval still CONSUMED, and enforcement `ORG_SUSPENDED` until reconciliation.
- **Older-schema verification:** a current but not-yet-upgraded database fails strict verify and passes `allowStale`. An **edited** migration fails even with `allowStale`.
- **An older build** (migrations 1-3) refuses an upgraded database and changes nothing.
- **Mutants:** S35 (no organization binding), S36 (revocation reversible), S37 (older schema accepted as current), S38 (edited migration treated as pending), S39 (upgrade outside the rollback guard). All caught.

**Frozen-migration test (authorized change, `test/sqlite/migrations.test.ts`).** Four lines changed:
- the list becomes `[1, 2, 3, 4]`, and migration 4's checksum is added (the 3 original pins are kept);
- the upgrade test expects `[2, 3, 4]`;
- the six-process race expects `[1, 2, 3, 4]`.

Its checksum changed from `d05b72a7…29cf7dc` to the value in HANDOFF section 16.

## 6. Commands executed: expected vs actual (final battery; each repeated run's log kept)

| Check | Expected | Actual |
|---|---|---|
| `npx tsc --noEmit` | exit 0 | **exit 0** |
| `npm test` ×3 | all pass | **173/173 ×3** (157 + 9 init + 7 migration 4) |
| `npm run test:sqlite` ×2 | 67/67 | **67/67 ×2** |
| Batch 2.1 test checksums | only the authorized change differs | **19 OK, 1 mismatch = `migrations.test.ts`** (authorized) |
| closure checksums (27 test files and fixtures) | all OK | **27/27 OK** |
| Batch 1 reproductions | 0/6 | **0/6 memory, 0/6 SQLite** |
| Batch 2.1 reproductions | 0/6 | **0/6** |
| Batch 2 restart evidence | identical | **identical** |
| D-5 reproduction | before > 0, after 0 | **before 6/320 and 3/360; after 0/320 and 0/480** |
| init ×5, migration4 ×3, migrations ×10 | green | **5/5, 3/3, 10/10** |
| multiprocess ×5, crash (`kill -9`) ×8, rollback multi-process ×5 | green | **5/5, 8/8, 5/5** |
| deterministic ×3, persistence ×3, transactions ×3, rollback ×2 | green | **3/3, 3/3, 3/3, 2/2** |
| mutation check, Batch 1 | none survived | **10/10 caught** |
| mutation check, SQLite (S1-S39) and deterministic-only pass | none survived | **39/39 caught; S1, S3, S7, S29 caught by deterministic tests alone** |
| external-payment harness (D-2) | unchanged | **32/32** |
| stray processes after the battery | 0 | **0** |
| clean extraction of the ZIP | as above | section 9 |

## 7. Benchmarks (one run each, file database, idle machine)

| Path | Batch 2.1 | closure |
|---|---|---|
| FULL full-path refund | 180/s | 166/s |
| FULL full-path read | 183/s | 166/s |
| NORMAL full-path refund | 235/s | 186/s |
| 4 processes FULL | 156/s | 125/s |

This is a further slowdown of roughly 8-20%. It is plausibly caused by the read snapshot that every unlocked freshness check now takes; that was not investigated or optimized. The rollback protection itself (Batch 2.1) is the larger cost; see BATCH2_1_FINAL_VERIFICATION_REPORT.md section 10.

## 8. Failures and mistakes during the closure (all reported)

1. **D-5 reproduced as expected:** section 2.
2. **The first part of the fix exposed the snapshot race:** 1/360 opens refused `UNANCHORED`. It was fixed and has a deterministic test.
3. **One of my tests opened the database fixture in place (read-only),** which left `-wal`/`-shm` files in the fixture directory. I found this in the files-changed review. The test now reads a copy, the stray files were removed, the fixture was checked intact (integrity ok, generation 41 = anchor generation 41, same transaction id, nothing pending), checksums were recomputed, and the whole battery was **restarted from scratch**.
4. **Leftover setup** in the pre-upgrade backup test was simplified before the final runs.
5. **Mutation tooling:** S3's pattern now occurs twice in `db.ts` (`tx()` and `recoveryTx()`). The script mutates the first, which is the intended `tx()`, as in Batch 2.1.
6. **No test failed** in the final battery.

## 9. Clean extraction of the delivered ZIP

A staging ZIP of this tree was extracted into an empty directory and checked from scratch:
- `npm install` (3 dev packages); `tsc` exit 0; **27/27 checksums OK**.
- `npm test` **173/173**; `npm run test:sqlite` **67/67**.
- Batch 1 reproductions **0 of 6**; Batch 2.1 reproductions **0 of 6**; D-5 check (8 processes × 20 rounds) **0/160** opens failed.
- After the full test run the fixture directory still holds only `aif.db`, `anchors/` and `fixture.json`.
- No stray processes.

The final ZIP differs from that staging ZIP only in this report section (compared file by file).

## 10. Remaining limitations

- **D-2:** AIF cannot guarantee exactly-once external payments. Re-confirmed 32/32.
- **The rollback anchor** is not tamper-proof (whoever can write the anchor directory can delete or forge it), works on a single host only, and must never be restored together with the database.
- **A hard-link-capable local filesystem is required.**
- **`admin_tokens` has no code yet** (Batch 3).
- **Performance cost of rollback protection** (section 7).
- **Inherited from earlier batches:** single host, power loss untested, `node:sqlite` experimental, per-process rate/loop/breaker/baseline state, unbounded growth, no encryption at rest, no key rotation, deployment-dependent bypass resistance.
- **No production-readiness or compliance claim.**

## 11. Decision

**Batch 2.1 is closed.**

| Defect | Evidence |
|---|---|
| D-1 | Batch 2.1: reproductions 6/6 before, 0/6 after, still 0/6 |
| D-3 | Batch 2.1: one key rule for library and CLI |
| D-4 | Batch 2.1: deterministic regression tests; the deterministic-only mutation pass still catches S1, S3, S7, S29 |
| D-5 | reproduced (6/320, 3/360), root-caused deterministically, fixed structurally (0/320, 0/480), 9 regression tests and 4 caught mutants |

Migration 4 is in place and verified: fresh install, a real-data upgrade with every record intact, concurrent upgrades, older backups, and downgrade refusal. The full regression is green: 173/173 ×3, 67/67 ×2, tsc clean, checksums OK except the one authorized change, 49/49 mutants caught across both checks, and all repeated multi-process and crash runs green.

D-2 remains a documented limitation, not a defect of this batch.

## 12. Batch 3 starting checkpoint

HANDOFF.md section 2.2-H lists the exact commands and expected numbers. The resume prompt is in HANDOFF section 16.
