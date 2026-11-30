# AIF test evidence index (Session 1)

**Environment (all runs).**
- Linux VM, 2 vCPU (Intel Xeon @ 2.10 GHz), 7 GB RAM;
- Node v22.23.4; npm 10.9.9; TypeScript via `npx tsc` (lockfile versions); `@noble/hashes` 2.4.0;
- single host; in-memory and SQLite (`node:sqlite`) backends.

**Workspace.** `/home/claude/aif-completion-a855C7`. Logs are in `evidence/session1/`. **Everything is same-agent evidence.**

| # | What | Exact command (from `repo/aif` unless stated) | Source | Count | Result | Limitations |
|---|---|---|---|---|---|---|
| E1 | Baseline regression on unmodified 7.4 | `npm test` | `567d55f` (`baseline-7.4`) | 355 | **355 pass, 0 fail** (296 s) | — |
| E2 | Baseline type check | `npx tsc --noEmit` | `567d55f` | — | exit 0 | — |
| E3 | Baseline SQLite-default subset | `npm run test:sqlite` | `567d55f` | (log) | exit 0 | — |
| E4 | P3b and P3c on the **unmodified 7.4** `password.ts` | `node --test test/completion/password-queue.test.ts`, in a temporary copy of the baseline (since restored; its manifest re-verified) | 7.4 | 2 | **2 pass**. Measured 1519 ms against a 1500 ms deadline, and 2258 ms against 2250 ms. **This falsifies the R17 "one deadline late" prediction** | P3c did not trigger the expired-acquisition path |
| E5 | P3b and P3c on the fixed file | the same | `139de4d` and later | 2 | 2 pass; queued@0 refused at 1503 ms | timing-dependent; slack 400 ms |
| E6 | Regression run 1 (first integration) | `npm test` | uncommitted | stopped (a hang in the HTTP tests from changed behaviour) | 24 or more failures, all from intended behaviour changes | superseded |
| E7 | Regression run 2 | `node --test --test-timeout=120000 "test/**/*.test.ts"` | `8cab5c3` | 372 | 357 pass, 15 fail (pins and migration lists) | superseded |
| E8 | **Regression run 3 (full suite)** | the same | **`fba2471`** | **372** | **372 pass, 0 fail** (309 s) | the test-change register below lists every changed test |
| E9 | SQLite-default subset | `npm run test:sqlite` | `fba2471` | 67 | **67 pass** | — |
| E10 | New completion tests | `node --test test/completion/gateway-hardening.test.ts` | the HEAD of Session 1 | 18 | 18 pass | — |
| E11 | Mutation check of the Session 1 controls | `scripts/mutate-s1.sh` (workspace root) | the HEAD of Session 1 | 16 mutants | **16 / 16 killed** after the tests for M8, M11 and M14 were added. In the first run M8, M11, M14 and M16 survived. M16's survival was a defective mutant (fixed) | focused test files only, not the full suite |
| E13 | **Final full suite at the `completion-s1` code** | `node --test --test-timeout=120000 "test/**/*.test.ts"` | `4d5330a` (later commits change only `completion/` documents) | **375** | **375 pass, 0 fail** (312 s) | — |
| E12 | Latency (preliminary) | `N=5000 node bench/bench.ts` on 7.4 (worktree `repo/aif-7.4-wt`) and on Session 1 | `567d55f` and the HEAD of Session 1 | 3 × 5000 each | full path p50 / p95 / p99: 7.4 = 0.133 / 0.242 / 0.338 ms; S1 = 0.312 / 0.530 / 2.079 ms | **not criterion-13 evidence**: single process; in-memory; limits raised to 1e9 by the bench; no maximum reported; zero-latency simulated adapters; the S1 path now includes redaction and taint ingestion |

## Test-change register (existing 7.4 tests changed in Session 1)

Each change follows an intended security change. **No assertion was relaxed to accept weaker behaviour.**

| File | Change | Why |
|---|---|---|
| `test/helpers.ts` | six helper tools labelled `outputTrust: 'TRUSTED_SYSTEM'` | DEC-S1-03: unlabelled output is now untrusted. The fixtures state trust explicitly; `read_email` and `fetch_url` stay untrusted |
| `test/executions.test.ts`, `test/security/failure.test.ts`, `test/enforcement.test.ts`, `test/http/*.ts`, `test/workers/*.ts` | `providerClass: 'P2'` on the `mode: 'live'` test doubles | DEC-S1-11: undeclared live providers are held for financial operations. These doubles test timeout and UNKNOWN semantics |
| `test/enforcement.test.ts` (DLP, SSRF tests) | PII to an unlisted domain: REQUIRE_APPROVAL became BLOCK. A public unlisted URL: EXECUTED became DENIED, plus a new allowlisted EXECUTED case | DEC-S1-08, **stricter** |
| `test/security/input-ai.test.ts` | B4-F2: breaker threshold raised (the subject is classification, not breaker behaviour). B4-F3: a paraphrase the detector still misses; unlisted destinations now BLOCK; allowlisted ones still need approval. Injection test: three **LIMITATION pins flipped to "now detected"**. DLP test: the encoded-PII pin flipped to detected; the card to an unlisted domain is now DENIED | closed limitations; **stricter** |
| `test/sqlite/migrations.test.ts`, `migration4.test.ts`, `migration5.test.ts` | migration lists extended with 6; checksum of migration 6 pinned; guarded-write counts are now one per pending migration | DEC-S1-15 |

## Source documents used (hashes recomputed in Session 1)

| Document | SHA-256 |
|---|---|
| 7.4 release zip | `5d94457954f60f564407fca7f535c937ecf761198e115d169242df99b15f907a` |
| R17 archive | `51e5a75b06ad4fb07fb0d7220fed2d4fdac1f154157613a44400a15820f7a01e` (verified in the R17 review) |
| R17RD zip | `b438bc523e8841baa7054d886862d4ec75dec6bc8f14735a2c2e05d3d4b8cd35` |
| Criteria decomposition | `/mnt/user-data/outputs/AIF_CHECKLIST_TRACEABILITY_MATRIX.md` (hash in `AIF_RELEASE_MANIFEST_SHA256.txt`) |
