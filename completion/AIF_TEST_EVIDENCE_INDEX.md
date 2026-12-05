# AIF test evidence index (Sessions 1 and 2)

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

---

## Session 2 (2026-12-01)

Logs in `evidence/session2/`. The canonical copy of this index is `state/`; the copy committed at `completion-s2-rc2` predates rows S2-E15 and S2-E16. Same environment as Session 1 (Node v22.23.4, 2 vCPU Xeon @ 2.10 GHz, single host) plus `@modelcontextprotocol/sdk` **1.32.2** (pinned; 95 packages in the lockfile). **Everything is same-agent evidence.**

| # | What | Exact command (from `repo/aif` unless stated) | Source | Count | Result | Limitations |
|---|---|---|---|---|---|---|
| S2-E1 | Session 1 verification: full suite | `node --test --test-timeout=120000 "test/**/*.test.ts"` | `completion-s1` | 375 | **375 pass** (`verify-s1-full-suite.log`) | — |
| S2-E2 | Session 1 anchors re-checked | 7.4 zip SHA-256; tags; `baseline/aif` manifest; Session 1 archive SUMS (`final-s1-anchor-check.log`) | — | 173 files | **all OK** | — |
| S2-E3 | Regression runs 1–5 during integration | the same | uncommitted / intermediate | 376–385 | 307 → 344 → 369 → 384 → **385 pass** | superseded; failures were intended behaviour changes (mandatory contracts and ids) and fixture updates |
| S2-E4 | Final regression attempt 1 | the same | `c226dd2` | 402 | 400 pass, 2 fail (RBAC: AUDITOR could POST a checkpoint; SoD fixture on SQLite) | defects D-S2-2, D-S2-4 |
| S2-E5 | Final regression attempts 2–3 | the same | `f714603`, `1601e12` | 402 | 401 pass, 1 fail each (multi-process same-key test; chaos coverage check) | intermittent; D-S2-6 |
| S2-E6 | **Final regression (RC)** | the same | **`cee9250`** | **402** | **402 pass, 0 fail** (`regression-s2-final4.log`) | single run; timing-sensitive multi-process tests passed |
| S2-E7 | **SQLite-default subset (RC)** | `npm run test:sqlite` | `cee9250` | 67 | **67 pass** (`regression-s2-sqlite-final4.log`) | — |
| S2-E8 | **Type check (RC)** | `npx tsc --noEmit -p .` | `cee9250` | — | exit 0 (`typecheck-s2-final4.log`) | — |
| S2-E9 | **Mutation, Session 2 controls + 7.4 controls** | `scripts/mutate-s2.sh` (workspace root) | `cee9250` | 26 | **24 killed, 2 survived** (`mutation-s2-final.log`) | targeted, hand-written mutants; survivors B01, B03 are equivalent at the system level (DEC-S2-14) |
| S2-E10 | Mutation history | the same | earlier | 26 | run 1: 21 killed (S33, S34, B01, B03, B04 survived); tests added; S33 needed a second fix (`mutation-s2-run1.log`) | — |
| S2-E15 | Clean-clone reproduction of `completion-s2-rc1` | `git clone <bundle>; npm ci; tsc; full suite; test:sqlite` in a `mktemp -d` directory | `3ba7839` | 402 | **392 pass, 10 fail** (`reproducible-build-rc1-clean-clone-FAILED.log`): fixture databases not in git | defect D-S2-7; rc1 superseded |
| S2-E16 | **Clean-clone reproduction of `completion-s2-rc2`** | the same | **`1636444`** | 402 + 67 | **402 pass; 67 pass; tsc exit 0; source tree identical; SDK lock 1.32.2** (`reproducible-build-rc2-clean-clone.log`) | same host, same Node; not a second machine |
| S2-E11 | Latency, production defaults | `node bench/latency-s2.ts` | session2 | 3000 / 2000 / 4x1000 | see below (`latency-s2.jsonl`) | zero-latency simulated adapters; one 2-vCPU host |
| S2-E12 | DLP corpus | part of the full suite (`test/completion/dlp-corpus.test.ts`) | `cee9250` | 189 + 63 + 14 | 0 leaks; 0 auto-executed; 0 false positives | synthetic values; small benign corpus; split values not detected (pinned) |
| S2-E13 | MCP integration | part of the full suite (`test/completion/mcp-gateway.test.ts`) | `cee9250` | 2 | pass: official SDK client ↔ separate gateway process | one client; no LLM agent |
| S2-E14 | Provider verification suite | part of the full suite (`test/completion/provider-boundary.test.ts`) | `cee9250` | 8 | pass | **stubs only** |

### Latency (S2-E11), milliseconds, AIF overhead only

| Backend | Processes x concurrency | n | p50 | p95 | p99 | max | throughput /s | unexpected denials |
|---|---|---|---|---|---|---|---|---|
| memory | 1 x 1 | 3000 | 0.26 | 0.45 | 1.41 | 4.1 | 3314 | 0 |
| memory | 1 x 8 | 3000 | 1.80 | 3.35 | 4.50 | 5.5 | 4033 | 0 |
| memory | 1 x 32 | 3000 | 6.76 | 10.32 | 13.48 | 13.6 | 4356 | 0 |
| sqlite (WAL) | 1 x 1 | 2000 | 4.56 | 7.69 | 9.85 | 27.2 | 201 | 0 |
| sqlite (WAL) | 1 x 8 | 2000 | 37.28 | 51.67 | **61.62** | 90.1 | 206 | 0 |
| sqlite (WAL) | 1 x 32 | 2000 | 152.82 | 196.53 | **215.42** | 225.6 | 203 | 0 |
| sqlite (WAL) | 4 x 8 | 4 x 1000 | 73–89 | 413–518 | **920–1148** | up to 1688 | about 55 each | 0 |

Limits were production defaults (rate 60/min/agent, loop 5, breaker 5), spread over enough agents that no request was legitimately limited.

---

## Session 3 (2026-12-01 work, resumed and completed 2026-12-05)
Logs in `evidence/session3/`. Same host and toolchain. **Same-agent evidence.**

| # | What | Commit | Result | Log |
|---|---|---|---|---|
| S3-E1 | Initial verification (anchors, archives, tags) | RC2 | all OK | `s3-initial-verification.log` |
| S3-E2 | Suite at the last 2026-12-01 commit | `179efb7` | **449/454** (5 restore tests: D-S3-6) | `full-suite-179efb7.log` |
| S3-E3 | Latency before (RC2, Dec 1), RC2 control (Dec 5), after ×2 | `1636444`, `18301b1` | see `AIF_PERFORMANCE_REPORT.md` | `latency-*.jsonl` |
| S3-E4 | Latency experiments E-S3-1, E-S3-2 (reverted) | `18301b1`+patch | no gain | `latency-experiment-*` |
| S3-E5 | Bottleneck profiling | `18301b1` | flush 83% of worker wall time; CPU per request ×2 across processes | `profile-sqlite-*.log` |
| S3-E6 | Mutation, 84 mutants (quoted sets) | `c692f14` | 76 killed, 7 survived, 1 not applied | `mutation-s3-final.log` |
| S3-E7 | Mutation re-run after new tests | `6b21a1d` | S31, X13, X16, X21 killed; X18 survived (layered) | `mutation-s3-rerun-survivors.log` |
| S3-E8 | Sandbox, namespaces, real agent + Python client | `6b21a1d` | 13/13 bypass blocked; 3 provider effects; audit ok | `agent-sandbox-run5-namespaces/` |
| S3-E9 | Sandbox, Docker | `6b21a1d` | the same | `agent-sandbox-run6-docker/` |
| S3-E10 | Gate: full suite / SQLite / tsc | `6b21a1d` | **463/463, 67/67, exit 0** | `gate-6b21a1d.log` |
| S3-E11 | Final anchors and earlier archives | — | all OK | `s3-final-anchor-check.log` |
| S3-E12 | **Clean-clone reproduction of `completion-s3-rc1`** | RC | see log | `reproducible-build-s3-rc1-clean-clone.log` |
| S3-E13 | Secret and address scan of the package | RC | see log | `secret-scan-s3-rc1.log` |
