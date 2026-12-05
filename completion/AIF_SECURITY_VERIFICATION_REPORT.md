# AIF security verification report (Session 3 release candidate)

**Same-agent verification. Not an independent review. Not a certification.** Commit and hashes: `AIF_RELEASE_MANIFEST_SHA256.txt`. Logs are under `evidence/session3/`.

## 1. Final verification gates (mandate Part 16)
| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | Complete test suite | **463/463 pass** at `6b21a1d` (code identical to the RC) | `full-suite-6b21a1d.log` |
| 2 | SQLite-specific suite | **67/67** | `sqlite-suite-6b21a1d.log` |
| 3 | Type checking | `tsc --noEmit` exit 0 | `tsc-6b21a1d.log` |
| 4 | Clean database migration | pass (`sqlite/init`, `migrations`: 1–7 on an empty file, checksums pinned) | full-suite log |
| 5 | Upgrade from verified baseline | pass (`migration4`, `migration5`: real Batch 2.1 fixture databases byte-identical to the 7.4 manifest → 1–7; six-process concurrent upgrade) | full-suite log |
| 6 | Clean archive extraction | pass | `reproducible-build-s3-rc1-clean-clone.log` |
| 7 | Reproducible installation | `npm ci` from the lockfile in the clean clone | same |
| 8 | Security regression | pass (authz, enforcement, input-ai, failure, gateway-hardening, session2-enforcement, criteria-negative) | full-suite log |
| 9 | Adversarial tests | pass (DLP corpora, injection families, bypass probe 13/13 blocked in both sandbox modes, chaos and concurrency) | full-suite log; sandbox runs 5–6 |
| 10 | Mutation tests | 84 mutants: **80 killed, 4 survived** (3 layered with per-layer proof or a documented race, 1 equivalent) | `AIF_MUTATION_REPORT.md` |
| 11 | Performance tests | run; **criterion 13 FAILS** on the multi-process row | `AIF_PERFORMANCE_REPORT.md` |
| 12 | Multi-process tests | pass (8-process idempotency, rollback multi-process, chaos, keyring second process) | full-suite log |
| 13 | MCP integration | pass (TS SDK client, Python SDK client, real LLM agent; namespaces and Docker) | `AIF_MCP_INTEGRATION_REPORT.md` |
| 14 | DLP leakage | 0 leaks in 189 + 117 supported-shape cases; unsupported shapes **measured as false negatives** | `AIF_DLP_VERIFICATION_REPORT.md` |
| 15 | False positives | 0/14 (S2 corpus); **21/3,200 (0.66%)** on the S3 benign corpus | same |
| 16 | Replay and idempotency | pass (EIJ, stored outcome, derived ids, 8-process same key, approved-refund replay paid once) | full suite; sandbox |
| 17 | Authorization and RBAC | pass (47 admin routes × 5 roles; AUDITOR read-only) | `http/rbac.test.ts` |
| 18 | Secret scanning | no private keys, cloud keys, tokens or the owner's addresses in the package or the bundle history | `secret-scan-s3-rc1.log` |
| 19 | Baseline integrity | 7.4 zip hash matches; `baseline/aif` 173/173 files match | `s3-final-anchor-check.log` |
| 20 | Previous archive integrity | Session 1 and Session 2 RC2 SUMS verify; earlier outputs unchanged | same |

## 2. Failures found and fixed during Session 3
| # | Defect | Found by | Fix |
|---|---|---|---|
| D-S3-1 | Authorization claimed a token before checking that the token key could sign | keyring tests | fail before claim |
| D-S3-2 | Stored-outcome replays skipped org-term redaction | replay tests | stored outcome = delivered value; replays re-apply terms |
| D-S3-3 | Deferred anchor confirmation broke rollback classification | rollback tests | reverted |
| D-S3-4 | MCP calls got random request ids (retries became new requests) | sandbox | derived ids |
| D-S3-5 | Sandbox inherited host credentials | sandbox run 1 | `env -i` |
| **D-S3-6** | Five restore tests not updated for key invalidation (5 suite failures at `179efb7`) | resume regression | each asserts key refusal **and** the kill switch with a re-issued key |
| **D-S3-7** | Interrupted mutation run left `src/egress.ts` mutated | resume after environment restart | restored; trap added to the harness |
| **D-S3-8** | Mutation harness ran only the first file of multi-file test sets | K03 surviving a killing test | quoted; affected mutants re-run |

## 3. What this report does not establish
- independent review (EB-3, EB-4);
- cross-host behaviour (EB-1);
- real provider behaviour (EB-2);
- production operation.

Every PASS in the acceptance register is a **development** status.
