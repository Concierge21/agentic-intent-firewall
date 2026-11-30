# BATCH 5 — Final validation, documentation and release packaging: release report

**Project:** Agentic Intent Firewall (AIF) enforcement core, v0.1.0. **Batch:** 5 only. **Starting checkpoint:** `aif-enforcement-core-batch4-candidate.zip`, sha256 `87034f395488956d1599fa84c3595ee29ace1b8e72a5ab982158fc4c4081e1bd` (verified, unchanged). **Release archive:** `aif-enforcement-core-final.zip`; its sha256 is recorded in `SHA256SUMS-final.txt` and the delivery message (an archive cannot contain its own hash). Detail: HANDOFF.md, "Batch 5 record" (5-A..5-H).

**What this report is not:** not an independent security review, not a compliance statement, and not a claim of complete security or production readiness. Every result below comes from a command that was executed; the logs are in `aif-final-evidence.zip`.

## 1. Outcome
**Batch 5 acceptance conditions met:** the final ZIP was created, its sha256 recorded (`SHA256SUMS-final.txt`), and the ZIP itself passed clean-extraction verification (section 5).
- Starting checkpoint verified (sha256 exact) and its baseline reproduced in full before any change.
- Final validation: every test and check passed — `tsc` strict exit 0; `npm test` 316/316 three times; `test:sqlite` 67/67 twice; the concurrency, multi-process, crash, persistence and security suites repeated 2-3 times; restart persistence; 98 mutants caught, none survived; benchmarks run. No failure, no defect, no fix.
- Documentation: README rewritten by topic; `.env.example` added; HANDOFF updated with the release state and the recommended next phase.

## 2. Deviations from the Batch 4 candidate
Documentation and packaging only: `README.md` rewritten by topic; new `.env.example` (safe template, no secrets) and `.gitignore`; `HANDOFF.md` (Batch 5 chapter, header, 4-I marked done, section 16 resume instructions); this report. **No change** to `src/`, `test/`, `bench/`, `repro/`, migrations, `package.json`, `package-lock.json` or `tsconfig.json` (recursive diff, section 5). No test added, removed, skipped or modified; no defect found.

## 3. Project structure (release archive, top directory `aif/`)
```
aif/
  .env.example  .gitignore  package.json  package-lock.json  tsconfig.json
  README.md  HANDOFF.md  BATCH5_RELEASE_REPORT.md  BATCH4_SECURITY_VALIDATION_REPORT.md
  BATCH3_VERIFICATION_REPORT.md  BATCH2_FINAL_VERIFICATION_REPORT.md  BATCH2_1_FINAL_VERIFICATION_REPORT.md  BATCH2_1_CLOSURE_VERIFICATION_REPORT.md
  src/            adapters approvals audit auth-store backend baseline cli config containment crypto dlp executions gateway
                  impact index injection keys policy ports provenance registry risk scorecard server-main types (.ts)
  src/auth/       admin-auth kdf-worker password
  src/http/       index ratelimit server validate
  src/sqlite/     anchor db index migrations stores
  test/           advanced concurrency enforcement executions keys (.test.ts), helpers.ts
  test/auth/      password.test.ts
  test/http/      auth cli execution loginload multiprocess rbac restore security (.test.ts), harness.ts, mp.ts
  test/security/  authz concurrency failure input-ai (.test.ts)
  test/sqlite/    crash deterministic init migration4 migration5 migrations multiprocess persistence rollback-multiprocess
                  rollback stores transactions (.test.ts), barrier.ts, mp.ts, rb.ts, stampede.ts
  test/support/   sqlite-default.ts
  test/workers/   auth-worker chaos-worker http-server-worker init-worker rollback-worker worker (.ts)
  test/fixtures/  batch2.1-db/, batch2.1-closed-db/ (synthetic databases + anchors + fixture.json)
  bench/          bench bench-sqlite bench-http bench-password (.ts)
  repro/          batch1-repro batch2-repro batch2_1-repro d5-repro make-batch2.1-fixture make-batch2.1-closed-fixture (.ts),
                  mutation-check mutation-check-sqlite mutation-check-http mutation-check-batch4 (.py), RESULTS-*.txt
37 source files, 30 test files (316 tests), 5 migrations; 116 files in total.
```

## 4. Tests and checks
**Test counts:** original baseline 39 tests (historical; not the acceptance count). Batch 4 candidate: **316** (`npm test`) + 67 (`npm run test:sqlite`). Batch 5 added **0**; final: **316 + 67**.

| Command (on a clean extraction, after `npm ci`; `AIF_ANCHOR_DIR=$(mktemp -d)`) | Baseline (Batch 4 candidate, before any change) | Final validation (release staging ZIP) |
|---|---|---|
| `npm ci` | exit 0 | exit 0, 0 vulnerabilities |
| `npx tsc --noEmit` (strict) | exit 0 | exit 0 |
| `npm test` ×3 | 316/316 ×3 | 316/316 ×3 |
| `npm run test:sqlite` ×2 | 67/67 ×2 | 67/67 ×2 |
| `sha256sum -c` of the section-16 list | 51/51 OK | 51/51 OK |
| migration checksums 1-5 | unchanged | unchanged |
| `node repro/batch1-repro.ts .` (memory; SQLite) | 0 of 6; 0 of 6 | 0 of 6; 0 of 6 |
| `node --no-warnings repro/batch2-repro.ts` (restart evidence) | SQLite keeps agent, taint, approval, ledger, spend, audit; duplicate retry `DUPLICATE_OPERATION`, replay `TOKEN_REPLAYED` (memory forgets everything) | same |
| `node --no-warnings repro/batch2_1-repro.ts .` | 0 of 6 | 0 of 6 |
| `node --no-warnings repro/d5-repro.ts . 8 20 db` | 0/20 rounds, 0/160 opens | 0/20 rounds, 0/160 opens |
| `test/security/concurrency.test.ts` ×3 (4-process kill -9 chaos, races) | 4/4 ×3 | 4/4 ×3 |
| `test/security/failure.test.ts` ×3 | 15/15 ×3 | 15/15 ×3 |
| `test/security/authz.test.ts` ×3 | 12/12 ×3 | 12/12 ×3 |
| `test/security/input-ai.test.ts` ×3 | 15/15 ×3 | 15/15 ×3 |
| `test/http/multiprocess` ×3 / `restore` ×2 / `execution` ×2 / `loginload` ×2 | 7/7, 3/3, 18/18, 5/5 | 7/7, 3/3, 18/18, 5/5 |
| `test/sqlite/multiprocess` ×3 / `crash` ×3 / `rollback-multiprocess` ×2 / `persistence` ×3 / `migrations` ×2 / `init` ×2 | 10/10, 5/5, 5/5, 15/15, 6/6, 9/9 | 10/10, 5/5, 5/5, 15/15, 6/6, 9/9 |
| `python3 repro/mutation-check.py` | 10 caught, 0 survived | 10 caught, 0 survived |
| `python3 repro/mutation-check-sqlite.py` (incl. deterministic-only pass) | 43 caught, 0 survived | 43 caught, 0 survived |
| `python3 repro/mutation-check-http.py` | 29 caught, 0 survived | 29 caught, 0 survived |
| `python3 repro/mutation-check-batch4.py` | 16 caught, 0 survived | 16 caught, 0 survived |
| benchmarks (`bench.ts`, `bench-sqlite.ts`, `bench-http.ts`, `bench-password.ts`) | exit 0 | exit 0 (figures: README section 5) |
| documented-setup smoke test (`smoke.sh`, evidence archive) | — | pass (see below) |
| stray worker processes afterwards | none | none |

**Documented-setup smoke test** (`smoke.sh` in the evidence archive; temporary directories, synthetic password): copies `.env.example` with temporary paths, generates a 0600 key file, `node --env-file=.env src/cli.ts bootstrap`, starts `src/server-main.ts`, then: health 200; login as SUPER_ADMIN; wrong password 401; session OK; no token 401; status OK; audit verify OK; SIGTERM → server exit 0; **restart** → the earlier token is still valid, login works, both `auth.login.succeeded` audit entries persisted; logout → token refused (401); `cli.ts verify` exit 0; `backup` + `verify --allow-stale` exit 0; the password and the token secret occur 0 times in the database, the backup (including its -wal/-shm) and both server logs; database, anchor and backup files 0600, anchor directory 0700.

## 5. Clean-extraction verification of the final ZIP
`aif-enforcement-core-final.zip` was extracted into an empty directory and verified there (logs `logs/final/` in the evidence archive): `npm ci` from the lockfile exit 0; `scan.sh` on the archive and its extraction: every required file present, no prohibited path, the only secret-like strings are the synthetic fixture keys (5-E); `npx tsc --noEmit` exit 0; `npm test` 316/316; `npm run test:sqlite` 67/67; section-16 checksums 51/51 OK; migration checksums 1-5 unchanged; persistence and recovery after restart: `test/sqlite/persistence.test.ts` 15/15, `test/sqlite/crash.test.ts` 5/5, `test/sqlite/migrations.test.ts` 6/6, `test/http/restore.test.ts` 3/3, `repro/batch2-repro.ts` (SQLite keeps everything, memory forgets); the documented-setup smoke test passed again; a recursive diff against the extracted staging ZIP shows exactly `README.md` and `HANDOFF.md` differing (results filled in) and `BATCH5_RELEASE_REPORT.md` added. The archive's sha256 is in `SHA256SUMS-final.txt`.

## 6. Benchmarks
Environment: Node 22.23.4, npm 10.9.9, SQLite 3.53.4, linux/x64, 2 vCPU Intel Xeon @ 2.10 GHz, 8 GB RAM, cloud VM, databases in `/tmp`, nothing else running, clean extraction of the release staging ZIP.

| Path | p50 | p99 | throughput |
|---|---|---|---|
| in-process memory: authorize only (read), `bench.ts`, 20,000 calls | 0.051 ms | 0.208 ms | 13,684/s |
| in-process memory: authorize + token verify + adapter | 0.091 ms | 0.316 ms | 8,132/s |
| engine, SQLite `:memory:`: full-path refund (`bench-sqlite.ts`) | 0.405 ms | 1.314 ms | 2,205/s |
| engine, SQLite file `NORMAL`: full-path refund | 3.538 ms | 15.673 ms | 233/s |
| engine, SQLite file `FULL` (default): authorize only (read) | 2.250 ms | 6.655 ms | 398/s |
| engine, SQLite file `FULL`: full-path read / refund | 5.522 / 4.720 ms | 14.768 / 16.905 ms | 157 / 197/s |
| engine, SQLite `FULL`, 1 / 2 / 4 processes on one file (full-path reads, total) | | | 133 / 141 / 173/s |
| HTTP, memory: `POST /v1/agent/submit` refund (`bench-http.ts`, keep-alive, loopback) | 0.71 ms | 3.13 ms | 1,152/s |
| HTTP, SQLite `FULL`: `POST /v1/agent/submit` refund | 5.72 ms | 16.64 ms | 154/s |
| HTTP: `GET /v1/health` memory / SQLite | 0.28 / 0.47 ms | 1.21 / 0.76 ms | 2,929 / 2,007/s |
| Argon2id verify (m=19,456 KiB, t=2, p=1), one worker thread (`bench-password.ts`) | 239 ms | (p95 254 ms) | 4.45/s with 16 concurrent; event-loop max lag 5.0 ms (66.9 ms if run on the main thread) |

Writes are serialized: more processes add contention, not throughput. Expect up to ~2x run-to-run noise on a shared VM; measure on the real disk before relying on any figure. The <50 ms decision-path target is met in this sandbox.

## 7. Implemented security features (tested; adapters are mocks)
- Agent authentication (hashed API keys, timing-safe), org kill switch, agent suspension/revocation/rotation, session binding and owner scope, default-deny tool grants.
- Strict argument schemas, amount bounds (`MAX_AMOUNT`), syntactic SSRF guard (internal names, trailing dots, private/reserved IPv4, IPv6 incl. IPv4-embedding forms), DLP patterns, every-recipient destination trust.
- Deterministic, versioned, hash-chained policy (BLOCK wins), transparent risk score, taint of untrusted content with default rules holding money, network and external messages for a human and blocking export/delete.
- Approvals bound to the exact operation, single use, expiry, separation of duties across all of a requester's credentials.
- Execution ledger with atomic claims, replay guard, idempotency keys, daily spend reservations, UNKNOWN on timeout (never released or retried automatically), late-result reconciliation and conflict incidents, crash recovery to UNKNOWN.
- Signed hash-chained audit with redaction; incidents; circuit breaker; loop and rate containment (per process).
- SQLite: `BEGIN IMMEDIATE` transactions, compare-and-set winners, frozen checksummed migrations, multi-process safety on one host, rollback protection with an external anchor, backup/verify/restore/lockdown.
- HTTP API: declared access per route, engine-side RBAC, tenant isolation (cross-tenant = 404), strict input validation and limits, security headers, exact-origin CORS, timeouts, graceful shutdown, no secrets in logs.
- Administrator auth: Argon2id in worker threads (unaudited implementation), shared atomic login throttle, uniform failures, HMAC-hashed tokens, permanent revocation, restore lockdown revokes all tokens.

## 8. What was tested how
- **Passed (executed here):** everything in sections 4 and 5.
- **Tested with mocks / synthetic data only:** all adapter calls (payments, email, CRM, HTTP fetch); provider idempotency behavior (mock modes A/B); prompt-injection and malicious tool output (synthetic text); multi-process and crash behavior on one host, local disk.
- **Not tested:** real providers; MCP response poisoning, malicious MCP servers, tool poisoning (no MCP adapter exists); DNS-based SSRF, rebinding, redirects; TLS / reverse proxy; multi-host; PostgreSQL; power loss; LLM intent judge; large-scale DoS; coverage-guided fuzzing; timing side channels; other Node versions and operating systems.
- **Unverified assumptions:** network isolation of protected systems; correct `outputTrust` labels in the tool catalog; protection of the anchor directory and signing key; administrators verify the provider before resolving UNKNOWN (D-2); correctness and side-channel safety of `@noble/hashes` Argon2 beyond known-answer tests; `node:sqlite` stability on the deployment Node version; SQLite `synchronous=FULL` power-loss durability.

## 9. Known vulnerabilities and limitations
D-2 (no exactly-once external payments: a wrong FAILED reconciliation with a non-idempotent provider can charge twice); late-success detection is in-process only; regex injection detection is bypassable; coarse taint relying on trust labels; pattern-based DLP misses encoded/spaced data; SSRF guard does not resolve DNS; Batch 4 default rules reach only newly published policies; per-process rate/loop/breaker/edge limits; single host and single symmetric key, no rotation, no encryption at rest; experimental `node:sqlite`; rollback anchor not tamper-proof; unaudited Argon2, no MFA/SSO, lockout as DoS, restore brings back old passwords; no in-process TLS; duplicate JSON keys undetected; sub-micro amounts round to zero; memory backend has no rollback and no persistence. Full list: README section 9, HANDOFF 4-F and 3-M.

## 10. Incomplete and unimplemented features
Dashboard; any real adapter or notifier (payments, email, Slack, Teams, GoHighLevel, n8n, Make, MCP/WebMCP); DNS-pinning HTTP adapter; in-process TLS; PostgreSQL/Redis/multi-host/replication; persisted rate/loop/baseline state; OpenAPI; MFA/SSO; cookie sessions and CSRF; approval delegation; CRITICAL override workflow; incident notification; retention, encryption at rest, key rotation; compliance evidence. No `LICENSE` file is included (none was ever provided; the owner must choose one before distribution).

## 11. Final HANDOFF.md state
HANDOFF.md header: "Batch 5 COMPLETE: final validation, documentation and release packaging"; no next batch started; recommended next phase in 5-G (independent security review; tested deployment hardening; one real integration in a provider sandbox with provider-side idempotency and a DNS-pinning HTTP adapter; then the dashboard). Section 16 holds the resume prompt for the next phase and the 51 pinned test-file checksums.

## 12. Deliverables
- `aif-enforcement-core-final.zip` — the release archive (this tree).
- `aif-final-evidence.zip` — all logs (baseline, staging battery, final clean-extraction verification) and the scripts used (`battery.sh`, `smoke.sh`, `scan.sh`).
- `BATCH5_RELEASE_REPORT.md`, `HANDOFF-final.md` (copy of this tree's `HANDOFF.md`, renamed so the earlier `HANDOFF.md` in the outputs folder stays unchanged), `SHA256SUMS-final.txt` (sha256 of every Batch 5 deliverable and of the unchanged earlier archives).
- Earlier deliverables are unchanged.
