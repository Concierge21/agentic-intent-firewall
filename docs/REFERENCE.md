# AIF: technical reference of the enforcement core

> **Moved here from the README on 2026-12-24.** Written for Batch 5, before the dashboard, MCP gateway, connectors, agent rooms and boundary existed. Configuration, database, API and error behavior below still describe the core. Test counts, "not implemented" lists and figures are from that time. Where it differs, the newer documents win: [README](../README.md), [platform documents](platform/README.md), [security findings](../SECURITY_FINDINGS.md).

> "Trust AI to Act. Never Trust It to Act Unchecked."

AIF is an enforcement layer that sits between AI agents and the business systems they act on. An agent never calls a protected system directly: it asks AIF, AIF decides (allow, hold for a human, or block), records the decision in a signed audit chain, and only then executes the operation through a controlled adapter.

**Status (Batch 5 release, `aif-enforcement-core-final.zip`):** a working, tested enforcement engine with an in-memory or SQLite backend, rollback protection for the database, and an authenticated HTTP API. **It is not a deployable product.** There are **no real integrations** (only simulated and "unconfigured" adapters), no dashboard, no in-process TLS, single host only. No compliance, complete security or production readiness is claimed. It was built standalone: no existing codebase was ever provided, so nothing here has been integrated with one.

Contents: [1 Architecture](#1-architecture-and-enforcement-flow) · [2 Security boundaries](#2-security-boundaries-and-trust-assumptions) · [3 Install](#3-installation-and-setup) · [4 SQLite](#4-sqlite-configuration-migrations-backup-and-restore) · [5 Tests](#5-tests-type-check-and-benchmarks) · [6 HTTP API](#6-http-api-endpoints-and-authentication) · [7 Admin auth, RBAC, tenants](#7-administrator-authentication-rbac-and-tenant-isolation) · [8 Approvals, execution, audit](#8-approval-execution-and-audit-behavior) · [9 Limitations](#9-known-limitations-and-security-risks) · [10 Not implemented](#10-not-implemented) · [11 History](#11-build-history)

---------------------------------------------------------------------------------------------------

> **To use AIF on your own computer, start with [host/README.md](host/README.md).** The rest of this file is for developers and operators.

## 1. Architecture and enforcement flow

**Layers** (all TypeScript, run natively by Node; no build step):

| Layer | Files | What it does |
|---|---|---|
| Engine (`Firewall`) | `src/gateway.ts` | authorize / execute / submit, approvals, executions, incidents, the guarded administrator methods |
| Identity, RBAC, tenants | `src/registry.ts` | orgs, users and roles, the permission matrix, tool catalog, agents (key hash, status, epoch, grants, limits), sessions |
| Policy | `src/policy.ts` | versioned, hash-chained rule sets; BLOCK overrides everything, then priority; `defaultRules()` starting set |
| Risk | `src/risk.ts` | transparent additive score; can only tighten a decision (HIGH → approval, CRITICAL → block) |
| Inspection | `src/dlp.ts`, `src/injection.ts` | argument schemas, amount bounds, SSRF guard, DLP patterns (secrets, SSN, Luhn-valid cards, emails), heuristic injection detector, session taint |
| Containment | `src/containment.ts` | rate limit, loop detection, idempotency keys, daily spend reservations, circuit breaker, kill switch |
| Approvals | `src/approvals.ts` | exact binding to the operation, single use, expiry, separation of duties, revoke |
| Executions | `src/executions.ts` | ledger `PENDING → EXECUTING → SUCCEEDED | FAILED | UNKNOWN`; the token-replay guard |
| Audit | `src/audit.ts` | HMAC-signed, hash-chained log; query, verify, JSONL export, argument redaction |
| Adapters | `src/adapters.ts` | the adapter contract; `SimulatedAdapter` and `UnconfiguredAdapter` only |
| Analysis (read-only) | `src/impact.ts`, `src/baseline.ts`, `src/scorecard.ts`, `src/provenance.ts` | blast-radius report (never estimates), alert-only baselines, agent scorecard, provenance graph data |
| Storage ports | `src/ports.ts`, `src/backend.ts` | every piece of state goes through a port; `tx()` makes a group of changes atomic |
| SQLite backend | `src/sqlite/*.ts` | stores, migrations, transactions, rollback anchor, backup/verify/restore/lockdown |
| HTTP API | `src/http/*.ts`, `src/server-main.ts` | `node:http` server, 69 routes, validation, limits, headers, CORS, rate limits |
| Administrator auth | `src/auth/*.ts`, `src/auth-store.ts` | Argon2id passwords in worker threads, session and API tokens, shared login throttle |
| Operations | `src/cli.ts`, `src/config.ts`, `src/keys.ts` | CLI, secret loading, one signing-key rule |

**How a protected call flows** (`Firewall.authorize`, then `Firewall.execute`; `submit` does both):
```
agent --API key--> authorize(sessionId, tool, args, idempotencyKey?, approvalId?)
   check the short-lived credential and its proof           -> org kill switch, agent, session status
   session binding (agent + org, expiry, owner scope)       -> tool registered? agent granted? (default deny)
   strict argument schema, amount bounds, SSRF guard        -> DLP scan, destination trust (every recipient)
   containment: rate, loop, idempotency, daily spend        -> policy engine (BLOCK wins, then priority)
   risk score (can only tighten)                            -> optional intent-judge hook (can only tighten)
   approval check (exact binding, single use)               -> the most restrictive verdict wins
   ALLOW            -> one atomic claim (approval consume + idempotency key + spend reservation + ledger record + audit),
                       then a short-lived, single-use, signed execution token bound to the args hash and the agent epoch
   REQUIRE_APPROVAL -> approval record created; the notifier gets a notice without arguments, reasons or names (src/notification-boundary.ts; written down together with the approval and gone on with after a crash, src/notice-desk.ts; sent only by src/notification-delivery.ts; the audit says DELIVERED, FAILED or UNKNOWN)
   BLOCK            -> denied; incident if severity >= high; circuit breaker counted
   every path       -> signed audit entry with findings and an explanation
execute(token, args): signature, expiry, replay (PENDING -> EXECUTING compare-and-set before the adapter is touched),
   agent epoch (revocation), kill switch, exact args hash, adapter configured, timeout, result validated.
   timeout / ambiguous failure of a side-effecting tool -> UNKNOWN (spend and idempotency key stay reserved)
Any internal exception => FAIL CLOSED (denied and audited).
```
The agent only ever holds its API key. It never sees the signing key, policies, approvals or adapter credentials.

---------------------------------------------------------------------------------------------------

## 2. Security boundaries and trust assumptions

**AIF protects only what goes through it.** Protected systems must accept credentials only from AIF's adapters; any system an agent can reach directly is not protected. On Linux AIF accepts agents only while AIF itself runs inside its **boundary** (`docs/platform/BOUNDARY.md`: no other program can reach its keys, not even one under its own account) and only from an **agent room** it examined itself, which has no other way out (`docs/platform/AGENT_ROOM.md`). Started any other way, also by the Host Manager, AIF watches and accepts no agents. A program you start outside the room, that never asks AIF, is not stopped. On Windows and Mac agents are refused (`docs/platform/PLATFORMS.md`).

**Trusted:**
- the host, the Node runtime and the operator who holds the signing key;
- the owner's backend application, which opens sessions and reports content with an explicit trust label (`POST /v1/sessions`, `POST /v1/sessions/:id/content`, administrator routes);
- the tool catalog: a tool that returns third-party content must be registered `outputTrust: 'UNTRUSTED_EXTERNAL'`, otherwise its output does not taint the session;
- adapters (they hold the downstream credentials; none real exist);
- the database file and the rollback-anchor directory (`AIF_ANCHOR_DIR`): whoever can write the database **and** holds the signing key can forge history; whoever can write the anchor directory can defeat rollback detection.

**Untrusted:**
- agents and everything they send (arguments, claimed trust labels, content they report: always recorded as untrusted);
- content from outside (email, web pages, tool output marked untrusted): it taints the session, and a tainted session needs a human for money, network calls and messages to external recipients, and cannot export or delete;
- HTTP clients (every request is validated; tenant fields from clients are refused);
- downstream providers' answers (validated; an invalid answer from a side-effecting call is UNKNOWN, never "nothing happened").

**Guarantees AIF makes vs guarantees only the provider can make:** AIF guarantees, for its own ledger, at most one execution per execution token, approval and idempotency key, spend within the daily limit, and that a timed-out operation is never retried automatically. **AIF cannot guarantee exactly-once external payments (D-2):** if a human wrongly resolves an UNKNOWN execution as FAILED, a provider without its own idempotency can charge twice.

**Signing key:** one HMAC key signs execution tokens and the audit chain and keys the admin-token hashes. It must come from a file (`AIF_SIGNING_KEY_FILE`, mode 0600, preferred) or an environment variable; at least 32 characters, no obvious placeholders (`src/keys.ts`). Nothing is hardcoded. No automatic rotation, no KMS/HSM.

---------------------------------------------------------------------------------------------------

## 3. Installation and setup

**Requirements:**
- **Node.js >= 22.18** (`package.json` `engines`; runs `.ts` files natively). Verified on **Node 22.23.4** (npm 10.9.9), linux/x64. Other versions and operating systems were not tested.
- `node:sqlite` (built into Node 22) for the SQLite backend. **It is experimental in Node 22**: Node prints an `ExperimentalWarning` on stderr (expected) and its API may change; pin the Node version and re-run the tests after every Node upgrade.
- A local POSIX filesystem that supports hard links for the database and the anchor directory (not NFS/SMB).
- Python 3 only for the mutation scripts in `repro/`.

**Install** (from the extracted archive; installs exactly the locked versions):
```bash
npm ci
```
- Runtime dependency: **`@noble/hashes` 2.4.0** only (pinned, integrity-locked in `package-lock.json`; pure JS, no transitive dependencies, no install scripts). It provides Argon2id because Node 22 has none. Its Argon2 code is **not covered** by that package's Cure53 audit. The enforcement core (`src/index.ts`) itself uses only Node built-ins.
- Dev dependencies: `typescript`, `@types/node` (type-check only).

**Configuration** (environment variables; a template is in `.env.example`, which contains no secrets):

| Variable | Used by | Meaning |
|---|---|---|
| `AIF_DB_PATH` | server, CLI | SQLite database file (required) |
| `AIF_ANCHOR_DIR` | server, CLI | rollback-anchor directory, mode 0700, **outside** the database directory and never backed up or restored with it (required) |
| `AIF_SIGNING_KEY_FILE` | server, CLI | signing key file, mode 0600 (preferred) |
| `AIF_SIGNING_KEY` | server, CLI | signing key as a variable (only if no file can be used) |
| `AIF_DB_SYNC` | server, CLI | `FULL` (default) or `NORMAL` (can lose the last transactions on power loss; not recommended for payments) |
| `AIF_HTTP_HOST` / `AIF_HTTP_PORT` | server | default `127.0.0.1` / `8787` |
| `AIF_TRUST_PROXY` | server | comma-separated proxy peer addresses whose `X-Forwarded-For` is used (default none) |
| `AIF_CORS_ORIGINS` | server | comma-separated exact origins (default none) |
| `AIF_REQUIRE_SECOND_FACTOR` | server | `1` (default): approving and widening authority need an account with a second factor. Only `0` makes it optional (not recommended) |
| `AIF_HSTS` | server | `1` sends HSTS (only if every client uses HTTPS) |

Node does not read `.env` files by itself. Export the variables, or copy `.env.example` to a private `.env` (mode 0600, never committed) and start with `node --env-file=.env ...`. **Variables already set in the environment win over the file** (Node's `--env-file` rule): an exported `AIF_ANCHOR_DIR` or `AIF_DB_PATH` silently replaces the value in `.env`, so check the environment before starting.

**First start (SQLite + HTTP API):**
```bash
umask 077
mkdir -p /var/lib/aif /var/lib/aif-anchors /etc/aif
head -c 48 /dev/urandom | base64 > /etc/aif/key && chmod 600 /etc/aif/key
export AIF_DB_PATH=/var/lib/aif/aif.db AIF_ANCHOR_DIR=/var/lib/aif-anchors AIF_SIGNING_KEY_FILE=/etc/aif/key
node src/cli.ts bootstrap --org acme --user root --password-file /root/pw    # first SUPER_ADMIN; pw file mode 0600, 12-256 chars
node src/server-main.ts                                                      # listens on 127.0.0.1:8787
```
Then log in (`POST /v1/auth/login`) and **set up the second factor** (`verification/C11-SECOND-FACTOR.md`): it is required, and nothing below works without it. Create agents, register tools and publish a policy over the API (section 6). **Bootstrap publishes no policy**: publish `defaultRules()` (exported from `src/index.ts`) or your own. TLS must be terminated by a reverse proxy in front of the server (HANDOFF 3-L); it is not tested here.

**As a library** (in-memory by default; SQLite with `openSqliteBackend`):
```ts
import { Firewall } from './src/index.ts';
import { openSqliteBackend } from './src/sqlite/index.ts';
const backend = openSqliteBackend({ path: '/var/lib/aif/aif.db', key: signingKey, anchorDir: '/var/lib/aif-anchors' });
const fw = new Firewall({ signingKey, backend });      // startup recovery runs here
// fw.authorize(...) / fw.execute(...) from any number of processes on this host
fw.close();
```
Always open databases through `openSqliteBackend` (it attaches the rollback guard); raw handles bypass it.

---------------------------------------------------------------------------------------------------

## 4. SQLite configuration, migrations, backup and restore

**Two backends.** In-memory (default; all state lost on restart, guarantees hold within one process) and SQLite (durable; shared by processes **on one host**). Only SQLite is suitable for anything beyond a single process. PostgreSQL does not exist.

**Persisted (SQLite):** orgs and kill switch, users and roles, tool catalog, agents, sessions and taint, policy versions, approvals and their consumption, the audit chain, incidents, idempotency keys, spend reservations, the execution ledger and its events, administrator credentials (Argon2id PHC strings), admin tokens (HMAC hashes only), the login throttle. **Not persisted** (per process): rate-limit and loop windows, circuit-breaker counters (the suspension they cause is persisted), baselines, registered adapters, the notifier, edge HTTP rate limits.

**Transactions.** Every claim runs in one `BEGIN IMMEDIATE` transaction with no `await` inside; winners are decided by compare-and-set updates (approval `WHERE status='APPROVED'`, token `WHERE state='PENDING'`, spend `WHERE micro + ? <= limit`, idempotency primary key). Money is stored as integer micro-units; amounts above `MAX_AMOUNT` (9,000,000,000,000 units) are refused.

**Migrations** (`src/sqlite/migrations.ts`): ten append-only, checksummed migrations (number 8 is reserved), applied automatically when a database is opened (each in its own transaction; concurrent first opens are race-free). A database whose applied migration was edited, or that is newer than the software, is refused. Never edit a shipped migration; append a new one (and the frozen-checksum test will have to be updated with the owner's authorization).

| # | Content | Checksum (`sha256(id|name|sql)`) |
|---|---|---|
| 1 | core directory: `orgs`, `users`, `tools`, `agents`, `sessions` | `9e7cfa211d547474593abbcd2391ade73b843cef8bb32ae3bb9096bfcd8d9b17` |
| 2 | governance: `policy_versions`, `approvals`, `audit`, `incidents` | `29c81fde8405ef1707a5f79bfac7c25af4739fa3a5eafe6d56a1110ec213cd4b` |
| 3 | enforcement state: `idempotency`, `spend`, `executions`, `execution_events` | `62e9741a091f9d735f6e82772f02cfbf01b5db0988730faa88b8d06e972de455` |
| 4 | administrator tokens: `admin_tokens` | `5807ded06af8b09f5abd4c7d8a3f047320a1174296dbcdbdb22dfda261000415` |
| 5 | administrator credentials and login throttle: `admin_credentials`, `auth_throttle` | `117bbf17905b04bebf0bdcb51fb170fddd8b2531de99f116d0aaac8e622df472` |
| 6 | intent contracts, session usage, execution journal | `b127713629be5a984acafb36e28fe51ef402f8a320179cbce1f3e91373120a56` |
| 7 | journal outcome, containment counters, data-loss policies | `67bcef09825219e524023e71073647d1cce6a3b5d1e4fa94cffb9efd9095e89c` |
| 9 | second factor of administrators | `87b161155dac5dab499a31b6875d13ad9997d9d7cc350923d7c5800e37c75ad4` |
| 10 | index: tainted sessions of an agent | `46073af5faf8019e43f3119ab392379d94ea40b1ce11c339aeebe74fed93b9fa` |
| 11 | agent tickets, credentials, used proofs, latest time seen, sent pieces | `fa2e3c92030351962e439dd74e423cd8015dac94aecc1b53b64255a3da6f0382` |
| 12 | payments and other operations: identity, provider keys, evidence, history gaps | `a711d3c2588eb2c5425513d67bb36e08bf87c89f8f40ec86ecc9421e7f0549ec` |

(Details: HANDOFF sections 6, 2.2-C and 3-A; the rollback-lineage table `aif_lineage` is managed by `src/sqlite/anchor.ts`.) Tables are `STRICT` with CHECK constraints, composite foreign keys that include `org_id`, and triggers that make audit, policy history and execution events append-only.

**Rollback protection.** Each database has a lineage id and a generation counter; an external anchor file per lineage in `AIF_ANCHOR_DIR` records the last committed generation. A database that cannot be proven current (an older backup put back, a copy elsewhere on the host) is refused at open, refuses every write and authentication, and every enforcement call fails closed, until recovery (`lockdown`) runs. The anchor is not tamper-proof: whoever can write the anchor directory can delete it (fail closed) or forge it.

**Operations CLI** (`node src/cli.ts <command>`, same environment variables):
```bash
node src/cli.ts migrate                            # apply pending migrations
node src/cli.ts verify                             # integrity, migration checksums, audit and policy chains, freshness (exit 2 on failure)
node src/cli.ts verify --allow-stale               # check an older file such as a backup
node src/cli.ts backup --to /backups/aif-DATE.db   # online snapshot, verified, mode 0600, never overwrites
node src/cli.ts restore --from /backups/aif-DATE.db # STOP all AIF processes first; atomic rename + lockdown
node src/cli.ts lockdown                           # after a database was put back by other means
node src/cli.ts anchor-status                      # anchor checks and recovery events
node src/cli.ts bootstrap|add-admin|set-password|issue-token|revoke-tokens --org O --user U [...]
```
A lockdown turns on every org's kill switch, revokes open approvals and every admin token, expires unused authorizations and marks interrupted executions UNKNOWN. After a restore, reconcile downstream systems for the gap period, then lift each org's kill switch. A restore does NOT undo password changes or user disables made after the backup.

**Limits:** one host, local disk; writers are serialized (more processes add contention, not throughput); a lock wait above `busy_timeout` fails the request closed; power-loss durability was not tested; deleting the newest audit rows with raw SQL is not detectable from the log alone; no encryption at rest.

---------------------------------------------------------------------------------------------------

## 5. Tests, type-check and benchmarks

```bash
export AIF_ANCHOR_DIR=$(mktemp -d)     # keeps test anchors out of your home directory
npx tsc --noEmit                       # strict type-check (also: npm run typecheck)
npm test                               # 316 tests (all of test/**/*.test.ts)
npm run test:sqlite                    # the 68 original + Batch 1 engine tests re-run unmodified on SQLite (67 run, 1 memory-only skipped)
npm run test:all                       # both
node --no-warnings --test test/security/concurrency.test.ts   # any single file
```
**316 tests:** 39 original + 29 Batch 1 + 59 Batch 2 + 30 Batch 2.1 + 16 Batch 2.1 closure + 97 Batch 3 + 46 Batch 4. Batch 5 added none (no defect was found that needed one). Every file under `test/` is checksum-pinned in HANDOFF section 16.

**Reproductions and mutation tests** (evidence that the fixed defects stay fixed and that the tests detect regressions):
```bash
node repro/batch1-repro.ts .                                              # expect "0 of 6"
node --import ./test/support/sqlite-default.ts repro/batch1-repro.ts .    # same on SQLite
node --no-warnings repro/batch2-repro.ts                                  # restart evidence: memory forgets, SQLite keeps
node --no-warnings repro/batch2_1-repro.ts .                              # expect "0 of 6"
node --no-warnings repro/d5-repro.ts . 8 20 db                            # expect 0 failed
python3 repro/mutation-check.py            # Batch 1 mutants      (each must be CAUGHT)
python3 repro/mutation-check-sqlite.py     # Batch 2/2.1 mutants
python3 repro/mutation-check-http.py       # Batch 3 mutants
python3 repro/mutation-check-batch4.py     # Batch 4 mutants
```

**Benchmarks:**
```bash
npm run bench                               # in-process, memory
npm run bench:sqlite                        # memory vs SQLite FULL/NORMAL, 1/2/4 processes
node --no-warnings bench/bench-http.ts      # HTTP path, memory and SQLite FULL
node --no-warnings bench/bench-password.ts  # Argon2id cost and event-loop impact
```
**Measured in the Batch 5 release verification** (Node 22.23.4, npm 10.9.9, SQLite 3.53.4, linux/x64, 2 vCPU Intel Xeon @ 2.10 GHz, 8 GB RAM, cloud VM, databases in `/tmp`, nothing else running, clean extraction of the release staging ZIP; NOT representative of production hardware or storage):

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

---------------------------------------------------------------------------------------------------

## 6. HTTP API endpoints and authentication

`node:http` only, 76 routes under `/v1`, bound to loopback by default. Every route declares its access (public, agent key, or admin token + engine permission); a route without a declaration cannot load. **Credentials** are bearer tokens in `Authorization`: agents a one-time ticket `Bearer aife.…` to register, then a signed proof `Bearer aifc.…` per request (`docs/platform/CREDENTIALS.md`; the old `aifk.…` keys open no action), administrators `Bearer aift.<tok_id>.<secret>`; the two are never interchangeable. No cookies.

| Group | Routes |
|---|---|
| Public (2) | `GET /v1/health`, `POST /v1/auth/login` |
| Admin self-service (8) | `GET /v1/auth/session`, `POST /v1/auth/logout`, `POST /v1/auth/password`, `POST /v1/auth/second-factor/start`, `/confirm`, `/remove` (see `verification/C11-SECOND-FACTOR.md`), `GET /v1/auth/tokens`, `POST /v1/auth/tokens/:tokenId/revoke` |
| Admin, users (5) | `POST /v1/admin/users`, `POST /v1/admin/users/:userId/disable`, `POST /v1/admin/users/:userId/password`, `POST /v1/admin/users/:userId/second-factor/reset`, `GET /v1/admin/users/:userId/tokens` |
| Admin, agents and tools (8) | `POST /v1/tools`, `POST /v1/agents`, `GET /v1/agents/:agentId`, `POST /v1/agents/:agentId/{suspend,reinstate,revoke,rotate-key}`, `GET /v1/agents/:agentId/scorecard` |
| Admin, sessions (5) | `POST /v1/sessions`, `POST /v1/sessions/:sessionId/content`, `POST /v1/sessions/:sessionId/ticket` (your password), `POST /v1/sessions/:sessionId/end`, `GET /v1/sessions/:sessionId/provenance` |
| Admin, credentials (4) | `GET /v1/credentials`, `POST /v1/credentials/:credentialId/revoke`, `POST /v1/credentials/clock-reset` (your password), `POST /v1/agents/:agentId/compromised` |
| Admin, policy (6) | `POST /v1/policy/simulate`, `GET /v1/policies/{current,history,verify}`, `POST /v1/policies`, `PUT /v1/killswitch` |
| Admin, approvals (5) | `GET /v1/approvals`, `GET /v1/approvals/:approvalId`, `POST /v1/approvals/:approvalId/decision`, `POST /v1/approvals/:approvalId/revoke`, `POST /v1/approvals/:approvalId/resume` (the agent's session ended first; needs `session:open` and your password) |
| Admin, executions (3) | `GET /v1/executions`, `GET /v1/executions/:executionId`, `POST /v1/executions/:executionId/resolve` |
| Admin, payments and other operations (5) | `GET /v1/operations`, `POST /v1/operations/:executionId/review`, `POST /v1/payments`, `GET /v1/payments/history-gaps`, `POST /v1/payments/history-gaps/:gapId/close` (writing needs `execution:resolve` and your password). See `docs/platform/IDEMPOTENCY.md` |
| Admin, audit and status (5) | `GET /v1/status`, `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/export`, `GET /v1/incidents` |
| Agent (9) | `POST /v1/agent/credential`, `POST /v1/agent/credential/renew`, `POST /v1/agent/authorize`, `POST /v1/agent/execute`, `POST /v1/agent/submit`, `GET /v1/agent/executions/:executionId`, `GET /v1/agent/executions`, `GET /v1/agent/approvals/:approvalId`, `POST /v1/agent/sessions/:sessionId/content` |

The full table with the permission, the allowed roles and the body fields of every route is HANDOFF section 3-C.

**Request rules:** JSON only (415), at most 64 KiB (413), depth ≤ 24, ≤ 20,000 nodes, strings ≤ 10,000 characters, no unknown fields at any level, no `__proto__`/`constructor`/`prototype` keys, no control characters; listed query parameters only; path parameters have fixed formats (400 otherwise); URL ≤ 2048, headers ≤ 16 KiB.

**Responses:** `{"ok", "data"|"error", "correlationId"}`; errors carry `{code, message[, field]}` with no stack traces, SQL or paths. Engine outcomes: 200 authorized/executed, 202 pending approval, 401 unauthenticated, 403 denied, 409 replay/duplicate/in-flight/unresolved, 429 rate limited or loop, **504 = outcome UNKNOWN (do not retry; query the status)**, 502 definitive integration failure, 503 restore recovery required or busy, 500 fail closed.

**Hardening:** security headers on every response (`no-store`, `nosniff`, `DENY`, CSP `default-src 'none'`, no `Server`); CORS off unless exact origins are configured (never with credentials); header/request/idle timeouts and connection limits; per-source request and failed-auth buckets (per process); graceful shutdown drains in-flight requests; a client disconnect never cancels or repeats an execution; the access log never contains headers, bodies or tokens.

---------------------------------------------------------------------------------------------------

## 7. Administrator authentication, RBAC and tenant isolation

**Passwords:** Argon2id (m = 19,456 KiB, t = 2, p = 1, v=0x13, 16-byte salt, 32-byte output; explicit parameters, no fallback algorithm) computed in a pool of worker threads with a bounded queue and a per-hash deadline. The database refuses anything but an argon2id v=19 PHC string. New passwords: 12-256 characters, must not contain the user id. The implementation is checked against the RFC 9106 test vector and a reference C implementation; that is a functional check, **not a security audit**.

**Login:** one attempt is charged atomically, shared by all processes, to the account (5 per 15 min) and the source (50 per 15 min) before any hashing; exactly one Argon2id derivation per attempt whether the account exists or not; one uniform `401 INVALID_CREDENTIALS` for every failure kind (status, body, headers and work tested identical). Capacity exhaustion is `503 BUSY`, refunded and never charged to the account.

**Tokens:** login sessions (8 h absolute, 30 min idle, ±60 s) and CLI-issued API tokens (≤ 90 days). Only `HMAC-SHA256(signing key, secret)` is stored; the raw token is shown once. Revocation is permanent and re-read on every request in every process: logout, token revoke, password change (all of the user's tokens), admin reset or disable, `revoke-tokens`, restore lockdown (all tokens).

**Roles** (`src/registry.ts`): SUPER_ADMIN (org-scoped), ORG_ADMIN, SECURITY_ENGINEER, SECURITY_ANALYST, APPROVER, AUDITOR. Permissions: `agent:manage`, `agent:suspend`, `approval:decide`, `audit:read`, `execution:read`, `execution:resolve`, `incident:read`, `integration:manage`, `killswitch`, `org:manage`, `policy:read`, `policy:write`, `session:open`, `simulate` (matrix: HANDOFF 3-C). The HTTP router checks the permission before reading the body and the engine method checks again. Agents hold no role and reach only the 7 agent routes. Role changes take effect on the next request; no API changes a role. Unauthorized operations answer `not permitted: <permission>` and change nothing.

**Tenant isolation:** the organization always comes from the credential; client-supplied tenant fields are refused. Every lookup is org-scoped, so another tenant's object answers exactly like a nonexistent one (404). The schema enforces it as well (composite foreign keys with `org_id`). Tested across audit records, agents, policies, approvals, executions, spend, sessions, and across processes.

---------------------------------------------------------------------------------------------------

## 8. Approval, execution and audit behavior

**Approvals:** an operation held for approval creates a record bound to org, agent, session, tool, the **exact arguments**, the policy version and an expiry (default 15 min). Changed parameters are `APPROVAL_MISMATCH`; reuse is `APPROVAL_REUSED`; decided once (409 afterwards); revocable while pending or approved. **Separation of duties:** the administrator who opened the session (the requester) cannot approve it, with any of their credentials. Agents can only read an approval's status. Concurrent decisions or uses across processes produce exactly one decision and one execution.

**Executions:** every authorization creates a ledger record. `execute` moves it `PENDING → EXECUTING` atomically before the adapter is called (this is the replay guard), then:
- success → `SUCCEEDED`;
- proven rejection (`AdapterRejected`) or a failed read-only tool → `FAILED`, reservation released;
- timeout, connection error, invalid or unrecordable result of a side-effecting tool → **`UNKNOWN`**: the spend and idempotency key stay reserved, identical operations, and for payments every one that could be the same, are refused for every agent (`UNRESOLVED_EXECUTION`), nothing is retried. A timeout is never treated as cancellation.
- a late adapter success after a timeout settles UNKNOWN as `SUCCEEDED`; if an administrator had already resolved it `FAILED`, the amount is counted against the limit again, `execution.late_result_conflict` is audited and an incident is raised (detected only while the process that started the call is still running).
- only an administrator with `execution:resolve` can resolve UNKNOWN (`POST /v1/executions/:id/resolve`), with a note and, for payments and other operations, `evidence` (`source`, `reference`, `checkedAt`; for "not done" at least five minutes after the attempt). No approval replaces that. After a FAILED verdict the same operation is allowed again, with the same provider key: that is where D-2 applies.
- interrupted executions (crash, `kill -9`) are found and marked UNKNOWN on the next start (`recoverExecutions`), never FAILED.

**Idempotency and limits:** an idempotency key yields at most one execution (a reuse with other arguments is `IDEMPOTENCY_KEY_REUSE`); the daily spend is reserved at authorization and can never jointly exceed the limit across processes.

**Audit:** every decision, execution, administrator action and incident is appended to a per-org HMAC-signed hash chain (append-only in SQLite by trigger). Arguments are redacted (emails masked, SSNs and secrets replaced). Query, verify and JSONL export are available over the API (`audit:read`). Verification detects edits, deletions inside the chain and recomputed chains without the key; it cannot detect truncation of the newest entries without an external copy of the head.

**Containment:** per-agent rate limit (default 60/min, per process), loop detection (5 identical calls within a minute), circuit breaker (5 violations of high or critical severity within 5 min suspend the agent; `critical` incidents suspend at once), org kill switch, agent suspension, revocation (epoch bump invalidates outstanding tokens), key rotation.

---------------------------------------------------------------------------------------------------

## 9. Known limitations and security risks

- **No real adapters.** Only `SimulatedAdapter` and `UnconfiguredAdapter` exist; the server binary registers none, so every tool answers `INTEGRATION_UNAVAILABLE` until an adapter is written. All execution behavior was tested with **mock** adapters and synthetic data.
- **D-2: no exactly-once external payments.** After a wrong FAILED reconciliation a non-idempotent provider can charge twice (tested with a mock provider). A new try then waits for a person, unless the provider is known to recognize the key (`docs/platform/IDEMPOTENCY.md`).
- **Late-success detection (F4) is in-process only;** if the process that started the call died, a wrong FAILED verdict is not detected by AIF.
- **Injection detection is regex based and bypassable** (homoglyphs, spacing, base64, non-English text are missed). Safety relies on taint + policy, not on detection.
- **Taint is coarse and depends on trust labels:** any untrusted content taints the whole session; a tool mislabelled as trusted is not inspected at all.
- **DLP is pattern based:** encoded or spaced-out PII and secrets are not detected.
- **SSRF guard is syntactic:** literal internal addresses and names are blocked (including IPv6 forms embedding IPv4, trailing dots, reserved ranges), but a public name that resolves to a private address, DNS rebinding and redirects are not covered; a real HTTP adapter must resolve, pin and refuse redirects.
- **The Batch 4 default rules** (`tainted-network-approval`, `tainted-disclose-external-approval`) only apply to policies published from the current `defaultRules()`; they also add approvals to legitimate tainted flows.
- **Per-process state:** rate-limit, loop and breaker windows, baselines and HTTP edge limits are per process (N processes allow about N x the rate). Only the login throttle is shared.
- **Single host, single symmetric key;** no key rotation, no KMS/HSM, no encryption at rest; `node:sqlite` is experimental; power-loss durability untested.
- **Rollback anchor is not tamper-proof;** restoring the database together with its anchor defeats it.
- **Administrator auth:** the Argon2 implementation is not externally audited (pure JS, about 250 ms per login on 2 vCPU); the second factor (authenticator codes, required by default) does not stop a fake sign-in page; no passkeys, SSO or breached-password checks; lockout can be abused to lock a known account out for 15 minutes; restore brings back passwords changed and users disabled after the backup.
- **HTTP:** no in-process TLS (bearer tokens without TLS are unsafe); duplicate JSON keys are not detected; no OpenAPI document; no route to list users or agents.
- **Amounts:** below one micro-unit they round to zero; above `MAX_AMOUNT` they cannot be processed (refused).
- **Memory backend** has no transactional rollback and keeps nothing across restarts.
- **Untested:** MCP response poisoning, malicious MCP servers and tool poisoning (no MCP adapter exists), real providers, TLS/reverse proxy, multi-host, PostgreSQL, the LLM intent judge (a hook only), power loss, large-scale DoS, coverage-guided fuzzing, timing side channels.
- **No independent security review** has been done.

---------------------------------------------------------------------------------------------------

## 10. Not implemented

Dashboard (executive overview, live monitor, approval/incident/integration centers, provenance graph UI, policy editor) · real adapters or notifiers (payment gateways, email, Slack, Teams, GoHighLevel, n8n, Make, MCP/WebMCP) · DNS-pinning HTTP adapter · in-process TLS · PostgreSQL, Redis, multi-host operation, replication · persistence of rate-limit/loop/baseline state · OpenAPI document · MFA/SSO, cookie sessions and CSRF protection for a web UI · approval delegation · CRITICAL emergency-override workflow (CRITICAL always blocks) · incident notification and recovery tracking · retention policies, encryption at rest, key rotation · compliance evidence reports. No compliance certification is claimed or implied.

---------------------------------------------------------------------------------------------------

## 11. Build history

| Batch | Scope | Record |
|---|---|---|
| Original | engine, 39 tests | HANDOFF Appendix A |
| 1 | concurrency and execution-state hardening (approval reuse, timeout ≠ cancellation, replay) | Appendix A |
| 2 | storage ports, SQLite backend | HANDOFF sections 1-14, `BATCH2_FINAL_VERIFICATION_REPORT.md` |
| 2.1 + closure | rollback protection (D-1), race-free creation (D-5), migration 4 | `BATCH2_1_*` reports, HANDOFF 2.1 and 2.2 chapters |
| 3 | HTTP API, administrator authentication, migration 5 | `BATCH3_VERIFICATION_REPORT.md`, HANDOFF Batch 3 record |
| 4 | security validation; defects F1-F6 fixed | `BATCH4_SECURITY_VALIDATION_REPORT.md`, HANDOFF Batch 4 record |
| 5 | final validation, documentation, release packaging (no code change) | `BATCH5_RELEASE_REPORT.md`, HANDOFF Batch 5 record |

## Platform v1 (2026-12-22, development)
Five internal agents, a controlled change pipeline and the attack lab: start at [docs/platform/README.md](platform/README.md).
