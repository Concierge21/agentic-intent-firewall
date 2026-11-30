# Batch 7.3: AIF API integration map (updated)

This map supersedes `BATCH7_2_API_INTEGRATION_MAP.md`, which is kept unchanged as the record of Batch 7.2.

**Envelope (every route):** `{ ok: true, data, correlationId }`, or `{ ok: false, error: { code, message }, correlationId }`.

**Authentication:**
- Administrator bearer token from the existing `POST /v1/auth/login`.
- Held in browser memory only.
- Agent keys are never used by the dashboard.

**Path:** browser → `dashboard/serve.mjs` (same origin, fixed read-only allowlist) → AIF API. Everything else under `/v1` is answered `405 NOT_ALLOWED_BY_DASHBOARD` and never reaches AIF.

## New in Batch 7.3: read-only monitoring views

All seven views share these rules:
- **GET only.** The organization comes from the token. Strict query schema: unknown or duplicate parameters, and client-supplied tenants (`orgId`, `org`, `tenant`), get 400.
- **Same permission** as the existing route for the same data. The check is the engine's own `guard`, so a refusal is audited like any other.
- **No writes.** Handlers append no audit entry, run no lazy expiry and keep no cache. The existing authentication layer still records token last-use, as it does for every route.
- **Pagination:**
  - `limit` from 1 to 500, default 100;
  - `cursor` is the `nextCursor` of the previous page;
  - order is newest first, by (timestamp, id) or by audit `seq`;
  - the next page holds only items **strictly after** the cursor, so pages never overlap and records that arrive while paging never shift later pages;
  - `total` is the number of records matching the filters when the request was made.

| Route | Permission (same as) | Query | `data` (fields the dashboard reads) |
|---|---|---|---|
| `GET /v1/monitor/agents` | `agent:suspend` (`GET /v1/agents/:id`) | `status?` (active / suspended / revoked), `limit?`, `cursor?` (agent id) | `{ items: [{ id, name, status, epoch, grants, limits, environment, keyIssuedAt }], total, nextCursor, counts: { registered, byStatus }, asOf }`. **Every** registered agent of the org, any status; no key material. Order: id ascending. |
| `GET /v1/monitor/decisions` | `audit:read` (`GET /v1/audit`) | `from?`, `to?` (ms; default: the last 24 h), `bucket?` (hour / day; default hour when the range is ≤ 2 days) | `{ range: { from, to, bucketMs }, asOf, headSeq, decisions: { total, byDecision: { ALLOW, BLOCK, REQUIRE_APPROVAL }, unrecognisedDecision, byStatus, withFindings, tainted, injectionSuspected }, byAgent: [{ agentId, total, ALLOW, BLOCK, REQUIRE_APPROVAL, firstAt, lastAt }], buckets: [{ start, total, ALLOW, BLOCK, REQUIRE_APPROVAL }], findings: [{ code, count, worstSeverity, bySeverity, firstAt, lastAt }], anomalies: [same], events: { execRejected: { total, byCode }, failClosed, executionOutcomes, lateResults, lateResultConflicts, recovered, expiredUnused, incidentsRaised }, scope }`. **Exact counts over every entry** with `from ≤ ts ≤ to` (no cap). Buckets are aligned to UTC; at most 744 buckets per request. |
| `GET /v1/monitor/finance` | `execution:read` (`GET /v1/executions`) | `days?` (1 to 31, default 7) | `{ asOf, ledger: { records, byState: { STATE: { count, withAmount, withoutAmount, amount } }, reserved: { count, withoutAmount, amount, states }, retention: { finishedRetainedMs, oldestRetainedFinishedAt, note } }, spendCounter: { day, perAgent: [{ agentId, today, days: [{ day, start, counted }] }], totalToday, note }, currency: null, currencyNote }` |
| `GET /v1/monitor/approvals` | `approval:decide` (`GET /v1/approvals`) | `status?` (**effective** status), `limit?`, `cursor?` | `{ items: [approval view + effectiveStatus + recordedExposure], total, nextCursor, counts: { total, byEffectiveStatus, storedPendingButExpired, exposure: { STATUS: { withAmount, withoutAmount, amount } } }, asOf }` |
| `GET /v1/monitor/executions` | `execution:read` | `state?`, `agentId?`, `hasAmount?` (true / false), `limit?`, `cursor?` | `{ items: [execution record], total, nextCursor, counts: { total, byState }, retention, asOf }` |
| `GET /v1/monitor/incidents` | `incident:read` (`GET /v1/incidents`) | `severity?` (info / low / medium / high / critical), `status?` (OPEN / CONTAINED), `agentId?`, `limit?`, `cursor?` | `{ items: [incident], total, nextCursor, counts: { total, bySeverity, byStatus, byCategory, firstAt, lastAt }, asOf }` |
| `GET /v1/monitor/audit` | `audit:read` | `type?`, `agentId?`, `tool?`, `decision?`, `from?`, `to?`, `limit?`, `cursor?` (seq) | `{ items: [audit entry], total, nextCursor, headSeq, asOf }` |

### What each financial figure means (and what it does not)
| Figure | Source | Meaning |
|---|---|---|
| Engine spend counter | `spend` table / memory store: the engine's own per-agent counter per UTC day (`containment.spentToday`) | Reservations of authorized executions, minus releases (FAILED or expired), plus late-success recounts. This is what the daily limit is checked against. It is **not** completed spend. Past days are kept. |
| Completed amount | ledger records in state SUCCEEDED with an `amount` | Complete only for the **retained window**: the engine prunes SUCCEEDED and FAILED records 24 h after they finish. |
| Reserved | ledger records in PENDING, EXECUTING or UNKNOWN | Complete: these states are never pruned. |
| UNKNOWN | ledger records in UNKNOWN | Complete. The reservation is kept until an administrator resolves the record. |
| Held for approval, not approved | approvals whose effective status is REJECTED, EXPIRED or REVOKED: `summary.impact.known.financialExposure`, provenance `tool_args` | The amount the engine evaluated when it held the request. Approvals without such a figure are counted as `withoutAmount`. |
| **Blocked request amounts** | not recorded | **UNAVAILABLE.** The decision entry stores the (redacted) arguments, but not which argument is the amount. Tool definitions are upserted, so today's `amountField` may differ from the one in force at decision time. |
| Currency | not recorded | `currency: null`. The dashboard shows plain numbers. |

### Approval status
`effectiveStatus` applies the engine's own rule (`applyDecision` / `checkApproval`): PENDING or APPROVED with `expiresAt <= now` is **EXPIRED**. The stored `status` is still returned. Expiry in the engine is lazy: the stored record changes only when the engine next touches it.

## Routes used by the dashboard (Batch 7.3)
| Section | Route | Permission |
|---|---|---|
| Sign-in badge, connection state | `GET /v1/health` | public |
| Session, permissions | `GET /v1/auth/session` | none |
| Sign in / out | `POST /v1/auth/login`, `POST /v1/auth/logout` | n/a |
| Protection status | `GET /v1/status` | `audit:read` |
| Audit chain status | `GET /v1/audit/verify` | `audit:read` |
| Command Center tiles, distribution, trend; Threat findings and anomalies; Agents activity | `GET /v1/monitor/decisions` | `audit:read` |
| Agent Activity table, recent decisions | `GET /v1/monitor/audit?type=decision&from=…[&decision=][&agentId=]` | `audit:read` |
| Audit Center table | `GET /v1/monitor/audit[?type=]` | `audit:read` |
| Approvals: pending list and counts | `GET /v1/monitor/approvals?status=PENDING` | `approval:decide` |
| Approvals: all approvals | `GET /v1/monitor/approvals` | `approval:decide` |
| Financial executions | `GET /v1/monitor/executions?hasAmount=true` | `execution:read` |
| UNKNOWN executions | `GET /v1/monitor/executions?state=UNKNOWN` | `execution:read` |
| Financial summary, spend counter | `GET /v1/monitor/finance?days=7|30` | `execution:read` |
| Incidents | `GET /v1/monitor/incidents[?severity=]` | `incident:read` |
| Agent registry, names | `GET /v1/monitor/agents` | `agent:suspend` |

**Capability check:** one GET on a monitor view the role may read. If it returns 404, the backend predates Batch 7.3 and the dashboard runs in **compatibility mode** on the Batch 7.2 routes:
- `/v1/audit?type=decision&limit=5000`, `/v1/audit?limit=500`, `/v1/approvals`, `/v1/executions`, `/v1/incidents`, `/v1/agents/:id`;
- a banner states the limitations: figures computed from at most 5,000 records, no engine spend counter, agents appear only once a record references them;
- only a 404 triggers this mode; errors and timeouts are shown as such.

**Proxy allowlist:** the Batch 7.2 list, plus exactly `GET /v1/monitor/(agents|decisions|finance|approvals|executions|incidents|audit)`. All write routes stay refused.

## Remaining gaps (not implemented)
| Gap | Why | Smallest safe addition (proposal; needs approval) |
|---|---|---|
| Amounts of BLOCKed requests | Not recorded by the engine (see above) | Record the evaluated `amount` in the `decision` audit entry: an engine and audit-format change. Applies only to new entries. |
| Completed amounts older than 24 h | The ledger prunes finished records; `execution` audit entries have no amount | Record `amount` in `execution` audit entries (engine change), or make ledger retention configurable |
| Per-entry audit signature check | Not exposed | `GET /v1/audit/verify?from&to` (later batch) |
| Incident resolution / status history | No API resolves incidents | Out of scope (write operation) |
| Push updates | Polling only (15 s) | Not proposed |
| Tool catalog and user read APIs (Settings) | Not requested in 7.3 | `GET /v1/tools`, `GET /v1/admin/users` (later batch) |
| Aggregates at large scale | Computed per request from stored rows. Measured: aggregate over 20,808 audit entries in about 230 ms; 16 pages of 500 in about 1.4 s (SQLite, 2 vCPU). | SQL-side aggregation and indexes if production volumes require it |
