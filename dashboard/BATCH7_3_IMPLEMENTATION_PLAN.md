# Batch 7.3: Implementation plan (live data completeness and monitoring)

Written **before implementation**, after inspecting the Batch 7.2 release: source, integration map, reports, tests and handoff.

**Starting point:** `aif-command-center-batch7.2.zip`, SHA-256 `95f8feec0fa1c9e6f5a272cd5c4b04f76394a9f9457eaec104e2252f1ce0e8af`. The checksum was verified against `SHA256SUMS-batch7.2.txt`, together with the evidence ZIP and the frozen Batch 5 release.

**Workspace:** a fresh extraction in a separate directory; the delivered ZIPs are never touched.

**Baseline on that extraction, before any change:**

| Check | Result |
|---|---|
| dashboard build | exit 0 |
| dashboard type check | exit 0 |
| core `tsc --noEmit` | exit 0 |
| core `npm test` | 316/316 |
| `npm run test:sqlite` | 67/67 |
| dashboard unit and proxy tests | 13/13 |
| live end-to-end | 58/58 |
| injection rendering | 8/8 |
| 7.1A regression | 37/37 |

Phase 6 remains **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED**. Nothing in this batch is, replaces or completes that assessment.

## 1. Gap analysis

Each Batch 7.2 limitation was checked against what the backend **actually persists**.

| # | 7.2 limitation | What is persisted (code inspected) | Can it be resolved accurately? |
|---|---|---|---|
| G1 | No agent list; inactive agents invisible | `agents` table / in-memory map, keyed by id with `org_id`. The `DirectoryPort` exposes only `get` / `has`. | **Yes.** Needs one additive read method, `listAgents(orgId)`, on the directory port (memory and SQLite). |
| G2 | Decision metrics capped at 5,000 entries per range | Every inspected agent request appends one `decision` audit entry (`gateway.commit`) with `decision`, `status`, `findings[]`, `agentId` and `ts` | **Yes**, by counting server-side over **all** matching entries. **Scope (documented):** refusals before agent authentication are logged to the `_unauthenticated` chain, not the org's. Refusals while the database awaits restore recovery cannot be audited at all. Neither can be attributed to an org. |
| G3 | Engine spend counter not exposed | `spend(agent_id, day, micro)`, the engine's own counter per agent per UTC day. It is never pruned, so past days remain. | **Yes**, read-only: `containment.spentToday(agent, dayStart)` for each day. It means *amount counted against the daily limit*: reservations minus releases, plus late-success recounts. It is **not** "completed spend". |
| G4 | Ledger amounts | `executions.amount` = the amount evaluated at authorization. **Finished records (SUCCEEDED / FAILED) are pruned 24 h after finishing** (`prune(now, 24h)` in the engine's housekeeping); PENDING / EXECUTING / UNKNOWN are never pruned. | **Partly.** Reservations and UNKNOWN amounts are **complete**. Completed and failed amounts are complete **only for the retained window**. Labelled so; no extrapolation. Completed *counts* for longer ranges come from `execution` audit entries, which have no amount. |
| G5 | Amounts of refused requests | **BLOCK:** the decision entry stores the (redacted) `args`, but not which argument is the amount. Tool definitions are upserted, so today's `amountField` may differ from the one in force at decision time. **REQUIRE_APPROVAL not approved:** the approval stores `summary.impact.known.financialExposure`, the amount the engine evaluated, with `provenance.financialExposure = 'tool_args'`. | **BLOCK amounts: no.** They cannot be attributed reliably, so they stay **UNAVAILABLE**. Recording the evaluated amount in the decision entry would be an engine and audit-schema change; it is not done and is listed as a proposal. **Approval-held amounts that were rejected, expired or revoked: yes**, from the engine's own recorded figure. |
| G6 | No pagination; truncation | `audit.seq` is unique per org and only increases. Approvals, executions and incidents have a timestamp plus a unique id. | **Yes.** Deterministic keyset pagination: newest first, cursor = last (ts, id) or seq; strict `<` comparison, so no duplicates or skips across pages. |
| G7 | Incidents / findings | `incidents`: category, severity, status (OPEN / CONTAINED; no resolve API exists) and `createdAt`. Findings sit on decision entries (code, severity, detail). `anomaly.detected` entries (alert only). | **Yes.** Paginated incidents with counts. Findings and anomalies aggregated by code with severity and first/last seen. |
| G8 | (found during inspection) **7.2 shows amounts with a `$` sign** | No currency is recorded anywhere (tool specs, ledger, approvals) | Fix: show amounts as recorded numbers, with "currency not recorded". Demo mode (7.1A synthetic data) keeps its formatting. |
| G9 | (found during inspection) **7.2 approval amount read from `args.amount`** | That is a guessed field name. The engine's evaluated figure is `summary.impact.known.financialExposure`. | Fix: use the engine-recorded figure only. |
| G10 | (found during inspection) **7.2 counts an expired approval as PENDING** | Expiry is lazy: the stored status stays `PENDING` or `APPROVED` after `expiresAt`. The engine itself refuses such an approval (`applyDecision`, `checkApproval`). | Fix: the server reports `effectiveStatus` using the engine's own rule (`expiresAt <= now`). The stored `status` is still returned. |
| G11 | Tool / user read APIs; per-entry audit verification; push updates | n/a | **Out of scope.** Not requested in 7.3; unchanged. |

## 2. Backend changes (read-only, additive)

New routes, each declaring exactly the engine permission that already governs the same data:

| Route | Permission (same as existing route for that data) | Returns |
|---|---|---|
| `GET /v1/monitor/agents?status&cursor&limit` | `agent:suspend` (= `GET /v1/agents/:id`) | registered agents (same fields as `GET /v1/agents/:id`, no key material), `total`, `counts.byStatus`, `nextCursor` |
| `GET /v1/monitor/decisions?from&to&bucket` | `audit:read` (= `GET /v1/audit`) | exact counts over **all** decision entries in range: by decision, by status, by agent (count and last seen), time buckets (UTC hour/day); findings and anomalies by code (count, worst severity, first/last seen); other enforcement events (`exec.rejected`, `fail_closed`, execution outcomes); `headSeq`, `asOf` |
| `GET /v1/monitor/finance?days` | `execution:read` (= `GET /v1/executions`) | retained-ledger counts and amounts by state; reservations held (PENDING + EXECUTING + UNKNOWN); records without an amount counted separately; the engine spend counter per agent per UTC day (≤ 31 days); retention note |
| `GET /v1/monitor/approvals?status&cursor&limit` | `approval:decide` (= `GET /v1/approvals`) | approval views + `effectiveStatus`; counts by effective status; recorded financial exposure per effective status (only where provenance is `tool_args`), with counts of approvals that have none |
| `GET /v1/monitor/executions?state&agentId&hasAmount&cursor&limit` | `execution:read` | execution records, newest first; counts by state |
| `GET /v1/monitor/incidents?severity&status&cursor&limit` | `incident:read` (= `GET /v1/incidents`) | incidents, newest first; counts by severity, status and category; first/last `createdAt` |
| `GET /v1/monitor/audit?type&agentId&decision&from&to&cursor&limit` | `audit:read` | audit entries, newest first by `seq`; `total` matching; `headSeq`; `nextCursor` |

Rules for every new route:
- organization from the token only;
- strict query schemas (unknown and duplicate parameters refused, as for every route);
- `limit` 1 to 500, default 100;
- RBAC through the engine's `guard`, so a denial is audited like any other;
- **no writes**: no audit entry on success, no lazy-expiry mutation, no cache.

Code placement:
- `src/monitor.ts` (new): pure aggregation and pagination functions, unit-tested;
- `Firewall` (gateway.ts): one **appended** block of guarded read methods;
- `DirectoryPort.listAgents` with memory and SQLite implementations;
- routes in `src/http/server.ts`.

**Not changed:**
- enforcement decisions, the inspection pipeline, the execution state machine;
- authentication, RBAC matrix, tenant checks;
- audit format, migrations, policies;
- every existing route and its response shape.

**Existing test that must be extended (disclosed in advance).** `test/http/rbac.test.ts` pins the admin route table, with the comment "update both together" (with HANDOFF 3-C): `CONTRACT` and `adminRoutes.length === 33`. Adding routes requires adding them there:
- seven entries added to `CONTRACT`, and 33 becomes 40;
- no existing entry or assertion is removed or relaxed;
- the generated role × route matrix and the credential-class test then cover the new routes automatically, for every role;
- the change is listed in the reports with its diff.

No other existing test is modified.

## 3. Dashboard changes
- **Proxy allowlist:** add the seven GET routes, nothing else. Writes remain refused with 405.
- **Command Center:** tiles, distribution and trend from `/v1/monitor/decisions` (exact, no 5,000 cap). Server buckets aligned to UTC. Recent decisions from the first audit page.
- **Agent Activity:** decision entries paginated (100 per page, "Load older"), with server-side decision and agent filters. Exact totals from the aggregate.
- **Agents:** full registry from `/v1/monitor/agents`, all pages up to a stated cap (a label if the cap is reached). Status counts; per-agent activity from the aggregate, including agents with **zero** activity. Engine spend today and the limit.
- **Financial Protection:**
  - engine counter per agent (today, plus a daily chart);
  - retained-ledger amounts by state, with the retention window stated;
  - reservations and UNKNOWN amounts;
  - refused requests: BLOCK count (amount **UNAVAILABLE**, with the reason) and recorded amounts of approvals rejected, expired or revoked;
  - paginated financial executions;
  - no currency symbol.
- **Audit Center:** server-paginated log (type filter on the server), with total and loaded counts, head sequence and "Load older". Chain verification is unchanged. Gap detection: if more new entries arrive than fit one page, older pages are dropped and reloaded rather than shown with a hole.
- **Threat Monitoring:** paginated incidents with counts by severity and status. Findings and anomalies by code with first/last seen.
- **Approvals:** `effectiveStatus` everywhere (expired ones are no longer counted as pending); all pending loaded; history paginated; counts over all approvals. Approve and Reject **stay disabled**.
- **Everywhere:**
  - LIVE / STALE / PARTIAL / DISCONNECTED / ERROR / UNAVAILABLE kept;
  - each list shows "N of TOTAL", page state and last update time;
  - an older backend without `/v1/monitor/*` (404) is shown as **UNAVAILABLE**, never as estimated data;
  - no green "protected" status.

## 4. Tests to add
- **Core** (new file `test/http/monitor.test.ts`, memory and SQLite):
  - RBAC per role on each new route, and tenant isolation (org B sees only its own records; no client-supplied tenant);
  - exact aggregate counts equal to the underlying records, checked against independent queries;
  - pagination: complete, ordered, no duplicates, stable while new records arrive; bad cursors refused;
  - effective approval status;
  - spend counter equal to the engine's;
  - empty organization;
  - large dataset;
  - no write on read (audit head and state unchanged).
- **Dashboard:**
  - unit tests for the new validators and metrics;
  - proxy allowlist for the new routes, with writes still refused;
  - end-to-end checks for every screen's new data against the API, pagination in the UI, registry including an inactive agent, no `$`, expiry display, malformed and 404 monitor data, disconnect and recovery, no storage or token exposure, no write requests, all three viewports.
- **Reruns:** all existing 7.1A and 7.2 suites, the core suite and the SQLite suite.

## 5. Stop conditions checked during planning
- Nothing requires weakening a control or changing an engine decision path.
- BLOCK amounts cannot be supported accurately: displayed as **UNAVAILABLE**, documented, no workaround.
- No security or tenant-isolation issue found during inspection.
- The pinned-contract test extension is disclosed above; it is not a weakening.
