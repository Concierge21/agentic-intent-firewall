# Batch 7.3: Live data completeness and monitoring (implementation report)

**Result:**
- **Exact aggregates.** The live Command Center counts every persisted decision record server-side; the 5,000-entry cap is gone.
- **Pagination.** Every large list is paginated deterministically, with "N of TOTAL", page state and "Load older".
- **Agent registry.** All registered agents are shown, including ones with no activity.
- **Engine spend counter.** The engine's own counter is shown, and every financial figure is labelled with what it is.
- **Effective approval status.** Approvals are shown by effective status, using the engine's expiry rule.
- **Accuracy fixes.** Four Batch 7.2 accuracy defects are fixed (section 4).
- **What stayed unchanged:**
  - the backend gained **seven authenticated, tenant-isolated, read-only GET routes** and one read method on the directory port;
  - enforcement decisions, the inspection pipeline, the execution state machine, authentication, RBAC, tenant checks, audit format, migrations, policies and every existing route are unchanged.

Phase 6 remains **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED**. This batch is not, and does not replace, that assessment. Nothing here is a claim of production readiness.

## 1. Backend changes (every one explained)
Recursive diff against the Batch 7.2 release: the **only** backend files touched are listed below. Every change is **additive**: no existing source line was removed or altered, apart from the one test contract below.

| File | Change | Lines (+ / −) | Why it is safe |
|---|---|---|---|
| `src/monitor.ts` | **new** | +251 / 0 | Pure functions: keyset pagination, decision aggregates, finance summary, effective approval status, incident and execution counts. No I/O, no state, no writes. Unit-tested and HTTP-tested. |
| `src/gateway.ts` | one **appended block** of 7 methods (`monitorAgents`, `monitorDecisions`, `monitorFinance`, `monitorApprovals`, `monitorExecutions`, `monitorIncidents`, `monitorAudit`) + 1 import | +49 / 0 | Each method first calls the engine's existing private `guard(userId, orgId, perm)`, with the **same permission** as the existing route for that data. It then reads the org's own records through existing ports (`audit.query`, `audit.head`, `executions.list`, `approvals.list`, `incidents.list`, `containment.spentToday`) plus the new `listAgents`. No method writes. No decision, inspection, containment or execution code is touched. |
| `src/ports.ts` | `DirectoryPort.listAgents(orgId): AgentRecord[]` | +2 / 0 | Read-only interface method. |
| `src/registry.ts` | in-memory `listAgents` | +2 / 0 | Filters by `orgId`, returns copies (`structuredClone`) so callers cannot mutate registry state. |
| `src/sqlite/stores.ts` | SQLite `listAgents` | +2 / 0 | `SELECT * FROM agents WHERE org_id=? ORDER BY id`: parameterised, uses the existing `idx_agents_org`. No migration. |
| `src/http/server.ts` | 7 route declarations + a `PAGE_LIMIT` schema constant | +22 / 0 | Declared through the existing deny-by-default route table: explicit `access: A(perm)`, strict query schemas (enums, regex-checked cursors, bounded ints). Authentication, rate limiting, RBAC-before-body and validation are the existing pipeline. |
| `test/http/rbac.test.ts` | **pinned route contract extended** | +10 / −2 | The test pins the admin route table ("update both together" with HANDOFF 3-C). Seven entries were added and the count changed 33 → 40. The two "removed" lines are the old last entry (now ending with a comma) and the old count. No assertion was removed or relaxed. The generated role × route matrix and the credential-class test now also cover the new routes for every role, on memory and SQLite. |
| `test/http/monitor.test.ts` | **new** | +347 | 20 tests (section 5). |
| `HANDOFF.md` (root) | section 3-C route table: rows 48 to 54 added, header updated | +8 / −1 | Documentation required by the pinned contract. |

**Stop conditions checked during implementation:**
- No change needed to weaken a control, alter a decision path or touch the state machine.
- No security or tenant-isolation issue was found in the existing code.
- BLOCK-request amounts **cannot be derived accurately**, so they are shown as UNAVAILABLE and the change needed is documented, with no workaround.
- All test failures seen during development were diagnosed (section 6).

## 2. Dashboard changes
| File | Status | Change |
|---|---|---|
| `src/live.ts` | rewritten | Sections for the monitor views. Per-list `want` size: "Load older" raises it, and every poll re-reads the newest `want` records, so loaded pages are never stale and never have gaps. Server-side filters. Duplicates across pages and empty pages with a cursor are refused as invalid. Capability check, with compatibility mode only on a 404. Permission gating unchanged: sections a role cannot read are never requested. |
| `src/live-views.ts` | rewritten (same layout and components) | Exact tiles and trend (UTC buckets). The aggregate basis is stated. Each section shows its source label and freshness time. List meta "Showing N of TOTAL · page state" with "Load older". Full agent registry with activity in range and engine counter vs limit. Finance: engine counter, ledger by state with retention stated, reservations, UNKNOWN, refused / held amounts, daily counter chart. Approvals by effective status ("EXPIRED (stored PENDING)"), with the recorded amount. Incidents with severity filter and counts, containment and UTC time. Findings and anomalies with first/last seen. Audit with server-side type filter, chain head and paging. **No currency symbol.** |
| `src/validate.ts` | appended | Validators for every monitor view, with **consistency checks**: the parts must add up to the total, or the section shows ERROR with no figures. Full severity scale, including `info`. `recordedExposure` only from the engine's impact report. The 7.2 validators are unchanged (their tests still pass unmodified). |
| `src/live-metrics.ts` | appended | Compatibility-mode helpers that compute the same view model from Batch 7.2 endpoint records, with identical UTC bucket alignment (unit test compares them with the server's function), plus exact micro-unit sums. The 7.2 functions are unchanged. |
| `src/app.ts` | modified (notifications block) | Pending badge = **effective** pending count over all approvals. UNKNOWN count and open incidents from whole-ledger and whole-store counts. |
| `serve.mjs` | allowlist + header comment | Adds exactly `GET /v1/monitor/(agents\|decisions\|finance\|approvals\|executions\|incidents\|audit)`. Nothing else changed. |
| `public/styles.css` | appended | List meta, freshness, compact tables, severity row, phone wrapping. |
| `dev/demo-backend.ts` | modified (dev only) | An idle registered agent (`NightlyReporter`); optional `--approval-ttl-ms` and `--rate-limit` for tests. Defaults unchanged. |
| `test/e2e-live.cjs` (7.2) | **one assertion changed** | `includes("${n} · $")` became `includes("${n} · ")` **and** no `$` in the card. The count check is identical, and the currency check is now stricter (the engine records no currency). Disclosed in the plan and reported here. |
| `test/unit-7.3.test.ts`, `test/proxy-7.3.test.ts`, `test/e2e-7.3.cjs`, `test/xss-check-7.3.cjs`, `test/fake-backend-7.3.mjs` | new | Section 5. |
| `README.md` | updated | Monitor views, compatibility mode, new options and tests. |
| `BATCH7_3_*.md`, `HANDOFF-batch7.3.md` | new | This batch's documents. `BATCH7_2_*` are unchanged. |

**Unchanged (verified):**
- `tsconfig*.json`, `src/dom.ts`, `src/data.ts`, `src/format.ts`, `src/icons.ts`, `src/ui.ts`, `src/demo-data.ts`, `public/index.html`, `public/boot.js`;
- the 7.2 tests `unit.test.ts`, `proxy.test.ts`, `xss-check.cjs`, `fake-backend.mjs`, `regression-7.1A.cjs`;
- demo mode (7.1A synthetic screens, including their formatting).

## 3. What uses what
| Screen | Live source (monitor mode) | Exact? |
|---|---|---|
| Command Center | decisions aggregate, approvals counts, finance summary, status / health / verify, first decision page | exact over all records in range |
| Agent Activity | decision audit pages + aggregate | exact totals; pages of 100 |
| Threat Monitoring | incidents pages + counts; findings and anomalies from the aggregate | exact |
| Approvals | effective-status counts over all approvals; all pending; all approvals paginated | exact |
| Agents | full registry + aggregate by agent + engine counter | exact |
| Financial Protection | finance summary, executions pages, UNKNOWN list, approval exposure, BLOCK count | exact as labelled; completed amounts are for the retained window only; BLOCK amounts **UNAVAILABLE** |
| Audit Center | audit pages + verify | exact totals; pages of 100 |

**Demo data:** demo mode only, as before. **Never** used as a fallback.

**UNAVAILABLE:**
- BLOCK-request amounts;
- the engine counter in compatibility mode;
- sections the role cannot read (with the permission named);
- Settings (planned).

## 4. Batch 7.2 accuracy defects found and fixed
1. **Invented currency:** live amounts were prefixed with `$`, but nothing records a currency. They are now shown as plain numbers with "no currency is recorded".
2. **Guessed approval amount:** read from `args.amount` (a field name guess). Now only the engine-recorded `financialExposure`, otherwise "not recorded".
3. **Expired approvals counted as pending:** the stored status stays PENDING after expiry. Effective status is now used everywhere, and the stored status is shown when it differs.
4. **`info` severity re-graded:** 7.2 shown `info` severities as `low` (the 7.2 validator mapped unknown values to `low`, and `info` was not in its list). The monitor validators keep the engine's full scale; unexpected values show as "unclassified".

## 5. Tests added
- **Core** `test/http/monitor.test.ts` (20 tests: 9 on each of memory and SQLite, plus 2):
  - aggregates equal the outcomes the engine returned to the agent, the bucket sums and the per-agent sums; inclusive range bounds;
  - audit pagination complete, ordered and duplicate-free while records arrive; invalid cursors and limits refused;
  - tie-break with identical timestamps;
  - effective status without mutation;
  - finance equal to the engine counter, retention behaviour, exact decimals;
  - registry includes inactive agents with no key material and equals `GET /v1/agents/:id`;
  - tenant isolation and RBAC on every route; client-supplied tenants refused;
  - no write on read;
  - range validation;
  - 8,000 real decisions (20,808 audit entries) on SQLite;
  - pure-function edge cases.
- **Dashboard:**
  - `unit-7.3` (6): validator consistency checks, effective status, recorded exposure, finance, severities; the compatibility metrics equal the server aggregate;
  - `proxy-7.3` (1): forwarding, pagination through the proxy, RBAC and tenancy, refusals (405), log hygiene;
  - `e2e-7.3` (61, browser): every screen against independent API reads, UI pagination, server filters, effective expiry, engine counter, no `$`, security, disconnect / recovery, session revocation, RBAC with **no 403 sent**, tenant isolation, the broken monitor fixture, compatibility mode, full-page screenshots at desktop, tablet and phone;
  - `xss-check-7.3` (9): payloads in every monitor-view string field.

## 6. Problems found during development (all understood)
- **`rbac.test.ts`** failed as soon as routes were added: the pinned contract, by design. Extended as described in section 1.
- **Test-code mistakes** in the new tests, corrected; none was a product defect:
  - concurrent logins of one account hit the existing per-account login throttle (correct behaviour), so the logins were made sequential;
  - the engine deduplicates identical pending approval requests, so generated amounts were made unique;
  - the audit type is `auth.login.succeeded`, not `auth.login`; the Audit Center's type list was rebuilt from the types the engine actually writes.

## 7. Security implications
- **New attack surface:** seven GET routes. They expose nothing beyond what the existing routes already expose under the same permissions, except two new derived figures: the engine spend counter (`execution:read`) and the full agent list (`agent:suspend`). Both stay within the caller's organization.
- **Aggregates and pages** are computed per request from stored rows. Cost grows with the size of the range; it was measured on SQLite (map, "Remaining gaps"). The existing per-IP and per-credential rate limits apply.
- **Dashboard:**
  - the token stays memory-only, and the request set is still GET + login/logout to the same origin (tested);
  - the role gating means no request is sent that the role would be refused (tested: no 403s);
  - the proxy allowlist grew only by the seven GET paths.

## 8. Known limitations
- Completed amounts older than the 24 h ledger retention, and BLOCK amounts, cannot be shown: engine changes would be needed (proposals in the map).
- Polling, not push. Lists are capped per screen (5,000 / 2,000 / 1,000 rows); reaching a cap is labelled.
- Search boxes filter the loaded rows only (labelled). Decision, agent, type and severity filters are applied by the server.
- Chromium only. No automated accessibility audit. TLS and reverse-proxy deployment untested. No production-scale benchmark beyond the measurement above.
- `dev/demo-backend.ts` is for development and demonstration only.
