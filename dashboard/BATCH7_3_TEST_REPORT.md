# Batch 7.3: Test report

## Where each result comes from
| Label | Meaning | Logs (evidence archive) |
|---|---|---|
| **CANDIDATE ZIP (fresh extraction)** | `aif-command-center-batch7.3-candidate.zip` (SHA-256 `2733466b…`) extracted into an empty directory, then `npm ci`, then every suite. **All results in the summary table below.** | `logs/candidate/` |
| **FINAL ZIP (fresh extraction)** | The delivered `aif-command-center-batch7.3.zip`. It differs from the candidate **only** in this report and `HANDOFF-batch7.3.md` (diff in `logs/final/zip-diff.txt`). It was extracted again and **the full set below re-run**. | `logs/final/` (results also in the delivery message) |
| **DEVELOPMENT WORKSPACE only** | Runs during development, before packaging. Not counted as release evidence. | `logs/dev/` |

**Environment:** Node v22.23.4, npm 10.9.9, TypeScript 5.9.3, SQLite 3.53.4 (`node:sqlite`), Playwright 1.63.0 with Chromium, Linux 6.18 x86_64, 2 vCPU sandbox VM.

**Data:** synthetic accounts, synthetic data and simulated adapters only. No production credentials, real customer data or real external systems.

## Summary (CANDIDATE ZIP, fresh extraction)
| Suite | Command | Result |
|---|---|---|
| Dashboard browser build (strict) | `npx tsc -p dashboard/tsconfig.app.json` | exit 0 |
| Dashboard dev/test type check (strict) | `npx tsc -p dashboard/tsconfig.node.json` | exit 0 |
| Core type check (strict) | `npx tsc --noEmit` | exit 0 |
| Core test suite (original 316 + 20 new Batch 7.3 API tests) | `npm test` | **336/336** |
| Core SQLite suite | `npm run test:sqlite` | **67/67** |
| Dashboard unit + proxy (Batch 7.2, unchanged) | `node --test dashboard/test/unit.test.ts dashboard/test/proxy.test.ts` | **13/13** |
| Dashboard unit + proxy (Batch 7.3) | `node --test dashboard/test/unit-7.3.test.ts dashboard/test/proxy-7.3.test.ts` | **7/7** |
| Injection rendering, Batch 7.2 endpoints (unchanged) | `node dashboard/test/xss-check.cjs` | **8/8** |
| Injection rendering, monitor views | `node dashboard/test/xss-check-7.3.cjs` | **9/9** |
| Batch 7.1A regression (demo mode, unchanged) | `node dashboard/test/regression-7.1A.cjs <dir>` | **37/37** |
| Batch 7.2 live end-to-end (one assertion changed, see below) | `node dashboard/test/e2e-live.cjs <dir>` | **58/58** |
| Batch 7.3 live end-to-end | `node dashboard/test/e2e-7.3.cjs <dir>` | **61/61** |

## Existing tests: what changed and why
- **No existing test was deleted or weakened.**
- **`test/http/rbac.test.ts`:** the pinned admin-route contract gained 7 entries, and the count changed 33 → 40. The test itself says to update it together with HANDOFF 3-C. Its generated role × route matrix, on memory and SQLite, now exercises the new routes for every role.
- **`dashboard/test/e2e-live.cjs`:** one assertion changed from "the finance card contains `${n} · $`" to "contains `${n} · ` **and contains no `$`**". The count check is identical, and the currency check is reversed because the engine records no currency.
- **Unchanged:** every other 7.1A and 7.2 test and fixture.

## Coverage against the Batch 7.3 test list
| Required | Where | Result |
|---|---|---|
| Authentication, expired sessions | `monitor.test` (401 without credential / with agent key on every view); `e2e-7.3` (backend token revocation returns to sign-in, data dropped); `e2e-live` | pass |
| RBAC | `rbac.test` generated matrix (every role × 40 admin routes, 2 backends); `monitor.test` spot checks; `e2e-7.3`: auditor sees agents and approvals UNAVAILABLE, approver sees activity and audit UNAVAILABLE, **and no 403 was ever sent** | pass |
| Tenant isolation, cross-tenant access | `monitor.test`: org B's view of all 7 routes holds nothing of org A; an org A cursor returns nothing; `orgId` / `org` / `tenant` params get 400; `proxy-7.3`; `e2e-7.3` (Contoso: registry of 1, no Northwind text on any screen) | pass |
| Pagination: correctness, ordering, no duplicates | `monitor.test`: walk at page size 7, strictly descending; records added mid-walk never shift later pages; identical timestamps tie-break deterministically across page sizes; bad cursors and limits get 400; `e2e-7.3`: 100 → 200 rows equal the API's newest 200, unique and ordered; dashboard refuses duplicates across pages (fixture) | pass |
| Aggregates against underlying records | `monitor.test`: counts equal the outcomes the engine returned to the agent, buckets and per-agent sums add up, inclusive bounds; `e2e-7.3`: tiles equal an independent page-by-page walk of all decisions (> 300); `unit-7.3`: the dashboard's compatibility metrics equal the server function | pass |
| Empty, malformed and large datasets | empty org gives zeros and `nextCursor: null`; validators refuse inconsistent aggregates and counts (ERROR, no figures); **8,000 real decisions / 20,808 audit entries on SQLite**: exact aggregate in 306 ms, 16 pages of 500 walked in 1,349 ms | pass |
| Disconnection, timeouts, recovery | `e2e-7.3`: backend killed with 200 rows loaded, DISCONNECTED, rows kept as STALE; backend restarted, LIVE with the same 200 rows; finance timeout gives DISCONNECTED (fixture); `e2e-live` | pass |
| Audit-chain verification | `e2e-7.3` / `e2e-live`: `[data-verify="true"]` from `/v1/audit/verify`; chain head shown | pass |
| No credentials or tokens in browser storage or logs | `e2e-7.3`: storage and cookies empty; token and password not in the DOM; `proxy-7.3`: proxy log has no token or query string; evidence scanned (below) | pass |
| No dashboard write requests | `e2e-7.3`: only GET + login; `proxy-7.3`: POST / PUT / DELETE / PATCH and unlisted monitor paths get 405, never forwarded; `monitor.test`: no state change after reading every view 3 times | pass |
| No silent demo-data fallback | `e2e-7.3` broken fixture: every failure labelled ERROR or DISCONNECTED, PARTIAL DATA banner, no DEMO DATA; compatibility mode only on 404 and labelled | pass |
| Desktop, tablet, mobile | `e2e-7.3`: every screen at 1440×900 (×2), 900×1180 (×2) and iPhone 13, full-page screenshots, no horizontal overflow, "Load older" on mobile | pass |
| Existing 7.1A / 7.2 / core / SQLite suites rerun | table above | pass |

## Accuracy checks worth noting (Batch 7.3 e2e)
- **Expiry.** With a 30 s approval lifetime (dev flag), stored-PENDING approvals past expiry outnumber effective ones. The pending badge and tile equal the **effective** count, and expired approvals read "EXPIRED (stored PENDING)".
- **Engine counter.** The finance tile equals the API's engine counter, and the agents table shows each agent's counter.
- **Ledger by state.** Every row's count and recorded amount equal the API.
- **No currency.** No `$` appears on any live screen.

## Defects found during Batch 7.3 and fixed
The four Batch 7.2 accuracy defects are listed in the implementation report, section 4. The test-harness mistakes made while writing the new tests are in section 6. All causes are understood.

## Evidence hygiene
Before packaging, the evidence archive was scanned for every synthetic password, agent key and signing key of every demo instance created, and for token patterns. The scan result is in `logs/final/evidence-scan.txt`.

## Not tested
- Browsers other than Chromium; automated accessibility audit.
- TLS / reverse-proxy deployment; the real `server-main.ts` binary (`createApi` from the same code is used).
- Production-scale databases beyond the measurement above; long-running sessions; any real external provider.
