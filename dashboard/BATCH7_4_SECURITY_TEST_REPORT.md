# Batch 7.4: Security test report (human approval workflows)

## Where each result comes from
| Label | Meaning | Logs (evidence archive) |
|---|---|---|
| **CANDIDATE ZIP (fresh extraction)** | `aif-command-center-batch7.4-candidate.zip` (SHA-256 `ccd3d03c…`) extracted into a new empty directory, then `npm ci`, then every suite. **All results below.** | `logs/candidate/` |
| **FINAL ZIP (fresh extraction)** | The delivered `aif-command-center-batch7.4.zip`. It differs from the candidate **only** by adding this report and `HANDOFF-batch7.4.md` (diff in `logs/packaging-verification/`). It was extracted again and **the full set re-run**. | `logs/final/` (results also in the delivery message) |
| **DEVELOPMENT WORKSPACE only** | Runs during development. Not release evidence. | `logs/dev-workspace-only/` |

**Environment:** Node v22.23.4, npm 10.9.9, TypeScript 5.9.3 (project-pinned, checked after `npm ci`), SQLite 3.53.4 (`node:sqlite`), Playwright 1.63.0 with Chromium, Linux x86_64, 2 vCPU sandbox VM.

**Data:** synthetic accounts, synthetic data and simulated adapters only.

**Baseline** (Batch 7.3 ZIP before any change, fresh extraction): 336/336, 67/67, 13/13, 7/7, 8/8, 9/9, 37/37, 58/58, 61/61 (`logs/baseline-7.3-before-changes/`).

## Summary (CANDIDATE ZIP, fresh extraction)
| Suite | Command | Result |
|---|---|---|
| Dashboard browser build (strict) | `npx tsc -p dashboard/tsconfig.app.json` | exit 0 |
| Dashboard dev/test type check (strict) | `npx tsc -p dashboard/tsconfig.node.json` | exit 0 |
| Core type check (strict) | `npx tsc --noEmit` | exit 0 |
| Core suite (the 336 of Batch 7.3 + 19 new decision tests) | `npm test` | **355/355** |
| Core SQLite suite | `npm run test:sqlite` | **67/67** |
| Dashboard unit + proxy, 7.2 (unchanged) | `node --test dashboard/test/unit.test.ts dashboard/test/proxy.test.ts` | **13/13** |
| Dashboard unit + proxy, 7.3 (unchanged) | `node --test dashboard/test/unit-7.3.test.ts dashboard/test/proxy-7.3.test.ts` | **7/7** |
| Dashboard unit + proxy, 7.4 | `node --test dashboard/test/unit-7.4.test.ts dashboard/test/proxy-7.4.test.ts` | **7/7** |
| Injection rendering 7.2 / 7.3 (unchanged) | `xss-check.cjs`, `xss-check-7.3.cjs` | **8/8**, **9/9** |
| Injection rendering 7.4 | `xss-check-7.4.cjs` | **6/6** |
| 7.1A regression (demo mode, unchanged) | `regression-7.1A.cjs` | **37/37** |
| 7.2 live end-to-end (unchanged) | `e2e-live.cjs` | **58/58** |
| 7.3 live end-to-end (unchanged) | `e2e-7.3.cjs` | **61/61** |
| **7.4 approval workflows (browser)** | `e2e-7.4.cjs` | **45/45** |

**No existing test was modified, weakened or removed in Batch 7.4.** Two older assertions are affected by design and still pass; see `BATCH7_4_IMPLEMENTATION_REPORT.md`, section 3.

## Required tests and where they are proven
| Required test | Proven by | Result |
|---|---|---|
| Unauthenticated approval attempts | core: no credential, agent key, forged token → 401; proxy: no bearer → 401 before AIF; forged token through the proxy → 401 | pass |
| Expired sessions | core: idle-expired admin session → 401; e2e: tokens revoked on the backend while the confirmation is open → sign-in, **no decision sent**, still PENDING | pass |
| Insufficient permissions | core: AUDITOR, SECURITY_ANALYST, SECURITY_ENGINEER → 403 + `admin.denied`; proxy: auditor → 403; e2e: auditor sees Approvals UNAVAILABLE with no review or decision controls | pass |
| Cross-tenant approval access | core: org B → 404, indistinguishable from a non-existent id, nothing of org A in the response, org A unchanged; proxy: same through the dashboard server | pass |
| Separation-of-duties violations | core: the session opener gets 403 `SEPARATION_OF_DUTIES`, audited with `approval.decision_refused`; another admin may then decide; e2e: UI shows the reason and no controls; a direct request through the dashboard server is refused by AIF and audited | pass |
| Expired approvals | core: 409; e2e: expiry while the confirmation is open → "NOT submitted", nothing sent; a direct request afterwards → 409 | pass |
| Revoked approvals | core: 409 | pass |
| Already-consumed approvals | core: approve → one execution → CONSUMED; a second use refused; a decision on it → 409; exactly one `SUCCEEDED` execution entry | pass |
| Concurrent approval and rejection | core: 24 concurrent mixed decisions (2 approvers) → exactly 1 recorded, 23 → 409, 23 refusals audited; **3 real server processes on one SQLite DB**: 18 concurrent bound decisions → exactly 1, one payment at the provider; e2e: two browser sessions confirm at the same moment → exactly one page shows RECORDED, the backend has exactly one decision, the other page never claims success | pass |
| Replayed requests | core: identical request after success → 409, no second `approval.decided`; proxy: replay → 409 | pass |
| Duplicate submissions | e2e: double-click on confirm sends **exactly one** request; row / card click, double-click and Enter decide nothing; a forced click on the un-ticked confirm sends nothing; the fixture shows no automatic retries | pass |
| Modified approval IDs or action details | core: id B with A's hash → 409 `APPROVAL_MISMATCH` (both stay PENDING), and the same across 3 processes; wrong or foreign hash → 409; malformed hash → 400; e2e: the record's binding changed after review → "NOT submitted", **0 requests** (fixture count); the record decided elsewhere → "NOT submitted" or the backend's 409 shown | pass |
| Malformed and oversized bodies | core: 7 malformed bodies, invalid JSON and a non-object → 400, 2 MB → 413 / 400, malformed id → 400; proxy: 15 refusals **before AIF** (AIF recorded no refusal), content type 415, more than 2 KiB → 413 | pass |
| Backend timeouts and unavailable services | proxy: hanging AIF → 504 `BACKEND_TIMEOUT`; nothing listening → 502; e2e fixture: decision never answers (504), HTTP 500, unverifiable 200, connection dropped (502) → each shown as **OUTCOME UNKNOWN** ("may or may not have been applied") with the re-read status, never as success; core: store failure during the decision → 5xx, nothing changed, not recorded as a refusal | pass |
| Audit event creation and verification | core: `approval.decided {by, decision, reason, tool, argsHash}` at the decision time; `approval.decision_refused {by, approvalId, decision, code, bound}` for every refusal; `audit.verify` ok after each scenario and across processes; e2e: the decider and reason checked through `GET /v1/monitor/audit?approvalId=`, and the audit references shown to an admin | pass |
| Token and secret exposure | core: decision responses have no `sig` or `dedupeKey`; unit: the detail view model cannot carry them; e2e: nothing in localStorage, sessionStorage or cookies; no password, token pattern or signature in the DOM; proxy: no token, body, reason or hash in the dashboard server log; evidence scan | pass |
| Unauthorized proxy paths and methods | proxy: 12 variants → 405 (revoke; PUT, DELETE, PATCH and GET on the decision path; `/decision/extra`; upper-case id; 12-hex id; encoded `%2f..%2f` traversal; double slash; `/v1/approvals` POST; `/v1/approvals/decision`); cross-origin `Origin`, look-alike origin, `Sec-Fetch-Site` cross-site or same-site → 403; unit: the client refuses any other POST | pass |
| Desktop, tablet and mobile approval flows | e2e: approve on desktop (1440×900 ×2), reject on tablet (900×1180 ×2), approve on phone (iPhone 13); no horizontal overflow; full-size screenshots | pass |
| Only one valid decision can consume an approval | concurrency rows above, plus core "approve → one execution → CONSUMED → second use refused" and the multi-process single payment | pass |
| A failed or uncertain request is never shown as a successful approval | unit: `classify()` returns "recorded" only for a 200 confirming this decision by this user; every 4xx is "refused", every 5xx, timeout or network error "unknown"; e2e: four failing fixture modes plus the concurrent loser and the stale-view 409 never show "Recorded"; injection test: a 409 with payloads still shows "refused" | pass |
| Injection (XSS) on the new screens | `xss-check-7.4`: payloads in tool, agent, requester, session, arguments (keys and values), risk, reasons, target systems, sensitivity, missing figures, notes, audit references (type, decider, code, decision, correlation) and the backend error message; rendered as text, nothing executed | pass |

## Test technique notes (disclosed)
- **Stale-view 409 test (e2e C):** the browser's single pre-submit re-read is served the earlier PENDING snapshot through Playwright request interception, which reproduces the race window deterministically. The decision request itself goes to the real backend, which refuses it (409), and the following re-read is real.
- **Expiry test:** the demo backend runs with a 45 s approval lifetime (`--approval-ttl-ms`, an existing development option), and the test waits for real expiry.
- **Concurrency:** two browser sessions of the same approver press confirm in the same instant. Either both reach the backend (one 200, one 409) or the second one's re-read already sees the decision ("NOT submitted"); both are non-success. The run recorded `recorded / refused`.

## Defects found during Batch 7.4
- **Product:** the "unverifiable 200" outcome lacked the "may or may not have been applied" warning. Found by `e2e-7.4` and fixed in the product.
- **Test code:** the other development issues were in test code (implementation report, section 5). No security defect was found in the engine's approval mechanism.

## Not tested
- TLS and reverse-proxy deployments (the same-origin check relies on a preserved `Host`).
- Browsers other than Chromium; accessibility audit.
- Production-scale data; long sessions; the real `server-main.ts` binary.
- Re-authentication or MFA (out of scope).
