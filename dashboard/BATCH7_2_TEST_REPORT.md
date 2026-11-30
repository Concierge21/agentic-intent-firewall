# Batch 7.2: Test report

All results below were produced on a **fresh extraction of the Batch 7.2 candidate ZIP** after `npm ci` (logs: `logs/fresh/` in the evidence archive), unless marked "development tree". Synthetic accounts, synthetic data and simulated adapters only; no production credentials, real customer data or real external systems.

**Environment:** Node v22.23.4, npm 10.9.9, TypeScript 5.9.3, SQLite 3.53.4 (`node:sqlite`), Playwright 1.63.0 with Chromium, Linux 6.18 x86_64, 2 vCPU sandbox VM.

## Summary
| Suite | Command | Result |
|---|---|---|
| Dashboard browser build (strict) | `npx tsc -p dashboard/tsconfig.app.json` | exit 0 |
| Dashboard dev/test type-check (strict) | `npx tsc -p dashboard/tsconfig.node.json` | exit 0 |
| Core type-check (strict) | `npx tsc --noEmit` | exit 0 |
| Core test suite | `npm test` | **316/316** |
| Core SQLite suite | `npm run test:sqlite` | **67/67** |
| Dashboard unit + proxy integration | `node --test dashboard/test/unit.test.ts dashboard/test/proxy.test.ts` | **13/13** (8 unit, 5 proxy) |
| Live end-to-end (browser) | `node dashboard/test/e2e-live.cjs <dir>` | **58/58** |
| Injection rendering (browser) | `node dashboard/test/xss-check.cjs` | **8/8** |
| Batch 7.1A regression (browser, demo mode) | `node dashboard/test/regression-7.1A.cjs <dir>` | **37/37** |

No backend file was modified. The core suites were run anyway, to show the release still passes unchanged next to the dashboard.

## What each suite covers
**Unit (`unit.test.ts`, 8):**
- session validation whitelists its fields (a token-like field is never copied);
- malformed audit entries are dropped and counted, and a non-list is refused;
- decision findings are normalised and argument previews bounded;
- agent info never carries key material;
- execution states are validated, and the finance aggregates include reservations held by PENDING, EXECUTING and UNKNOWN executions only;
- decision counts and hourly or daily trend buckets are exact (empty input gives zeros, never invented values);
- approval counts, finding tally, ledger amount today and referenced-agent ordering;
- status and verify validators.

**Proxy integration (`proxy.test.ts`, 5), against the real AIF API (release test harness, in-memory):**
- no backend configured: config says demo only, `/v1` answers 503 and the security headers are present;
- path traversal (`/../`, `%2e%2e`) gives 403, and a malformed `%` encoding gives 400 with the server still running;
- **live:** a wrong password gets AIF's uniform 401; login, session, no-token 401 and forged-token 401 all pass through. RBAC: the auditor gets 403 on approvals and 200 on audit; the approver gets 403 on audit. **Tenant isolation:** orgB's admin sees only orgB audit entries and gets 404 for an orgA agent.
- **17 write or non-allowlisted requests refused with 405**: kill switch, policies, approval decision and revoke, execution resolve, agent register, suspend and rotate-key, user creation, tools, sessions, agent submit, password change, audit export, agent routes, DELETE and PATCH. **Backend state checked unchanged** afterwards: policy version, agent status, kill switch.
- logout through the proxy revokes the token (the same token then gets 401). The proxy log contains no password, no token and no query string.
- **header hygiene:** a client `X-Forwarded-For` is replaced with the real peer; cookies and custom headers are not forwarded; upstream `set-cookie` is not returned;
- **failures:** backend down gives 502 `BACKEND_UNREACHABLE`; a hanging backend gives 504 `BACKEND_TIMEOUT` within the proxy timeout; a malformed body is passed through unchanged for the client to reject; an oversized body gives 413.

**Live end-to-end (`e2e-live.cjs`, 58), Chromium against the real AIF API with simulated adapters, plus a broken fake backend:**

*Sign-in*
- opens on the sign-in screen, with the backend shown as reachable;
- a wrong password shows a generic error and the password field is cleared.

*Accuracy*
- the Command Center tiles **equal the backend decision records**, checked by querying the API directly (sample run: `72,61,3,8` vs `72,61,3,8`);
- the pending-approval badge equals the backend's pending count, and the UNKNOWN count equals the ledger's;
- blocked amounts show **UNAVAILABLE**;
- no "DEMO DATA" text appears anywhere in live mode;
- the adapters are reported as simulated.

*All seven screens*
- each section carries a valid source label, with no horizontal overflow;
- activity rows expand with the decision explanation, and the decision filter equals the backend BLOCK count;
- approve and reject are disabled;
- audit verification is shown;
- agent names appear and no agent key is in the page.

*Browser security*
- nothing in localStorage, sessionStorage or cookies;
- the token and the password never appear in the DOM;
- only GET requests plus the login POST were sent, all to the dashboard origin.

*Live refresh*
- 3 new backend decisions appear within one 15 s poll without a reload, and the last-update time advances;
- "Refresh now" fetches immediately.

*Connection loss*
- with the backend killed, the DISCONNECTED banner and chip appear;
- the last data stays visible, labelled **STALE**, and is never replaced by demo data;
- after the backend restarts, the dashboard returns to LIVE automatically.

*Session expiry*
- after the user's tokens are revoked on the backend (`cli.ts revoke-tokens`), the dashboard returns to sign-in with an explanation and no live record remains in the page.

*RBAC and sign-out*
- the auditor sees Approvals as **UNAVAILABLE (approval:decide)** and the audit log as LIVE;
- Sign out works.

*Tenant isolation in the UI*
- the Contoso admin sees only Contoso's agent; no Northwind data appears in the page.

*Broken backend*
- a malformed decisions page gives **ERROR** with no numbers;
- a sources failure shows the **PARTIAL DATA** banner instead of LIVE;
- an executions timeout gives **DISCONNECTED**;
- an incidents HTTP 500 gives **ERROR**;
- an empty approval list shows a LIVE empty state.

*Responsive, plus a global check*
- tablet and phone layouts have no overflow, the phone drawer works and the financial screen fits;
- no console or page errors.

**Injection rendering (`xss-check.cjs`, 8):** HTML and `<script>` payloads were placed in every backend string field (tool, agent name, arguments, reasons, findings, incident summary, approval fields, adapter names, status). On all seven screens, with every detail row and the notification panel open, the payloads render as text: no element is injected and nothing executes.

**Regression (`regression-7.1A.cjs`, 37):** the unchanged 7.1A browser checks against a dashboard server with no backend configured (demo mode). Navigation, charts, range control, filters, expandable rows, notifications, account menu, keyboard use, tablet and phone layouts, no console errors.

## Defects found during Batch 7.2 and fixed
1. The sign-in health check never read its response body, so the request stayed open in the browser. It now goes through the API client.
2. A JS error after Sign out: the account-menu click reached a document handler after the page had been replaced. The panel toggles are now null-safe, and their state resets on the sign-in screen.
3. The banner said LIVE DATA while sections were failing. Added the PARTIAL DATA state, with a test.
4. "Refresh now" wrapped onto two lines; the phone breadcrumb wrapped onto three lines.
5. Latent 7.1A server defects: a malformed `%` sequence in a URL threw an exception the request handler didn't catch (now 400); the traversal check accepted sibling paths that start with `public` (now it requires `public/`).
6. Test-harness mistakes (tests only, fixed before the final runs): Node's HTTP client normalised `/../` away, so raw paths are now sent; the demo traffic generator hit the rate limit and loop detection, so its traffic was varied and spread out.

## Not tested
- Browsers other than Chromium.
- Automated accessibility audit.
- TLS and reverse-proxy deployment.
- Production-sized databases (large audit logs).
- The real `server-main.ts` binary (the tests use `createApi` from the same release code, through the harness and the demo backend).
- Long-running sessions beyond the test duration.
- Any real external provider.
