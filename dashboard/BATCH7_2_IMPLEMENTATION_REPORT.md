# Batch 7.2: Live backend integration (implementation report)

**Result:** the AIF Command Center now signs in with the **existing** AIF administrator login and renders every screen from the **existing, unmodified** read-only AIF API. Demo mode from Batch 7.1A is preserved and clearly separated. **No backend, engine, authentication, database or policy file was changed** (recursive diff against the Batch 5 release: only `dashboard/` differs). Phase 6 remains **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED**; nothing here is an independent audit.

## Architecture
```
browser (memory-only token) ──same origin──> dashboard/serve.mjs ──read-only allowlist──> AIF HTTP API (unchanged)
                                               static files + /v1 proxy                      (src/http, Batch 5)
```
- **Why a proxy:** the browser needs a same-origin path to the API. The alternatives were enabling CORS on the AIF API (a backend configuration change) or serving the dashboard from the API (a backend code change). A proxy inside the existing dashboard server is the minimum change and keeps the backend untouched. It forwards a **fixed allowlist** of read routes plus login and logout, and answers 405 for everything else, so the dashboard cannot issue write operations even by mistake.
- **Proxy hygiene:** it forwards only `Authorization`, `Accept` and `Content-Type`; never cookies, and it does not pass `set-cookie` back. It **replaces** any client `X-Forwarded-For` with the real peer address. Bodies are capped at 16 KiB, the upstream timeout is 15 s (504), an unreachable backend returns 502, and responses carry the dashboard's security headers. The log records method, path, status and duration only: no headers, bodies, query strings or tokens.
- **Modes:** `/dashboard-config.json` says whether a backend is configured. Configured: the page opens on the **sign-in** screen, with an "Explore with DEMO DATA instead" option. Not configured: **demo** mode exactly as in 7.1A. Live and demo data are never mixed.

## Frontend changes (`dashboard/src`)
| File | Status | Purpose |
|---|---|---|
| `api.ts` | new | API client: memory-only token, 10 s timeout, failure classification (unauthorized / forbidden / timeout / network / invalid …), refuses any non-GET except login/logout |
| `validate.ts` | new | runtime validators for every response; field **whitelist** per record; malformed records dropped and counted |
| `live-metrics.ts` | new | pure metric functions: counts and sums over returned records only (decisions, trend buckets, approvals, ledger aggregates, findings, referenced agents) |
| `live.ts` | new | live store: per-section state, permission gating from `session.permissions`, non-overlapping polling (15 s, backoff to 60 s, paused while the tab is hidden), stale and disconnected detection, session-expiry handling |
| `live-views.ts` | new | live versions of the seven screens + sign-in, using the 7.1A components and styles; every card carries a source label |
| `app.ts` | modified | mode switch (sign-in / live / demo); live account menu with real Sign out; connection chip; live notifications; live re-render keeping filters, expanded rows, focus and scroll; null-safe panel toggles. **All demo views are unchanged.** |
| `ui.ts`, `demo-data.ts` | unchanged | reused |
| `format.ts` (one of the five preserved files) | unchanged, **now used** | formatters for live views |
| `dom.ts`, `data.ts`, `icons.ts` (preserved) | unchanged, **not used** | kept as instructed; candidates for removal in a later batch (`dom.ts` would help a move away from string templates) |
| `tsconfig.json` (preserved) | unchanged | extended by `tsconfig.app.json` (browser build) and new `tsconfig.node.json` (strict type-check of `dev/` and `test/`) |
| `public/styles.css` | appended | live / stale / partial / error / unavailable states, connection chip, sign-in form |
| `serve.mjs` | modified | proxy (above). Also fixed two latent 7.1A defects: a malformed `%` sequence could throw inside the request handler (now 400), and the traversal check accepted sibling paths starting with `public` (now requires `public/`) |
| `dev/demo-backend.ts` | new (dev only) | starts the **real, unmodified** AIF API on a temporary SQLite database with **simulated adapters** and synthetic orgs, users and agents, and drives synthetic traffic through the real agent endpoints |
| `test/*` | new | unit, proxy integration, end-to-end live, injection rendering, fake broken backend, 7.1A regression |

## Data-source labelling (mandatory separation)
| Label | Meaning | Where |
|---|---|---|
| **LIVE** | section loaded successfully on the last refresh | per card / section |
| **STALE** | backend unreachable; showing the last LIVE data with its time | per card, plus a banner and the top-bar chip |
| **PARTIAL DATA** | connected, but some sources failed | page banner, chip, sidebar footer |
| **DISCONNECTED** | the request could not reach the backend, or timed out | per card, banner, chip |
| **ERROR** | HTTP error or response failed validation; **no figures shown** | per card |
| **UNAVAILABLE** | no endpoint exists (e.g. blocked amounts), or the role lacks the permission | per card or row, with the reason |
| **DEMO DATA** | synthetic 7.1A data (demo mode only) | banner on every demo screen; never present in live mode (tested) |

Status rules: "Healthy" only from `/v1/health`; "Verified" only from `/v1/audit/verify`. The engine row says "Accepting requests" or "Failing closed" from `/v1/status` freshness. **No ACTIVE or PROTECTED claim is made anywhere.** Adapters are shown with the mode the backend reports (the demo backend's are `simulated`). Approve and Reject stay disabled ("not in this batch").

## What uses what
- **Real API data (live mode):** all seven screens; the sign-in backend badge; connection status; notifications (derived); account menu.
- **Demo data:** demo mode only (7.1A screens, unchanged).
- **Unavailable:** blocked transaction amounts; the engine's spend counter (replaced by a labelled ledger sum); agents without activity (no list endpoint); per-entry audit verification; Settings (planned).

## Security implications
- **No backend change**, so no change to enforcement, authentication, RBAC, tenant isolation, audit or migrations.
- **New component: the proxy.** It sees bearer tokens in transit (as any reverse proxy would) and binds to 127.0.0.1 by default. Running it behind TLS is a deployment requirement; TLS is not tested here.
- **Login throttling:** behind the proxy, AIF sees every dashboard user as coming from the proxy's address unless the API is started with `AIF_TRUST_PROXY=127.0.0.1`. Without that, the per-source login budget (50 attempts per 15 min) is shared by all dashboard users, so one person could exhaust it for everyone. The proxy already sends the real peer in `X-Forwarded-For`. Recommendation: set `AIF_TRUST_PROXY` when deploying the dashboard.
- **Token handling:** the token is kept in memory only, so a reload signs out of the dashboard; the server-side token stays valid until expiry or Sign out. A tab closed without signing out leaves a valid token until it expires (8 h absolute, 30 min idle).
- **XSS:** the views use string templates with `esc()` on every backend value. A dedicated test feeds HTML and script payloads in every field and confirms they render as text with nothing executed. The CSP keeps `script-src 'self'`; `style-src 'unsafe-inline'` remains (inline style attributes from 7.1A).

## Known limitations
- Polling, not push: each refresh makes 8 requests plus agent lookups (at most 50 agents, refreshed every 60 s). Executions, incidents and approvals are fetched in full each time.
- Decision metrics are computed from at most 5,000 entries per range (truncation is labelled); the audit table shows the latest 500.
- "Ledger amount today" is the dashboard's own sum, not the engine's counter.
- The trend chart buckets by UTC day.
- Tested only in Chromium; no automated accessibility audit.
- `dev/demo-backend.ts` is for development and demonstration only (simulated adapters, synthetic data, credentials in a 0600 file in a temporary directory).
