# AIF Command Center (dashboard)

Web dashboard for the AIF enforcement core. Read-only, except for one action since Batch 7.4: an authorized administrator can **approve or reject a pending approval** from its detail view, after an explicit confirmation (the AIF backend enforces permission, tenant isolation, separation of duties, expiry and a single decision). Two modes:
- **LIVE:** sign in with an existing AIF administrator account; every screen is read from the AIF HTTP API through this folder's server. Since Batch 7.3 the screens use the read-only `GET /v1/monitor/*` views (exact aggregates, keyset pagination, agent registry, engine spend counter). Against an AIF API without those views the dashboard runs in a labelled **compatibility mode** on the Batch 7.2 endpoints.
- **DEMO:** clearly labelled synthetic data (Batch 7.1A), used when no backend is configured or chosen on the sign-in screen.

Requirements: Node >= 22.18 (as for the core). No extra dependencies: TypeScript from the root `package.json` builds the browser code; Playwright (preinstalled in the build sandbox) is needed only for the browser tests.

## Build
```bash
npm ci                                            # repository root, once
npx tsc -p dashboard/tsconfig.app.json            # compiles dashboard/src -> dashboard/public/*.js
```

## Run against a real AIF API
```bash
# 1. the AIF API (see the root README, section 3), with the dashboard proxy trusted for X-Forwarded-For:
AIF_TRUST_PROXY=127.0.0.1 node src/server-main.ts                          # listens on 127.0.0.1:8787
# 2. the dashboard, proxying the read-only allowlist to it:
AIF_API_URL=http://127.0.0.1:8787 node dashboard/serve.mjs 4173            # open http://127.0.0.1:4173
```
Note: the production `server-main.ts` registers no adapters, so agents cannot execute tools there. For a populated demonstration, use the development backend below.

## Run the synthetic demonstration (real AIF API, simulated adapters, synthetic data)
```bash
node --no-warnings dashboard/dev/demo-backend.ts --port 8787               # prints the work dir and the credentials file (mode 0600)
AIF_API_URL=http://127.0.0.1:8787 node dashboard/serve.mjs 4173
# sign in with an account from <work dir>/demo-credentials.json (e.g. nw-root in northwind-demo)
```
Options: `--dir <dir>` reuses a database across restarts; `--quiet-traffic` stops the background synthetic traffic; `--approval-ttl-ms <ms>` and `--rate-limit <n>` (development and tests only; defaults unchanged) shorten the approval lifetime and raise the per-agent rate limit.

## Demo mode only (no backend)
```bash
node dashboard/serve.mjs 4173
```

## Tests
```bash
AIF_ANCHOR_DIR=$(mktemp -d) node --no-warnings --test dashboard/test/unit.test.ts dashboard/test/proxy.test.ts
npx tsc -p dashboard/tsconfig.node.json                                    # strict type-check of dev/ and test/
node dashboard/test/e2e-live.cjs <screenshot dir>                           # live end-to-end (starts its own backends)
node dashboard/test/xss-check.cjs                                           # backend text is rendered as text
node dashboard/serve.mjs 4173 & node dashboard/test/regression-7.1A.cjs <screenshot dir>   # 7.1A demo regression (port 4173)
# Batch 7.3
AIF_ANCHOR_DIR=$(mktemp -d) node --no-warnings --test dashboard/test/unit-7.3.test.ts dashboard/test/proxy-7.3.test.ts
node dashboard/test/e2e-7.3.cjs <screenshot dir>                            # live data completeness (starts its own backends)
node dashboard/test/xss-check-7.3.cjs                                       # monitor-view text is rendered as text
# Batch 7.4
AIF_ANCHOR_DIR=$(mktemp -d) node --no-warnings --test dashboard/test/unit-7.4.test.ts dashboard/test/proxy-7.4.test.ts
node dashboard/test/e2e-7.4.cjs <screenshot dir>                            # approval workflows (starts its own backends)
node dashboard/test/xss-check-7.4.cjs                                       # approval detail / confirmation / result text
```
The core suite (`npm test`) includes the Batch 7.3 API tests (`test/http/monitor.test.ts`) and the Batch 7.4 decision tests (`test/http/approval-decisions*.test.ts`).

**Deciding approvals (Batch 7.4):** sign in as an administrator with `approval:decide` who did **not** open the agent's session. In the synthetic demo that is `nw-approver`, because sessions are opened by `nw-root`. Open Approvals, choose **Review details**, then **Approve…** or **Reject…**, tick the review box and confirm. The result shown is the backend's; an uncertain outcome is shown as OUTCOME UNKNOWN with the status the backend reports now. Start the demo backend with `--quiet-traffic` if you do not want its synthetic approver deciding approvals in the background.

Documents: `BATCH7_4_APPROVAL_DESIGN.md`, `BATCH7_4_IMPLEMENTATION_REPORT.md`, `BATCH7_4_SECURITY_TEST_REPORT.md`, `BATCH7_4_API_INTEGRATION_MAP.md`, `HANDOFF-batch7.4.md`; earlier: `BATCH7_3_IMPLEMENTATION_PLAN.md`, `BATCH7_3_IMPLEMENTATION_REPORT.md`, `BATCH7_3_TEST_REPORT.md`, `BATCH7_3_API_INTEGRATION_MAP.md`, `HANDOFF-batch7.3.md`; earlier: `BATCH7_2_API_INTEGRATION_MAP.md`, `BATCH7_2_IMPLEMENTATION_REPORT.md`, `BATCH7_2_TEST_REPORT.md`, `HANDOFF-batch7.2.md`, `BATCH7_1A_IMPLEMENTATION_REPORT.md`.
