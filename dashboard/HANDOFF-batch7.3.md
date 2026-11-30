# HANDOFF: Batch 7.3 (live data completeness and monitoring)

**State:** Batch 7.3 complete, delivered as `aif-command-center-batch7.3.zip` (SHA-256 in `SHA256SUMS-batch7.3.txt`). No later batch started.

**Phase 6:** **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED.** No independent audit has been performed. Batch 7.3 does not replace or complete one, and nothing here claims production readiness or certification.

**Starting point:** `aif-command-center-batch7.2.zip` (`95f8feec…`), verified against `SHA256SUMS-batch7.2.txt`. That ZIP, its evidence ZIP and every earlier deliverable are unchanged byte for byte (re-verified at delivery).

## 1. Lineage
| Step | Artifact | Note |
|---|---|---|
| Batch 5 release | `aif-enforcement-core-final.zip` (`cb1de6f9…`) | frozen |
| Phase 6 | none | PAUSED, independent assessment required |
| Batch 7.1A | visual foundation, demo data | preserved |
| Batch 7.2 | `aif-command-center-batch7.2.zip` (`95f8feec…`) | live read-only integration; preserved |
| **Batch 7.3** | `aif-command-center-batch7.3.zip` | this handoff |

## 2. What Batch 7.3 changed
Full list with explanations: `BATCH7_3_IMPLEMENTATION_REPORT.md`. API: `BATCH7_3_API_INTEGRATION_MAP.md`. Plan written before implementation: `BATCH7_3_IMPLEMENTATION_PLAN.md`. Tests: `BATCH7_3_TEST_REPORT.md`.
- **Backend (additive, read-only):**
  - new `src/monitor.ts`;
  - seven guarded read methods appended to `Firewall` (`src/gateway.ts`);
  - `DirectoryPort.listAgents` (`src/ports.ts`, `src/registry.ts`, `src/sqlite/stores.ts`);
  - seven `GET /v1/monitor/*` routes (`src/http/server.ts`);
  - no migration; no change to decisions, the state machine, authentication, RBAC, tenant checks, audit format or policies.
- **Core tests:**
  - new `test/http/monitor.test.ts`;
  - `test/http/rbac.test.ts` pinned contract **extended** (7 entries, count 33 → 40; nothing removed or relaxed);
  - root `HANDOFF.md` section 3-C gains rows 48 to 54.
- **Dashboard:**
  - `src/live.ts`, `src/live-views.ts` rewritten;
  - `src/validate.ts`, `src/live-metrics.ts` appended (7.2 functions unchanged);
  - `src/app.ts` notifications;
  - `serve.mjs` allowlist (+7 GET paths);
  - `public/styles.css` appended;
  - `dev/demo-backend.ts` (idle agent; optional test flags);
  - README.
- **Dashboard tests:**
  - new `unit-7.3.test.ts`, `proxy-7.3.test.ts`, `e2e-7.3.cjs`, `xss-check-7.3.cjs`, `fake-backend-7.3.mjs`;
  - **one** 7.2 assertion changed in `e2e-live.cjs`: the `$` currency check, now "count shown and no `$`".

## 3. How to launch
```bash
npm ci && npx tsc -p dashboard/tsconfig.app.json
node --no-warnings dashboard/dev/demo-backend.ts --port 8787          # synthetic demo backend (real AIF API + 7.3 views, simulated adapters)
AIF_API_URL=http://127.0.0.1:8787 node dashboard/serve.mjs 4173       # open http://127.0.0.1:4173; credentials: <work dir>/demo-credentials.json
```
Against a real deployment:
- start the AIF API with `AIF_TRUST_PROXY=127.0.0.1 node src/server-main.ts`;
- run `serve.mjs` with `AIF_API_URL` pointing at it;
- TLS in front of both is required and untested.

A dashboard pointed at an AIF API older than 7.3 runs in a labelled compatibility mode.

## 4. Verification
See `BATCH7_3_TEST_REPORT.md` (fresh extraction of the candidate ZIP) and the evidence archive:
- `logs/candidate/`: the candidate ZIP;
- `logs/final/`: the final ZIP, extracted again and fully re-run;
- `logs/dev/`: development workspace only.

## 5. Open items, risks and assumptions
- **Not derivable from what the engine records** (shown UNAVAILABLE or labelled; proposals in the map, each needing approval and an engine change):
  - amounts of BLOCKed requests;
  - completed amounts older than the ledger's 24 h retention.
- **Deployment:**
  - TLS untested;
  - `AIF_TRUST_PROXY` must be set behind the proxy;
  - aggregates are computed per request: measured on SQLite with 20,808 audit entries, but not at production scale.
- **Frontend:**
  - Chromium only; no accessibility audit;
  - search boxes filter the loaded rows only (labelled);
  - display caps per list are labelled when reached.
- **Assumptions not verified:** production-sized databases; other browsers; reverse-proxy / TLS deployments; the real `server-main.ts` binary (tests use `createApi` from the same code).

## 6. Recommended next step (owner decides; nothing started)
1. **Resume Phase 6** with a genuinely independent assessor before any production use.
2. If dashboard work continues, a possible Batch 7.4 (requires approval). Candidates:
   - the engine-side recording needed for BLOCK amounts and long-range completed amounts (audit-format change; needs review);
   - or the first write operation (approval decisions behind re-authentication).

## 7. Resume prompt for the next session
> Continue AIF from `aif-command-center-batch7.3.zip` (check its SHA-256 against `SHA256SUMS-batch7.3.txt`). Read `dashboard/HANDOFF-batch7.3.md`, `dashboard/BATCH7_3_*.md` and the root `HANDOFF.md`. Extract into an empty directory, run `npm ci`, `npx tsc -p dashboard/tsconfig.app.json`, `npx tsc --noEmit`, `npm test`, `npm run test:sqlite` and the dashboard tests listed in `dashboard/README.md`, and show me the real output before changing anything. Phase 6 is PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED. Do only the batch I give you; keep the enforcement core and every existing test unchanged unless I approve otherwise.
