# HANDOFF: Batch 7.4 (secure human approval workflows)

**State:** Batch 7.4 complete, delivered as `aif-command-center-batch7.4.zip` (SHA-256 in `SHA256SUMS-batch7.4.txt`). No later batch started.

**Phase 6:** **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED.** No independent audit has been performed. Batch 7.4 does not replace or complete one, and nothing here claims production readiness or certification.

**Starting point:** `aif-command-center-batch7.3.zip` (`6c376582…`), verified against `SHA256SUMS-batch7.3.txt`. That ZIP, its evidence ZIP and every earlier deliverable are unchanged byte for byte (re-verified at delivery). No file was deleted or overwritten during this batch; all work used new `mktemp` directories.

## 1. Lineage
| Step | Artifact | Note |
|---|---|---|
| Batch 5 release | `aif-enforcement-core-final.zip` (`cb1de6f9…`) | frozen |
| Phase 6 | none | PAUSED, independent assessment required |
| Batch 7.2 | `aif-command-center-batch7.2.zip` (`95f8feec…`) | live read-only integration |
| Batch 7.3 | `aif-command-center-batch7.3.zip` (`6c376582…`) | monitoring views, pagination, exact aggregates |
| **Batch 7.4** | `aif-command-center-batch7.4.zip` | this handoff |

## 2. What Batch 7.4 changed
Details: `BATCH7_4_IMPLEMENTATION_REPORT.md`. Design (written first): `BATCH7_4_APPROVAL_DESIGN.md`. API: `BATCH7_4_API_INTEGRATION_MAP.md`. Tests: `BATCH7_4_SECURITY_TEST_REPORT.md`.
- **Backend (2 source files, no new route):**
  - `src/gateway.ts`: optional `expectedBindingHash` binds a decision to the reviewed record; refused decisions are audited as `approval.decision_refused`; `approvalId` filter on the monitor audit view;
  - `src/http/server.ts`: body and query schema; `APPROVAL_MISMATCH → 409`.
  - Root `HANDOFF.md` 3-C rows 32 and 54 updated.
  - The state machine, `approvals.ts`, the stores, RBAC, tenant checks, authentication, the audit format of existing events and migrations are unchanged.
- **Core tests (new only):** `test/http/approval-decisions.test.ts` (18), `test/http/approval-decisions-mp.test.ts` (1).
- **Dashboard:**
  - new `src/approval-flow.ts`;
  - approval detail, confirmation and result views in `src/live-views.ts`;
  - `src/app.ts` render hold;
  - `src/api.ts`: one more allowed POST, and `decide()`;
  - `src/validate.ts`: `approvalDetail`;
  - `serve.mjs`: one write route with its own checks; same-origin POSTs;
  - `public/styles.css`; README.
- **Dashboard tests (new only):** `unit-7.4`, `proxy-7.4`, `e2e-7.4`, `xss-check-7.4`, `fake-backend-7.4`. **No existing test file was modified in Batch 7.4.**

## 3. How to launch
```bash
npm ci && npx tsc -p dashboard/tsconfig.app.json
node --no-warnings dashboard/dev/demo-backend.ts --port 8787 --quiet-traffic     # synthetic demo backend (real AIF API, simulated adapters)
AIF_API_URL=http://127.0.0.1:8787 node dashboard/serve.mjs 4173                  # open http://127.0.0.1:4173
```
- Credentials are in `<work dir>/demo-credentials.json`.
- To decide approvals, sign in as **`nw-approver`**. `nw-root` opened the demo sessions, so separation of duties blocks it.
- Without `--quiet-traffic`, the demo's synthetic approver also decides approvals in the background.
- Against a real deployment:
  - start the AIF API with `AIF_TRUST_PROXY=127.0.0.1 node src/server-main.ts`;
  - run `serve.mjs` with `AIF_API_URL` pointing at it;
  - TLS in front of both is required and untested; a reverse proxy must preserve `Host` (same-origin check).

## 4. Verification
See `BATCH7_4_SECURITY_TEST_REPORT.md` (fresh extraction of the candidate ZIP) and the evidence archive:
- `logs/candidate/`;
- `logs/final/`: the final ZIP, extracted again and fully re-run;
- `logs/dev-workspace-only/`.

## 5. Open items, risks and assumptions
- **No re-authentication or MFA before a decision** (excluded). Token lifetime: 8 h absolute, 30 min idle.
- **Revoke** is not in the dashboard (API only). Separation of duties is per account (one person with two accounts is not detected).
- **Approver role:** sees agent ids, not names, and no audit references (no `agent:suspend` or `audit:read`); both are labelled.
- **Not tested:** TLS / reverse proxy; browsers other than Chromium; accessibility audit; production-scale data; the real `server-main.ts` binary (`createApi` from the same code is used).
- **Unchanged from 7.3:** BLOCK amounts and completed amounts older than 24 h are not recorded by the engine.

## 6. Recommended next step (owner decides; nothing started)
1. **Resume Phase 6** with a genuinely independent assessor. With decisions now possible from a browser, this matters more than before.
2. If dashboard work continues (a later batch, requires approval), candidates are:
   - step-up re-authentication for decisions;
   - revoke with the same safeguards;
   - an agent-name field on approval views for approvers.

## 7. Resume prompt for the next session
> Continue AIF from `aif-command-center-batch7.4.zip` (check its SHA-256 against `SHA256SUMS-batch7.4.txt`). Read `dashboard/HANDOFF-batch7.4.md`, `dashboard/BATCH7_4_*.md` and the root `HANDOFF.md`. Extract into a new empty directory (do not delete anything), run `npm ci`, `npx tsc -p dashboard/tsconfig.app.json`, `npx tsc --noEmit`, `npm test`, `npm run test:sqlite` and the dashboard tests listed in `dashboard/README.md`, and show me the real output before changing anything. Phase 6 is PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED. Do only the batch I give you; keep the enforcement core and every existing test unchanged unless I approve otherwise.
