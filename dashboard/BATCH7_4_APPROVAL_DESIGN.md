# Batch 7.4: Secure human approval workflows (design)

Written **before implementation**, after inspecting the Batch 7.3 release: source, handoff, approval API, state machine, binding, consumption, RBAC, separation of duties, tenant checks, audit and the dashboard proxy.

**Starting point:** `aif-command-center-batch7.3.zip`, SHA-256 `6c376582f4b5fcb7f43f82777cc932f742236225044138d5cf6ae509006355f5`. It was verified against `SHA256SUMS-batch7.3.txt` together with the evidence ZIP and documents. The workspace is a new `mktemp` directory.

Phase 6 remains **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED**. Batch 7.4 does not replace it, and nothing here claims production readiness.

## 1. What the engine already guarantees (inspected)
| Requirement | Existing mechanism (file) | Verdict |
|---|---|---|
| Only authenticated administrators | `POST /v1/approvals/:approvalId/decision` is an admin-token route. Agent keys and missing tokens get 401 before routing to the handler (`src/http/server.ts`, credential-class test). | sufficient |
| Only authorized administrators | `access: A('approval:decide')`, then `Firewall.decideApproval` calls `guard(userId, orgId, 'approval:decide')`. Only SUPER_ADMIN, ORG_ADMIN and APPROVER hold it. A denial is audited as `admin.denied` (`src/gateway.ts`). | sufficient |
| Tenant isolation | The org comes from the token. `applyDecision` and both stores refuse `a.orgId !== approver.orgId` as **NOT_FOUND** (404), so another tenant's approval is indistinguishable from a non-existent one (`src/approvals.ts`, `src/sqlite/stores.ts`). | sufficient |
| Separation of duties | `applyDecision`: `approver.id === a.requestedBy` (the user who opened the agent session) gives **SEPARATION_OF_DUTIES** (403). | sufficient |
| Reject expired / revoked / consumed / already decided | `applyDecision`: status must be `PENDING`, and `expiresAt > now` (expired gives 409 `INVALID_STATE`). REVOKED, CONSUMED, APPROVED and REJECTED are all "not PENDING", so 409. | sufficient |
| One decision per approval, even under concurrency | SQLite: `UPDATE … WHERE id=? AND status='PENDING'` inside a transaction; exactly one writer changes the row, and the others get 409 "decided concurrently". Memory: the decision runs synchronously, so there is no interleaving. Covered by existing tests: `test/sqlite/multiprocess.test.ts` (6 racing processes give 1 decision and 1 audit entry) and `test/http/multiprocess.test.ts` (6 concurrent HTTP decisions across 3 server processes give 1). | sufficient |
| Binding to the intended action | At creation, `bindingHash = hash(org, agent, session, tool, exact args, policy version, expiresAt)`. A decision is HMAC-signed (`approvalSig`: id, status, decider, binding). At execution, `checkApproval` re-derives the binding from the agent's resubmitted request and refuses any difference (`APPROVAL_MISMATCH`) or a bad signature. | sufficient **for execution**. The **decision request** carries only the id (gap G1). |
| Single-use consumption | `consume()` is an atomic compare-and-set `APPROVED → CONSUMED` (both stores), and the only step that confers the right to execute. The idempotency key and execution token stop a repeat. | sufficient (unchanged) |
| Decision audit | `approval.decided {by, approvalId, agentId, decision, reason, tool, argsHash}` is written **in the same transaction** as the decision, on the signed hash-chained log. The record keeps `decidedBy`, `decidedAt`, `reason` and `sig`. | sufficient for successful decisions. **Refused attempts leave no trace** (gap G2). |
| Fail closed | Any exception in the transaction rolls back and the request fails. Restore lockdown and read-only databases refuse writes. | sufficient |
| No secrets to the browser | `approvalView` omits `sig` and `dedupeKey`. `bindingHash` is a public content hash, already returned by `GET /v1/approvals`. Tokens are memory-only in the dashboard. | sufficient |

**Conclusion:**
- No new approval mechanism is needed, and none will be built.
- The stop conditions do not apply: binding is verifiable, consumption is atomic, and tenant isolation and separation of duties are enforced by the engine.

## 2. Gaps and the minimum backend changes
| # | Gap | Minimum change | Why it is necessary |
|---|---|---|---|
| G1 | The decision request names only an id. If the id is modified (by a bug, a tampered request or a mixed-up row), the server decides **another** pending approval of the same org, one the human never reviewed. | Optional body field **`expectedBindingHash`** on the existing decision route (64 lowercase hex). When present, it must equal the stored `bindingHash`, checked inside the decision transaction; otherwise **409 `APPROVAL_MISMATCH`** and nothing changes. The binding is immutable after creation, so there is no check-then-act race. **Optional** so existing API clients and tests keep working; the **dashboard always sends it, and the dashboard server requires it**. | Requirement 4 (bind each decision to the exact record and action) |
| G2 | Refused decision attempts (separation-of-duties violation, expired, already decided, mismatch, not found) leave no audit entry; only RBAC denials do. | After a refused decision, append **`approval.decision_refused {by, approvalId, decision, code}`** in its own transaction. It is best-effort: if the store cannot write (for example during restore lockdown), the original refusal is still returned. Nothing is "fallen back" to. | Requirement 8 and the audit-verification tests: a separation-of-duties attempt must be visible |
| G3 | The dashboard's "audit references" for one approval need the audit entries that name it. No filter exists. | Optional **`approvalId`** query filter on the existing Batch 7.3 route `GET /v1/monitor/audit` (`audit:read`): entries whose `data.approvalId` equals it. Read-only. | Phase C, "decision history and audit references", without scanning every page client-side |

Also required: the status map entry `APPROVAL_MISMATCH: 409`.

**Not changed:**
- the state machine, `applyDecision`, `checkApproval`, `consume`, `revoke`;
- RBAC, the permission matrix, the route table and the pinned route contract (no new route);
- the audit format of existing events; migrations; policies.

**Not added:**
- revoke from the dashboard (not requested; it stays API-only);
- re-authentication / MFA (excluded);
- notification channels.

## 3. Workflow
```
Approvals list ──"Review" (no decision controls on the list)──> Approval detail
  detail: agent (id; name if the role may read the registry), session, requested by, tool, full arguments (redacted by AIF),
          target systems (impact.connectedSystems, tool catalog), recorded amount (only engine-recorded exposure),
          affected count / reversibility / sensitivity / missing figures, risk + reasons, policy version, created, expiry
          countdown, effective + stored status, decision (by / at / reason), audit references (needs audit:read)
  actions, only if ALL hold: effective status PENDING · the role has approval:decide · signed-in user ≠ requestedBy
          (otherwise the reason is shown; the server enforces regardless)
"Approve…" / "Reject…" ──> confirmation step (in place, focus-trapped):
          the exact operation restated (tool, agent, arguments, amount, expiry, binding hash prefix), optional reason (≤ 1000),
          checkbox "I have reviewed this exact operation" (confirm disabled until checked)
"Confirm" ──> (1) GET /v1/approvals/:id: refuse locally if it is no longer PENDING or bindingHash changed (stale)
              (2) POST /v1/approvals/:id/decision {decision, reason, expectedBindingHash}: one request; the button is disabled while in flight
              (3) the result shown is the BACKEND's:
                  200          → "Recorded by the backend: APPROVED by <user> at <time>", from the response record
                  409 / 403 / 404 → "NOT decided: <reason from the backend>"
                  401          → session ended: back to sign-in
                  timeout / network / 5xx / 502 / 504 → "OUTCOME UNKNOWN: the request may or may not have been applied"
              (4) always re-read GET /v1/approvals/:id and show the status the backend now reports, then refresh all lists
```

**Rules:**
- No decision from a row click, keyboard Enter on a row, double-click or background poll. Polling never re-renders the screen while the confirmation step is open.
- **A success message is shown only for an HTTP 200 decision response.** After an uncertain outcome, the re-read record is shown with the label "status reported by the backend now"; it is never presented as "your approval succeeded".

## 4. Dashboard server (proxy) boundary
Exactly one write route is added to the fixed allowlist: `POST ^/v1/approvals/apr_[0-9a-f]{16}/decision$`.

For that route only, the proxy:
- requires `Content-Type: application/json` (415);
- caps the body at 2 KiB (413);
- requires the body to parse as a JSON object (400) with **exactly** the keys `decision` (`APPROVED` | `REJECTED`), `expectedBindingHash` (required, 64 lowercase hex) and an optional `reason` (string, ≤ 1000); any other key or type gets 400;
- forwards a **re-serialised** canonical body, never the raw bytes;
- refuses a cross-site request: an `Origin` that is not the dashboard's own, or `Sec-Fetch-Site: cross-site`, gets 403;
- requires an `Authorization` header, otherwise 401 locally.

Unchanged:
- **Everything else stays refused** with 405: revoke, other methods, other paths, sub-paths, malformed ids.
- The token still lives only in memory and is sent as a header. There are no cookies, so a cross-site page cannot ride on the session (CSRF has no credential to use).
- The proxy never logs bodies or reasons.

## 5. Security boundaries
| Boundary | Enforced by |
|---|---|
| who may decide | AIF (`guard` + `applyDecision`). The dashboard only hides controls. |
| which approval, which action | AIF (org from token; `expectedBindingHash`). The proxy requires the hash. |
| how many decisions | AIF compare-and-set (SQLite) / synchronous step (memory) |
| what executes | AIF at execution: binding re-check, signature, `consume()` compare-and-set, idempotency |
| what the browser can send | `api.ts` refuses every non-GET except login, logout and this one route; the proxy validates shape and origin |
| what the browser can see | approval views without `sig` or `dedupeKey`; tokens in memory only |

## 6. Tests planned (Phase E)
- **Core** (new `test/http/approval-decisions.test.ts`, memory and SQLite):
  - unauthenticated, agent key, expired session (401);
  - auditor, analyst, security engineer (403 + `admin.denied`);
  - cross-tenant (404; nothing changes; no org A data in the response);
  - separation of duties (403 + `approval.decision_refused`);
  - expired, revoked, consumed, already approved or rejected (409; no second `approval.decided`);
  - replayed identical request (409);
  - wrong, foreign or malformed `expectedBindingHash` (409 / 400);
  - modified approval id with the original hash (409);
  - malformed, extra-field and oversized bodies (400 / 413);
  - 24 concurrent mixed decisions from two approvers (exactly one 200 and one `approval.decided`);
  - approve → the agent executes once → CONSUMED; replay of the execution refused; decision on CONSUMED is 409;
  - audit chain verifies after all of the above; refused attempts audited with their code;
  - store failure during the decision (5xx, status unchanged);
  - `approvalId` audit filter (exact entries, tenant-isolated);
  - responses carry no `sig` or `dedupeKey`.
- The existing multi-process race tests stay as they are and are re-run.
- **Dashboard:**
  - `proxy-7.4` (exact route; body shape; content type; size; origin; every other approval path and method refused; log hygiene);
  - `unit-7.4` (client request allowlist; outcome classification);
  - `e2e-7.4` (browser):
    - approve and reject flows at desktop, tablet and phone;
    - separation-of-duties notice;
    - no decision on row click, Enter or double-click (counted POSTs);
    - one POST per confirmation;
    - stale record and concurrent decision from a second browser (409 shown, never success);
    - expiry while open;
    - session revoked during review;
    - backend timeout and 500 (fixture) shown as OUTCOME UNKNOWN or an error, never success;
    - no token in storage or DOM; only the expected requests;
    - full-size screenshots;
  - `xss-check-7.4` (payloads in every detail and confirmation field).
- **Reruns:** all 7.1A, 7.2 and 7.3 suites unchanged, plus `npm test` and `npm run test:sqlite`.
- **Disclosure:** two older assertions ("approve / reject disabled" in `e2e-live.cjs` and `e2e-7.3.cjs`) inspect the **list**. By design the list carries no decision control, so they stay true; the reports say so.
