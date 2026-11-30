# Batch 7.4: Secure human approval workflows (implementation report)

**Result:**
- **Decisions from the dashboard.** Authorized administrators can approve or reject pending AIF approvals in the Command Center. A decision is reachable only through an approval detail view and an explicit confirmation step. It is sent as one request bound to the exact record reviewed, and the screen shows **only what the backend returned**.
- **No new mechanism.** The engine's existing approval mechanism (permission, tenant isolation, separation of duties, state checks, compare-and-set decision, HMAC-signed record, transactional audit, binding re-check and single-use consumption at execution) is reused unchanged.
- **Backend.** Two backend files gained narrowly scoped additions (section 1). There is no new route, no migration, and no change to the state machine, RBAC or tenant checks.
- **Other screens** stay read-only.

Phase 6 remains **PAUSED: INDEPENDENT SECURITY ASSESSMENT REQUIRED**. Batch 7.4 does not replace it, and nothing here claims production readiness or certification.

Design written before implementation: `BATCH7_4_APPROVAL_DESIGN.md`.

## 1. Backend changes (every changed backend file, and why)
| File | Change | Lines (+ / −) | Why it was necessary |
|---|---|---|---|
| `src/gateway.ts` | `decideApproval(…, expectedBindingHash?)` | +31 / −10 (the 10 are the old method body, the `decideApprovalView` signature line and three lines of `monitorAudit`, all replaced) | **G1, binding.** The decision request carried only an id, so a modified id would decide a *different* pending approval of the same org, one the human never saw. When `expectedBindingHash` is given, it must equal the stored, immutable `bindingHash` (constant-time compare, inside the decision transaction); otherwise `APPROVAL_MISMATCH` and nothing changes. It is optional, so existing API clients and every existing test keep working; the dashboard always sends it and the dashboard server requires it. |
| | refused attempts audited as `approval.decision_refused {by, approvalId, decision, code, bound}` | (same block) | **G2, accountability.** Before this, only successful decisions and RBAC denials were audited. A separation-of-duties attempt, or a decision on an expired, decided or mismatched approval, left no trace. The audit runs in its own transaction after the refusal and is best-effort: if the store cannot write, the refusal is still returned. Infrastructure failures are **not** recorded as policy refusals (tested). |
| | `monitorAudit` accepts `approvalId` | (same) | **G3, audit references.** It filters entries whose `data.approvalId` equals the given id, so the detail view can list that approval's audit trail. Read-only; `audit:read`; the org's own chain only. |
| `src/http/server.ts` | decision body schema adds `expectedBindingHash` (64 lowercase hex); `APPROVAL_MISMATCH → 409`; `approvalId` query on `GET /v1/monitor/audit` | +6 / −4 | The route-level declaration of the above, through the existing strict schema validation. |
| `HANDOFF.md` (root) | section 3-C rows 32 and 54 list the new optional fields | +2 / −2 | Documentation of the route table. |
| `test/http/approval-decisions.test.ts` | **new**, 18 tests (9 × memory / SQLite) | +182 | Section 4 |
| `test/http/approval-decisions-mp.test.ts` | **new**, 1 test: 3 real server processes on one SQLite database | +62 | Section 4 |

**Not changed:**
- `src/approvals.ts`: `applyDecision`, `checkApproval`, `consume`, `revoke`, the binding and the signature;
- both approval stores;
- RBAC and permissions; the route table (the pinned contract in `rbac.test.ts` is **unchanged**: still 40 admin routes);
- authentication, the audit format of existing events, migrations, policies, the execution state machine.

**Stop conditions:** none was met.
- Binding is verifiable (an immutable hash plus a signature).
- Single decision and single-use consumption are atomic: compare-and-set, proven by existing multi-process tests and the new bound multi-process test.
- Tenant isolation and separation of duties are enforced by the engine.
- No control had to be weakened.

## 2. Dashboard changes
| File | Status | Change |
|---|---|---|
| `src/approval-flow.ts` | **new** | The workflow: open detail → `startConfirm` → `submit` (**the only path that sends a decision**). Single-flight (the flag is set before any await). Pre-send re-read refuses locally if the record is no longer PENDING, has expired, or its binding changed ("NOT submitted"). One bound request, **never retried automatically**. `classify()` maps every result: `recorded` only for HTTP 200 whose record shows this decision by this user; definitive 4xx = `refused`; timeout / network / 5xx / 502 / 504 / unverifiable 200 = `unknown` ("may or may not have been applied"); 401 = back to sign-in. After every attempt the record is re-read and shown as "status the backend reports now". |
| `src/live-views.ts` | modified | Approvals list: cards get **only "Review details"** (no decision control on the list); history rows get "Details"; banner text updated. **New** detail view (exact tool, agent, target system from the tool catalog, engine-recorded amount, requester, session, expiry with countdown, risk, reasons, impact facts and missing figures, policy version, approval id, full binding hash, full redacted arguments, decision, audit references). Confirmation step (`role="alertdialog"`): restates the operation; optional reason; **"I have reviewed this exact operation" checkbox**; confirm disabled until ticked; double clicks ignored. Result panel. |
| `src/app.ts` | modified | Polling never re-renders Approvals while a confirmation is open or a decision is in flight. The flow is configured with the signed-in user and the sign-in handler, and reset on sign-in, sign-out and navigation (never mid-flight). |
| `src/api.ts` | modified | The client can POST only login, logout and `^/v1/approvals/apr_[0-9a-f]{16}/decision$`. New `decide()` validates its inputs; its 20 s timeout is longer than the server's 15 s, so a slow backend surfaces as a 504. `ApiError` uses explicit fields (no TypeScript parameter properties) so Node's test runner can load the module; behaviour is identical. |
| `src/validate.ts` | appended | `approvalDetail()`: whitelisted fields only (never `sig` or `dedupeKey`); a 64-hex `bindingHash` is required; amount only from the engine's impact report (`tool_args` provenance); target systems only from the tool catalog; effective status by the engine's expiry rule; arguments bounded to 4,000 characters. |
| `serve.mjs` | modified | **One** write route added to the fixed allowlist, with its own checks: JSON content type (415), 2 KiB cap (413), exact keys `decision` / `expectedBindingHash` (**required**) / `reason?` (400), canonical re-serialised body, bearer present (401). **Every POST must be same-origin** (`Origin` host match; `Sec-Fetch-Site` same-origin or none; otherwise 403). Everything else stays 405. The refusal message no longer says "read-only". |
| `public/styles.css` | appended | Decision buttons, confirmation panel, result panels, arguments block, phone layout. |
| `test/unit-7.4.test.ts`, `test/proxy-7.4.test.ts`, `test/e2e-7.4.cjs`, `test/xss-check-7.4.cjs`, `test/fake-backend-7.4.mjs` | **new** | Section 4 |
| `README.md`, `BATCH7_4_*.md`, `HANDOFF-batch7.4.md` | new / updated | Documents |

**Unchanged:**
- every Batch 7.1A, 7.2 and 7.3 test and fixture; **no existing test file was modified in this batch**;
- `dev/demo-backend.ts`; the other screens (read-only).

## 3. Existing tests whose assertions this batch touches by design (disclosed; none modified)
- **`e2e-live.cjs` (7.2) and `e2e-7.3.cjs`:** "approve / reject disabled". They inspect the Approvals **list**, which by design has no decision control, so they still pass. The enabled controls in the detail view are covered by the new `e2e-7.4.cjs`.
- **`proxy.test.ts` (7.2):** includes `POST /v1/approvals/apr_000000000000/decision → 405`. That id has 12 hex digits (malformed; real ids have 16), so it is still refused. Well-formed decision requests are now forwarded by design and are tested in `proxy-7.4.test.ts`.

## 4. Tests added
| Suite | Count | Covers |
|---|---|---|
| core `approval-decisions.test.ts` | 18 (memory and SQLite) | bound decision once, signed, audited (decider / decision / time / reason), no secret in the response; replay 409; wrong, foreign or malformed hash, and modified id; no credential, agent key, forged token; auditor, analyst and engineer 403 + `admin.denied`; cross-tenant 404 indistinguishable from not-found; idle-expired session 401; separation of duties 403 + audited; expired, revoked, rejected and consumed approvals 409; approve → one execution → CONSUMED → second use refused; 24 concurrent mixed decisions → exactly one; malformed and oversized bodies; store failure → 5xx, nothing changed, not recorded as a refusal; `approvalId` audit filter (exact, tenant-isolated) |
| core `approval-decisions-mp.test.ts` | 1 | 18 concurrent bound decisions across 3 server processes on one SQLite database → exactly one; a modified id decides nothing; 20 refusals audited; one payment at the provider |
| `unit-7.4` | 5 | client POST allowlist; outcome classification (never a false success); decision gating; detail validator (no `sig` or `dedupeKey`; hash required; amount only from the engine); nothing sent without a ticked confirmation |
| `proxy-7.4` | 2 | 15 malformed, unauthenticated or cross-origin requests refused **before** AIF (AIF records nothing); 12 other path and method variants → 405 (revoke, PUT / DELETE / PATCH / GET, sub-paths, upper-case or short ids, encoded traversal, double slash); AIF RBAC, tenancy and mismatch through the proxy; forged token; canonicalised valid decision and its replay; log hygiene; upstream timeout → 504, unreachable → 502 |
| `e2e-7.4` | 45 (browser) | section 5 of `BATCH7_4_SECURITY_TEST_REPORT.md` |
| `xss-check-7.4` | 6 (browser) | payloads in every detail, confirmation, audit-reference and error field |

## 5. Problems found during development (all understood)
1. **Test-code mistake:** the core test passed the approval id where the refund helper expects an options object. Corrected.
2. **Module could not load in tests:** Node's type-stripping test runner cannot load TypeScript parameter properties, which `api.ts` used. Rewritten with explicit fields; behaviour identical.
3. **Fixture date:** a 1970 `expiresAt` in a unit fixture made the record expired against the real clock, so the flow refused, correctly. Fixture corrected.
4. **Product wording:** the "unverifiable 200" outcome lacked the "may or may not have been applied" warning that every other uncertain outcome has. Found by `e2e-7.4`; the product text was fixed, not the test.
5. **Screenshots:** fixed bars cover parts of stitched full-page screenshots. Element-centred viewport screenshots were added beside the full-page ones; no UI change.

## 6. Security implications and known limitations
- **New capability:** a browser session with `approval:decide` can now change approval state. Everything that decides whether a change is allowed remains in AIF; the dashboard and its server only narrow what can be sent.
- **No re-authentication or MFA before deciding** (excluded from scope). A stolen in-memory token could decide within its lifetime (8 h absolute, 30 min idle), exactly as through the API.
- **Revoke** is not available in the dashboard (not requested; API only).
- **Separation of duties** is the engine's rule (decider ≠ the user who opened the session). It does not detect one person using two accounts.
- **CSRF:** the token is held in memory and sent as a header, with no cookies, and the proxy requires same-origin POSTs. Not tested against a TLS reverse proxy whose `Host` differs from the browser's origin (configure that proxy to preserve `Host`).
- **The demo backend** decides some approvals itself (synthetic traffic) unless started with `--quiet-traffic`; the tests use `--quiet-traffic`.
- Chromium only; no accessibility audit; TLS and production deployment untested.
