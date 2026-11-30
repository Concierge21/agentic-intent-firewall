# Batch 7.4: AIF API integration map (updated)

This map supersedes `BATCH7_3_API_INTEGRATION_MAP.md` (kept unchanged as the record of Batch 7.3), which covers every read route listed below. This document lists what Batch 7.4 changed, and the complete set of routes the dashboard uses.

**Envelope (every route):** `{ ok: true, data, correlationId }`, or `{ ok: false, error: { code, message }, correlationId }`.

**Authentication:** administrator bearer token from `POST /v1/auth/login`, held in browser memory only.

**Path:** browser → `dashboard/serve.mjs` (same origin, fixed allowlist) → AIF API.

## Changed in Batch 7.4 (no new route)
### `POST /v1/approvals/:approvalId/decision` (existing route; `approval:decide`: SUPER_ADMIN, ORG_ADMIN, APPROVER)
Request body (strict schema; unknown fields get 400):

| Field | Type | Required | Notes |
|---|---|---|---|
| `decision` | `"APPROVED"` \| `"REJECTED"` | yes | |
| `reason` | string ≤ 1000 | no | recorded on the record and in `approval.decided` |
| `expectedBindingHash` | 64 lowercase hex | **no (API)**; **yes (dashboard server)** | **Batch 7.4.** Must equal the approval's stored `bindingHash`, otherwise 409 `APPROVAL_MISMATCH` and nothing changes. |

Responses:

| Status | Code | Meaning | Dashboard shows |
|---|---|---|---|
| 200 | | decided; `data` = approval view (`status`, `decidedBy`, `decidedAt`, `reason`, …; never `sig` or `dedupeKey`) | **Recorded** (only if `data` confirms this decision by this user) |
| 400 | `INVALID` | body or id failed validation | NOT decided |
| 401 | `UNAUTHENTICATED` | no, invalid, expired or revoked token | back to sign-in |
| 403 | `FORBIDDEN` | role lacks `approval:decide` (audited `admin.denied`) | NOT decided |
| 403 | `SEPARATION_OF_DUTIES` | decider opened the session that requested it (audited `approval.decision_refused`) | NOT decided |
| 404 | `NOT_FOUND` | no such approval **in the caller's organization** (another tenant's id is indistinguishable) | NOT decided |
| 409 | `INVALID_STATE` | not PENDING (APPROVED, REJECTED, CONSUMED, REVOKED), expired, or decided concurrently | NOT decided |
| 409 | `APPROVAL_MISMATCH` | **Batch 7.4:** `expectedBindingHash` differs from the record | NOT decided |
| 5xx / timeout | | the outcome is not known to the client | **OUTCOME UNKNOWN**, then the re-read status |

**Guarantees (engine, unchanged):**
- exactly one decision per approval: SQLite compare-and-set on `status='PENDING'`; the in-memory store decides synchronously;
- the record is HMAC-signed;
- `approval.decided {by, approvalId, agentId, decision, reason, tool, argsHash}` is written in the same transaction;
- at execution the agent's resubmitted request must match the binding and the signature, and `consume()` is a compare-and-set `APPROVED → CONSUMED` (single use).

**New audit event:** `approval.decision_refused {by, approvalId, decision, code, bound}`, appended after any refusal with `NOT_FOUND`, `INVALID_STATE`, `SEPARATION_OF_DUTIES` or `APPROVAL_MISMATCH`. It is best-effort, and is not written for infrastructure failures.

### `GET /v1/monitor/audit` (Batch 7.3 route; `audit:read`)
New optional query `approvalId` (`apr_<16 hex>`): only entries whose `data.approvalId` equals it. These are `decision`, `approval.requested`, `approval.decided`, `approval.decision_refused`, `approval.revoked` and `execution` entries. Same pagination as before.

## Routes used by the dashboard (Batch 7.4)
| Section | Route | Permission |
|---|---|---|
| everything in `BATCH7_3_API_INTEGRATION_MAP.md` | unchanged read routes | as listed there |
| Approval detail (record) | `GET /v1/approvals/:approvalId` | `approval:decide` |
| Approval detail (audit references) | `GET /v1/monitor/audit?approvalId=…` | `audit:read` (otherwise shown UNAVAILABLE) |
| **Decision** | `POST /v1/approvals/:approvalId/decision` with `expectedBindingHash` | `approval:decide` |

## Dashboard server allowlist (complete)
- **GET:**
  - `/v1/health`, `/v1/auth/session`, `/v1/status`, `/v1/audit`, `/v1/audit/verify`, `/v1/incidents`;
  - `/v1/approvals`, `/v1/approvals/:id`, `/v1/executions`, `/v1/executions/:id`, `/v1/agents/:id`, `/v1/policies/current`;
  - `/v1/monitor/(agents|decisions|finance|approvals|executions|incidents|audit)`.
- **POST:** `/v1/auth/login`, `/v1/auth/logout`, **`/v1/approvals/apr_[0-9a-f]{16}/decision`** (Batch 7.4).
- **Checks on the decision route:**
  - JSON content type (415);
  - ≤ 2 KiB (413);
  - exact body with **required** `expectedBindingHash` (400 `INVALID_DECISION_BODY`);
  - bearer present (401);
  - canonical re-serialised body forwarded.
- **Every POST:** same-origin (`Origin` host equals `Host`; `Sec-Fetch-Site` same-origin or none), otherwise 403 `CROSS_ORIGIN_REFUSED`.
- **Everything else under `/v1`:** 405 `NOT_ALLOWED_BY_DASHBOARD`. This includes revoke, kill switch, policies, executions resolve, agents, users and tools writes.

## Remaining gaps (not implemented)
| Gap | Note |
|---|---|
| Re-authentication / MFA before a decision | out of scope (MFA / SSO excluded) |
| Revoke from the dashboard | not requested; API only |
| Agent names for the APPROVER role | the registry needs `agent:suspend`; the approver sees agent ids (labelled) |
| BLOCK amounts; completed amounts older than 24 h | unchanged from 7.3 (engine does not record them) |
