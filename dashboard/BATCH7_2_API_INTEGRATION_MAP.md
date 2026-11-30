# Batch 7.2: AIF API integration map

**Source of truth:** the unmodified Batch 5 HTTP API (`src/http/server.ts` route table, release SHA-256 `cb1de6f9…`). Every response structure below was **observed** from a running synthetic instance (log: `logs/api-shape-probe*.log` in the evidence archive), not assumed. Response envelope for every route: `{ ok: true, data, correlationId }`, or `{ ok: false, error: { code, message }, correlationId }`.

**Authentication:** administrator bearer token `Authorization: Bearer aift.<tok_id>.<secret>`, obtained from the existing `POST /v1/auth/login`. The dashboard holds it in memory only. Agent keys (`aifk.…`) are never used by the dashboard.

**Path:** browser → dashboard server (`dashboard/serve.mjs`, same origin) → AIF API. The proxy forwards **only** the routes in the table below; any other `/v1` method or path is answered `405 NOT_ALLOWED_BY_DASHBOARD` without reaching AIF.

## Routes used

| Method & path | Auth | Permission (engine) | Response `data` (fields the dashboard reads) | Used by |
|---|---|---|---|---|
| `GET /v1/health` | public | none | `{ status }` (`"ok"`, or 503 `{status:"unavailable"}`) | sign-in screen badge; Protection status "AIF API"; connection state (DISCONNECTED when unreachable) |
| `POST /v1/auth/login` | public | n/a | `{ token, tokenId, expiresAt, idleTimeoutMs, userId, orgId, role }`; failures: uniform `401 INVALID_CREDENTIALS`, `429`, `503 BUSY` | sign-in form (only the token is kept, in memory) |
| `POST /v1/auth/logout` | admin token | none | `{ loggedOut }` | account menu: Sign out (revokes the token on the backend) |
| `GET /v1/auth/session` | admin token | none | `{ userId, orgId, role, tokenId, tokenKind, expiresAt, permissions[] }` | session start; account menu; decides which sections to request |
| `GET /v1/status` | admin token | `audit:read` | `{ backend, readOnly, freshness:{blocked,status}, adapters:[{name,mode}], notifier:{name,mode}, passwordHashing }` | Protection status: enforcement engine (fail-closed flag), database backend, adapters (simulated vs live) |
| `GET /v1/audit?type=decision&from=<ms>&limit=5000` | admin token | `audit:read` | `{ total, entries:[{ seq, ts, orgId, type, correlationId, data, prevHash, hash, sig }] }`; for `decision` entries `data` = `{ agentId, userId, sessionId, tool, args (redacted by AIF), argsHash, provenance:{tainted,injectionSuspected,…}, policyVersion, matchedRules[], risk, riskScore, riskFactors[], decision, reasons[], findings[{code,severity,detail}], approvalId?, status }` | Command Center metrics, distribution, trend, recent decisions; Agent Activity; Threat Monitoring findings |
| `GET /v1/audit?limit=500` | admin token | `audit:read` | same, all entry types (latest 500) | Audit Center table |
| `GET /v1/audit/verify` | admin token | `audit:read` | `{ ok, checked }` | Audit Center chain status; Protection status "Audit chain"; notification when it fails |
| `GET /v1/approvals` | admin token | `approval:decide` | `[{ id, status, agentId, sessionId, requestedBy, tool, args, policyVersion, bindingHash, createdAt, expiresAt, decidedBy?, decidedAt?, reason?, summary:{risk,reasons[],impact} }]` | Approvals screen; Command Center approval overview; pending badge; notifications |
| `GET /v1/executions` | admin token | `execution:read` | `[{ id, orgId, agentId, sessionId, tool, argsHash, sideEffecting, amount?, idemKey?, approvalId?, correlationId, authorizedAt, expiresAt, state, history[], startedAt?, finishedAt?, detail? }]` | Financial Protection; Command Center financial card; "not completed" count; UNKNOWN notifications; per-agent ledger amount today |
| `GET /v1/incidents` | admin token | `incident:read` | `[{ id, orgId, category, severity, agentId?, sessionId?, correlationId, summary, containment[], status, createdAt }]` | Threat Monitoring incidents; open-incident notifications |
| `GET /v1/agents/:agentId` | admin token | `agent:suspend` | `{ id, name, status, epoch, grants:{tool:{maxAmount?}}, limits:{dailySpend?}, environment, keyIssuedAt }` (no key material) | Agents screen; agent names everywhere; limits in Financial Protection |

Also forwarded but not used by the current screens: `GET /v1/approvals/:id`, `GET /v1/executions/:id`, `GET /v1/policies/current` (`policy:read`).

**Refused by the dashboard proxy (405)**, among others: every write route (`PUT /v1/killswitch`, `POST /v1/policies`, approval decision/revoke, execution resolve, agent register/suspend/reinstate/revoke/rotate-key, user administration, tool registration, session open/content, password change, token revoke), every agent route (`/v1/agent/*`), and `GET /v1/audit/export`.

**Roles:** permissions are enforced by AIF, not by the dashboard. The dashboard reads `permissions[]` from the session and does not request what the role lacks, showing **UNAVAILABLE** with the missing permission instead. A 403 from AIF is shown the same way. Verified: an AUDITOR gets 403 on approvals; an APPROVER gets 403 on the audit log (`proxy.test.ts`); the auditor sees Approvals UNAVAILABLE in the browser (`e2e-live.cjs`). The full role matrix is in HANDOFF section 3-C.

**Tenant isolation:** the organization always comes from the token. Verified through the proxy: another organization's admin sees only its own audit entries and gets 404 for another tenant's agent. In the browser, the Contoso admin's pages contain no Northwind data.

## Missing backend capabilities (documented, NOT implemented)

| Needed for | Missing | Current dashboard behaviour | Smallest safe addition (proposal only; requires approval) |
|---|---|---|---|
| Agents screen | no agent-list endpoint | shows only agents referenced by decisions / executions / approvals, with a banner saying so; registered agents with no activity are invisible | `GET /v1/agents` (`agent:suspend`, org-scoped, same fields as `GET /v1/agents/:id`, paginated) |
| Financial Protection | the engine's daily spend counter is not exposed | shows "ledger amount today (UTC, non-FAILED)", computed from `/v1/executions` and labelled as such | `GET /v1/agents/:id/spend` returning the engine's own `spentToday` and limit |
| Financial Protection | amounts of refused requests (no ledger record) | **UNAVAILABLE** label | add `amount` to `decision` audit data for tools with an `amountField` (audit schema change: needs review) |
| Command Center metrics | no aggregate endpoint; `/v1/audit` returns at most 5,000 entries | counts the returned entries; says "based on the latest N of total" when truncated | `GET /v1/audit/stats?from&to` returning counts by decision |
| Executions / incidents / approvals | no time filter or pagination | the full list is fetched each poll (cost grows with history) | `from` / `limit` query parameters on these list routes |
| Notifications | no notification feed | derived client-side from pending approvals, UNKNOWN executions, open incidents and audit verification, labelled LIVE (derived) | none needed for this batch |
| Live updates | no push or streaming API | polling every 15 s (no WebSockets, as instructed) | none proposed |
| Audit Center | per-entry signature verification not exposed | whole-chain verification only; the table shows a hash prefix, not a per-row verified flag | none proposed |
| Settings | no read API for users or tool catalog | Settings marked planned | `GET /v1/tools`, `GET /v1/admin/users` (later batch) |

## Limitations of this mapping
- Shapes were observed on the Batch 5 code with synthetic data. Fields that never appeared in the samples (for example `detail` on executions) are treated as optional.
- `args` in audit entries are **redacted by AIF** (e.g. masked email addresses, `[SSN]`). The dashboard shows a short preview of primitives only, and never the full objects.
- The browser validator keeps a **whitelist** of fields per record. Unknown fields are dropped, and so are malformed records, which are counted ("N malformed record(s) were ignored").
