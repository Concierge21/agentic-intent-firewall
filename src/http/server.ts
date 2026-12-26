/**
 * AIF HTTP API (Batch 3). node:http only; no framework, no runtime dependency.
 *
 * Trust boundary: this layer AUTHENTICATES (admin bearer tokens via AdminAuth, agents' signed proofs via the engine) and VALIDATES
 * input. Every authorization decision is the engine's: admin routes declare an engine permission and are checked with
 * Firewall.authorizeAdmin before the body is read, and the handler then calls a guarded Firewall method that checks again;
 * agent routes call the engine's agent-facing methods, which accept only a call the engine admitted. The organization ALWAYS comes
 * from the credential, never from the URL, query or body. A route without an explicit access declaration cannot be created.
 *
 * Execution safety: a handler never aborts an execution because the client went away; the ledger records the truth and the
 * status endpoints report it. TLS is NOT terminated here (see HANDOFF, TLS and deployment): bind to loopback behind a proxy.
 */
import { EVIDENCE_SOURCES, operationWarnings } from '../operations.ts';
import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { randomId } from '../crypto.ts';
import { Firewall } from '../gateway.ts';
import { PAYLOAD } from '../agent-proof.ts';
import { CredentialRefused } from '../credentials.ts';
import type { AgentCall } from '../credentials.ts';
import { AifError } from '../types.ts';
import type { ExecState, Outcome, Permission, Role, ToolSpec } from '../types.ts';
import type { AdminAuth, AdminIdentity } from '../auth/admin-auth.ts';
import { TokenBuckets } from './ratelimit.ts';
import { RE, S, ValidationError, check, checkQuery, parseJson } from './validate.ts';
import type { Schema } from './validate.ts';

export type Access = { kind: 'public' } | { kind: 'agent'; /** enrollment and renewal: the engine itself checks the bearer value */ by?: 'ticket' | 'renewal' } | { kind: 'admin'; perm: Permission | null };
export interface Ctx {
  req: http.IncomingMessage; ip: string; correlationId: string;
  params: Record<string, string>; query: Record<string, any>; body: any;
  admin?: AdminIdentity; confirmed?: () => void; /** what the agent sent */ agentToken?: string; /** where it runs, as AIF saw it */ workspace?: string; signed?: { op: string; h: string }; /** the admitted call */ agentKey?: AgentCall; agent?: { agentId: string; orgId: string };
}
export type Reply = { status: number; data?: unknown; headers?: Record<string, string> } | { status: number; raw: string; contentType: string };
export interface RouteDef {
  method: 'GET' | 'POST' | 'PUT'; path: string; access: Access;
  params?: Record<string, RegExp>; query?: Record<string, Schema>; body?: Schema;
  /**
   * The action widens authority (new account, password reset, policy, key, grant, kill switch off ...): the bearer token is not
   * enough, the body must also carry the caller's own password as `confirmPassword`. A function decides per request. Without
   * this, a stolen session could simply create its own approver (finding SU-1). Synchronous handlers run in the same
   * transaction as the re-check; asynchronous ones receive `c.confirmed` and must call it inside their own.
   */
  stepUp?: true | ((c: Ctx) => boolean);
  handler: (c: Ctx) => Reply | Promise<Reply>;
}
export interface ApiOptions {
  fw: Firewall; auth: AdminAuth;
  /** Peer addresses of reverse proxies whose X-Forwarded-For may be used. Default: none (the socket address is used). */
  trustProxy?: string[];
  /** Exact origins allowed to call the API from a browser. Default: none. */
  corsOrigins?: string[];
  bodyLimitBytes?: number;
  rate?: { perIpPerMinute?: number; perCredentialPerMinute?: number; loginPerIpPerMinute?: number; authFailuresPerIpPerMinute?: number };
  /** Send Strict-Transport-Security (only when every client reaches the API over HTTPS through the proxy). */
  hsts?: boolean;
  /** Structured access log sink. Receives method, route, status, duration, correlation id, source; never headers, bodies or tokens. */
  log?: (e: Record<string, unknown>) => void;
  /** headersMs: time to receive all headers; requestMs: time to receive the whole request; idleMs: socket inactivity; checkMs: how often Node enforces the first two. */
  timeouts?: { headersMs?: number; requestMs?: number; idleMs?: number; keepAliveMs?: number; checkMs?: number };
  maxConnections?: number;
}

import { placeOf } from '../posture.ts';
const SECURITY_HEADERS: Record<string, string> = {
  'cache-control': 'no-store', pragma: 'no-cache', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'", 'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin', 'cross-origin-opener-policy': 'same-origin', 'permissions-policy': 'interest-cohort=()',
};
const STATUS_OF: Record<string, number> = {
  UNAUTHENTICATED: 401, INVALID_CREDENTIALS: 401, CLOCK_UNTRUSTED: 503, FORBIDDEN: 403, STEP_UP_REQUIRED: 403, STEP_UP_FAILED: 403, SECOND_FACTOR_NOT_SET_UP: 403, AGENT_NOT_ISOLATED: 403, ENGINE_NOT_PROTECTED: 403, SEPARATION_OF_DUTIES: 403, NOT_FOUND: 404,
  INVALID: 400, INVALID_POLICY: 400, INVALID_STATE: 409, CONFLICT: 409, APPROVAL_MISMATCH: 409, THROTTLED: 429, BUSY: 503, UNAVAILABLE: 503,
};
const CONFLICT_CODES = new Set(['TOKEN_REPLAYED', 'DUPLICATE_OPERATION', 'IDEMPOTENCY_KEY_REUSE', 'IN_FLIGHT_DUPLICATE', 'UNRESOLVED_EXECUTION', 'APPROVAL_REUSED']);
/** HTTP status for an engine outcome. The body always carries the full outcome; the status is a summary for clients and proxies. */
export function outcomeStatus(o: Outcome): number {
  const code = o.findings[0]?.code;
  if (o.status === 'EXECUTED' || o.status === 'AUTHORIZED') return 200;
  if (o.status === 'PENDING_APPROVAL') return 202;
  if (o.status === 'FAILED_CLOSED') {
    if (o.executionState === 'UNKNOWN') return 504;               // outcome unknown: DO NOT retry, query the status endpoint
    if (o.executionState === 'FAILED') return 502;
    return code === 'RESTORE_RECOVERY_REQUIRED' ? 503 : 500;
  }
  if (code === 'UNAUTHENTICATED') return 401;
  if (code === 'RATE_LIMITED' || code === 'LOOP_DETECTED') return 429;
  if (o.findings.some((f) => CONFLICT_CODES.has(f.code))) return 409;
  return 403;
}

class HttpError extends Error { status: number; code: string; headers?: Record<string, string>; constructor(status: number, code: string, msg: string, headers?: Record<string, string>) { super(msg); this.status = status; this.code = code; this.headers = headers; } }

/* ------------------------------------------------------------------ schemas */
const id = S.id;
const CONFIRM: Schema = { t: 'string', min: 1, max: 1024 };
/** UI-1: free text goes into the audit log for good, so a password that slipped into the wrong box is refused before anything is recorded. */
function noPasswordIn(body: any, password: unknown): void {
  if (typeof password !== 'string' || password.length < 6) return;
  for (const k of ['reason', 'note', 'label']) if (typeof body?.[k] === 'string' && body[k].includes(password)) throw new AifError('INVALID', `the ${k} contains your password; nothing was recorded. Remove it and try again`);
}
/** A code of an authenticator app or a recovery code. */
const CODE: Schema = { t: 'string', min: 6, max: 40, re: /^[A-Za-z0-9 -]{6,40}$/ };
const ONLY_CONFIRM: Schema = { t: 'object', props: { confirmPassword: CONFIRM, confirmCode: CODE } };
const KINDS = ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] as const;
const ROLES: readonly Role[] = ['SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ENGINEER', 'SECURITY_ANALYST', 'APPROVER', 'AUDITOR'];
const OPERATION_STATES = ['OPEN', 'UNKNOWN', 'DONE', 'REFUSED', 'NOT_DONE', 'NOT_SENT'];
/** What was looked at before saying what happened. checkedAt in milliseconds. */
const EVIDENCE: Schema = { t: 'object', required: ['source', 'reference', 'checkedAt'], props: { source: { t: 'string', max: 30, enum: [...EVIDENCE_SOURCES] }, reference: S.text(200, 3), checkedAt: { t: 'int', min: 0 } } };
const toolSpecSchema: Schema = { t: 'object', required: ['name', 'kind', 'adapter', 'params'], props: {
  name: id(RE.tool), kind: { t: 'string', max: 20, enum: KINDS }, adapter: id(RE.tool),
  sensitivity: { t: 'string', max: 20, enum: ['public', 'internal', 'confidential', 'restricted'] }, params: { t: 'json-object' },
  required: { t: 'array', max: 100, items: id(RE.tool) }, amountField: id(RE.tool), destinationField: id(RE.tool), urlFields: { t: 'array', max: 20, items: id(RE.tool) },
  resourceField: id(RE.tool), outputTrust: { t: 'string', max: 30, enum: ['OWNER', 'TRUSTED_SYSTEM', 'UNTRUSTED_EXTERNAL'] },
  requiresIdempotencyKey: { t: 'bool' }, reversible: { t: 'bool' }, countField: id(RE.tool),
  argumentsStayInside: { t: 'bool' }, trustedText: { t: 'array', max: 40, items: S.text(80, 1) }, notDestinations: { t: 'array', max: 20, items: id(RE.tool) }, fixedDestination: S.text(253, 1),
  operation: { t: 'json-object' },      // checked by checkOperation (src/operations.ts)
} };
const agentReqSchema: Schema = { t: 'object', required: ['sessionId', 'tool', 'args'], props: {
  sessionId: id(RE.session), tool: id(RE.tool), args: { t: 'json-object' }, idempotencyKey: id(RE.idem), approvalId: id(RE.approval),
  requestId: { t: 'string', min: 8, max: 128, re: /^[A-Za-z0-9._:-]{8,128}$/ },
} };
function checkToolParams(spec: ToolSpec): void {
  const keys = Object.keys(spec.params);
  if (keys.length > 100) throw new ValidationError('body.params', 'at most 100 parameters');
  for (const k of keys) { if (!RE.tool.test(k)) throw new ValidationError(`body.params.${k}`, 'invalid parameter name'); if (!['string', 'number', 'boolean', 'object', 'array'].includes((spec.params as any)[k])) throw new ValidationError(`body.params.${k}`, 'invalid type'); }
}
function checkGrants(g: Record<string, unknown>): Record<string, { maxAmount?: number; maxPerMinute?: number; maxCount?: number }> {
  const out: Record<string, { maxAmount?: number; maxPerMinute?: number; maxCount?: number }> = {};
  if (Object.keys(g).length > 200) throw new ValidationError('body.grants', 'too many grants');
  for (const [k, v] of Object.entries(g)) {
    if (!RE.tool.test(k)) throw new ValidationError(`body.grants.${k}`, 'invalid tool name');
    out[k] = check({ t: 'object', props: { maxAmount: { t: 'number', min: 0, max: 1e12 }, maxPerMinute: { t: 'int', min: 1, max: 100_000 }, maxCount: { t: 'int', min: 1, max: 1_000_000 } } }, v, `body.grants.${k}`);
  }
  return out;
}
const PUBLIC_KEY: Schema = { t: 'string', min: 43, max: 43, re: /^[A-Za-z0-9_-]{43}$/ }, SIGNATURE: Schema = { t: 'string', min: 86, max: 86, re: /^[A-Za-z0-9_-]{86}$/ };
const newKeySchema: Schema = { t: 'object', required: ['publicKey', 'possession'], props: { publicKey: PUBLIC_KEY, possession: SIGNATURE, sessionId: id(RE.session) } };
const EXEC_STATES: readonly ExecState[] = ['PENDING', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'];
const PAGE_LIMIT: Schema = { t: 'int', min: 1, max: 500 };            // Batch 7.3 monitoring pages (src/monitor.ts PAGE_MAX)

/* ------------------------------------------------------------------ routes */
export function buildRoutes(fw: Firewall, auth: AdminAuth, gates: { loginGate: () => () => void }): RouteDef[] {
  const A = (perm: Permission | null): Access => ({ kind: 'admin', perm });
  const me = (c: Ctx) => c.admin!;
  const ok = (data: unknown, status = 200): Reply => ({ status, data });
  const outcome = (o: Outcome & { execToken?: string }, extra: Record<string, unknown> = {}): Reply => {
    const { execToken, ...rest } = o; const info = execToken ? fw.tokenInfo(execToken) : undefined;
    return { status: outcomeStatus(o), data: { ...rest, ...(execToken ? { executionToken: execToken, executionId: info?.executionId, tokenExpiresAt: info?.expiresAt } : {}), ...extra } };
  };
  return [
    /* ---- public ---- */
    { method: 'GET', path: '/v1/health', access: { kind: 'public' }, handler: () => (fw.healthy() ? ok({ status: 'ok' }) : { status: 503, data: { status: 'unavailable' } }) },
    { method: 'POST', path: '/v1/auth/login', access: { kind: 'public' },
      body: { t: 'object', required: ['orgId', 'userId', 'password'], props: { orgId: { t: 'string', min: 1, max: 64 }, userId: { t: 'string', min: 1, max: 64 }, password: { t: 'string', min: 1, max: 1024 }, code: CODE } },
      handler: async (c) => {
        const done = gates.loginGate();                    // concurrency gate: throws 503 when too many logins are in flight
        try {
          const r = await auth.login({ orgId: c.body.orgId, userId: c.body.userId, password: c.body.password, code: c.body.code, source: c.ip });
          if (r.ok) return ok({ token: r.token, tokenId: r.tokenId, expiresAt: r.expiresAt, idleTimeoutMs: r.idleTimeoutMs, userId: r.userId, orgId: r.orgId, role: r.role });
          const retry = r.retryAfterMs ? { 'retry-after': String(Math.ceil(r.retryAfterMs / 1000)) } : undefined;
          if (r.code === 'THROTTLED') throw new HttpError(429, 'THROTTLED', 'too many login attempts; try again later', retry);
          if (r.code === 'BUSY') throw new HttpError(503, 'BUSY', 'authentication is temporarily overloaded; try again later', retry);
          throw new HttpError(401, 'INVALID_CREDENTIALS', 'invalid credentials');
        } finally { done(); }
      } },

    /* ---- authenticated self-service (any administrator; no engine permission involved) ---- */
    { method: 'GET', path: '/v1/auth/session', access: A(null), handler: (c) => ok({ userId: me(c).userId, orgId: me(c).orgId, role: me(c).role, tokenId: me(c).tokenId, tokenKind: me(c).tokenKind, expiresAt: me(c).expiresAt, permissions: auth.permissions(me(c)), secondFactor: auth.secondFactorStatus(me(c)) }) },
    { method: 'POST', path: '/v1/auth/logout', access: A(null), handler: (c) => { auth.logout(me(c)); return ok({ loggedOut: true }); } },
    { method: 'POST', path: '/v1/auth/password', access: A(null), body: { t: 'object', required: ['currentPassword', 'newPassword'], props: { currentPassword: { t: 'string', min: 1, max: 1024 }, newPassword: { t: 'string', min: 1, max: 1024 }, code: CODE } },
      handler: async (c) => {
        const done = gates.loginGate();
        try { await auth.changePassword(me(c), c.body.currentPassword, c.body.newPassword, c.ip, c.body.code); return ok({ changed: true, note: 'every token of this user was revoked; log in again' }); }
        finally { done(); }
      } },
    // second factor: start (password, and a code if one is in use) -> the app shows codes -> confirm with the first one
    { method: 'POST', path: '/v1/auth/second-factor/start', access: A(null), stepUp: true, body: ONLY_CONFIRM, handler: (c) => ok({ ...auth.startSecondFactor(me(c)), note: 'shown once; nothing is active until it is confirmed with a code' }) },
    { method: 'POST', path: '/v1/auth/second-factor/confirm', access: A(null), body: { t: 'object', required: ['code'], props: { code: CODE } }, handler: (c) => ok({ ...auth.confirmSecondFactor(me(c), c.body.code, c.ip), note: 'the recovery codes are shown once; each works once' }) },
    { method: 'POST', path: '/v1/auth/second-factor/remove', access: A(null), stepUp: true, body: ONLY_CONFIRM, handler: (c) => { auth.removeSecondFactor(me(c)); return ok({ active: false }); } },
    { method: 'GET', path: '/v1/auth/tokens', access: A(null), handler: (c) => ok(auth.listOwnTokens(me(c))) },
    { method: 'POST', path: '/v1/auth/tokens/:tokenId/revoke', access: A(null), params: { tokenId: RE.token }, handler: (c) => { auth.revokeToken(me(c), c.params.tokenId); return ok({ revoked: true }); } },

    /* ---- administration (engine permission per route) ---- */
    { method: 'GET', path: '/v1/status', access: A('audit:read'), handler: (c) => ok({ ...fw.serviceStatus(me(c).userId, me(c).orgId), passwordHashing: { algorithm: 'argon2id', ...auth.hasher.params, running: auth.hasher.running, queued: auth.hasher.queued } }) },
    { method: 'POST', path: '/v1/admin/users', access: A('org:manage'), stepUp: true, body: { t: 'object', required: ['userId', 'role', 'password'], props: { confirmPassword: CONFIRM, confirmCode: CODE, userId: id(RE.name), role: { t: 'string', max: 30, enum: ROLES }, password: { t: 'string', min: 1, max: 1024 } } },
      handler: async (c) => ok(await auth.createUser(me(c), c.body, c.confirmed), 201) },
    { method: 'POST', path: '/v1/admin/users/:userId/disable', access: A('org:manage'), params: { userId: RE.name }, handler: (c) => ok(auth.disableUser(me(c), c.params.userId)) },
    { method: 'POST', path: '/v1/admin/users/:userId/password', access: A('org:manage'), stepUp: true, params: { userId: RE.name }, body: { t: 'object', required: ['password'], props: { confirmPassword: CONFIRM, confirmCode: CODE, password: { t: 'string', min: 1, max: 1024 } } },
      handler: async (c) => { await auth.resetPassword(me(c), c.params.userId, c.body.password, c.confirmed); return ok({ reset: true }); } },
    { method: 'POST', path: '/v1/admin/users/:userId/second-factor/reset', access: A('org:manage'), stepUp: true, params: { userId: RE.name }, body: ONLY_CONFIRM, handler: (c) => ok(auth.resetSecondFactor(me(c), c.params.userId)) },
    { method: 'GET', path: '/v1/admin/users/:userId/tokens', access: A('org:manage'), params: { userId: RE.name }, handler: (c) => ok(auth.listUserTokens(me(c), c.params.userId)) },
    { method: 'POST', path: '/v1/tools', access: A('integration:manage'), stepUp: true, body: { ...toolSpecSchema, props: { ...(toolSpecSchema as any).props, confirmPassword: CONFIRM, confirmCode: CODE } } as Schema, handler: (c) => { checkToolParams(c.body); const t = fw.registerTool(me(c).userId, me(c).orgId, c.body), warnings = operationWarnings(t); return ok(warnings.length ? { ...t, warnings } : t, 201); } },
    { method: 'POST', path: '/v1/agents', access: A('agent:manage'), stepUp: true,
      body: { t: 'object', required: ['name', 'grants'], props: { confirmPassword: CONFIRM, confirmCode: CODE, name: S.text(100, 1), grants: { t: 'json-object' }, limits: { t: 'object', props: { perMinute: { t: 'int', min: 1, max: 100_000 }, dailySpend: { t: 'number', min: 0, max: 1e12 }, perMinuteByKind: { t: 'object', props: Object.fromEntries(KINDS.map((k) => [k, { t: 'int', min: 1, max: 100_000 }])) as Record<string, Schema> } } }, environment: id(RE.name) } },
      handler: (c) => ok({ ...fw.registerAgent(me(c).userId, me(c).orgId, { name: c.body.name, grants: checkGrants(c.body.grants), limits: c.body.limits, environment: c.body.environment }), note: 'the API key is shown once; store it in the agent runtime secret store' }, 201) },
    { method: 'GET', path: '/v1/agents/:agentId', access: A('agent:suspend'), params: { agentId: RE.agent }, handler: (c) => ok(fw.agentInfo(me(c).userId, me(c).orgId, c.params.agentId)) },
    { method: 'POST', path: '/v1/agents/:agentId/suspend', access: A('agent:suspend'), params: { agentId: RE.agent }, body: { t: 'object', required: ['reason'], props: { reason: S.text(500, 1) } },
      handler: (c) => { fw.suspendAgent(me(c).userId, me(c).orgId, c.params.agentId, c.body.reason); return ok({ suspended: true }); } },
    { method: 'POST', path: '/v1/agents/:agentId/reinstate', access: A('agent:manage'), stepUp: true, params: { agentId: RE.agent }, body: ONLY_CONFIRM, handler: (c) => { fw.reinstateAgent(me(c).userId, me(c).orgId, c.params.agentId); return ok({ reinstated: true }); } },
    { method: 'POST', path: '/v1/agents/:agentId/revoke', access: A('agent:manage'), params: { agentId: RE.agent }, handler: (c) => { fw.revokeAgent(me(c).userId, me(c).orgId, c.params.agentId); return ok({ revoked: true }); } },
    { method: 'POST', path: '/v1/agents/:agentId/rotate-key', access: A('agent:manage'), stepUp: true, params: { agentId: RE.agent }, body: ONLY_CONFIRM, handler: (c) => ok({ apiKey: fw.rotateAgentKey(me(c).userId, me(c).orgId, c.params.agentId), note: 'shown once; the previous key and its outstanding execution tokens no longer work' }) },
    { method: 'GET', path: '/v1/agents/:agentId/scorecard', access: A('audit:read'), params: { agentId: RE.agent }, handler: (c) => ok(fw.scorecard(me(c).userId, me(c).orgId, c.params.agentId)) },
    { method: 'POST', path: '/v1/sessions', access: A('session:open'), body: { t: 'object', required: ['agentId', 'instruction'], props: { agentId: id(RE.agent), instruction: S.text(4000, 1), scopeTools: { t: 'array', max: 100, items: id(RE.tool) }, intentContract: { t: 'json-object' } } },
      handler: (c) => { const s = fw.openSessionAs(me(c).userId, me(c).orgId, c.body); return ok({ sessionId: s.id, agentId: s.agentId, userId: s.userId, scopeTools: s.scopeTools, expiresAt: s.expiresAt, ...(fw.sessionCanAct(s.id) ? {} : { warning: 'READ_ONLY: no intent contract with allowedTools or allowedKinds, and no scopeTools. State-changing actions will be refused' }) }, 201); } },
    // The agent's launcher enrolls with it, once and within ten minutes; a new ticket replaces an unused one. Confirmed like a new key: a stolen
    // administrator session must not become an agent
    { method: 'POST', path: '/v1/sessions/:sessionId/ticket', access: A('session:open'), stepUp: true, params: { sessionId: RE.session }, body: ONLY_CONFIRM, handler: (c) => ok({ ...fw.issueAgentTicket(me(c).userId, me(c).orgId, c.params.sessionId), note: 'shown once; hand it to the launcher of the agent' }, 201) },
    { method: 'POST', path: '/v1/agents/:agentId/compromised', access: A('agent:suspend'), params: { agentId: RE.agent }, body: { t: 'object', required: ['reason'], props: { reason: S.text(500, 1) } }, handler: (c) => ok(fw.agentCompromised(me(c).userId, me(c).orgId, c.params.agentId, c.body.reason)) },
    { method: 'GET', path: '/v1/credentials', access: A('agent:suspend'), handler: (c) => ok({ credentials: fw.listAgentCredentials(me(c).userId, me(c).orgId) }) },
    { method: 'POST', path: '/v1/credentials/:credentialId/revoke', access: A('agent:suspend'), params: { credentialId: /^crd_[0-9a-f]{24}$/ }, body: { t: 'object', required: ['reason'], props: { reason: S.text(200, 1) } }, handler: (c) => ok(fw.revokeAgentCredential(me(c).userId, me(c).orgId, c.params.credentialId, c.body.reason)) },
    { method: 'POST', path: '/v1/credentials/clock-reset', access: A('agent:manage'), stepUp: true, body: ONLY_CONFIRM, handler: (c) => ok(fw.resetAgentClock(me(c).userId, me(c).orgId)) },
    { method: 'POST', path: '/v1/sessions/:sessionId/end', access: A('session:open'), params: { sessionId: RE.session }, handler: (c) => { fw.endSession(me(c).userId, me(c).orgId, c.params.sessionId); return ok({ ended: true }); } },
    { method: 'POST', path: '/v1/sessions/:sessionId/content', access: A('session:open'), params: { sessionId: RE.session },
      body: { t: 'object', required: ['source', 'trust', 'text'], props: { source: S.text(200, 1), trust: { t: 'string', max: 30, enum: ['OWNER', 'TRUSTED_SYSTEM', 'UNTRUSTED_EXTERNAL'] }, text: S.text(10_000) } },
      handler: (c) => ok(fw.ingestAs(me(c).userId, me(c).orgId, c.params.sessionId, c.body)) },
    // A decoy only adds an alarm, so it needs no confirmation
    { method: 'POST', path: '/v1/canaries', access: A('integration:manage'), body: { t: 'object', required: ['label'], props: { label: S.text(200, 3) } }, handler: (c) => ok({ ...fw.createCanary(me(c).userId, me(c).orgId, c.body.label), note: 'shown once; plant it in data no workflow should ever send' }, 201) },
    /* ---- Session 2 (P-29): signed audit checkpoints (store them off-host) ---- */
    { method: 'POST', path: '/v1/audit/checkpoint', access: A('integration:manage'), handler: (c) => ok(fw.auditCheckpoint(me(c).userId, me(c).orgId), 201) },
    // Read-only, so a GET (AUDITOR routes are GET only). checkpoints = JSON array, URL-encoded; 16 KB cap (~60 checkpoints per call).
    { method: 'GET', path: '/v1/audit/checkpoints/verify', access: A('audit:read'), query: { checkpoints: S.text(16_000, 2) },
      handler: (c) => {
        let cps: unknown; try { cps = parseJson(String(c.query.checkpoints ?? '')); } catch { throw new HttpError(400, 'BAD_REQUEST', 'checkpoints must be a JSON array'); }
        if (!Array.isArray(cps)) throw new HttpError(400, 'BAD_REQUEST', 'checkpoints must be a JSON array');
        return ok(fw.verifyAuditCheckpoints(me(c).userId, me(c).orgId, cps as any));
      } },
    /* ---- Session 2: organization DLP policy ---- */
    { method: 'GET', path: '/v1/dlp-policy', access: A('policy:read'), handler: (c) => ok(fw.dlpPolicy(me(c).userId, me(c).orgId)) },
    { method: 'PUT', path: '/v1/dlp-policy', access: A('policy:write'), stepUp: true, body: { t: 'object', required: ['policy', 'expectedVersion'], props: { confirmPassword: CONFIRM, confirmCode: CODE, policy: { t: 'json-object' }, expectedVersion: { t: 'int', min: 0, max: 1_000_000 } } },
      handler: (c) => ok(fw.setDlpPolicy(me(c).userId, me(c).orgId, c.body.policy, c.body.expectedVersion)) },
    /* ---- Session 2: intent contracts and the execution intent journal ---- */
    { method: 'GET', path: '/v1/sessions/:sessionId/contract', access: A('session:open'), params: { sessionId: RE.session },
      handler: (c) => { const k = fw.intentContract(me(c).userId, me(c).orgId, c.params.sessionId); if (!k) throw new AifError('NOT_FOUND', 'intent contract'); return ok(k); } },
    { method: 'PUT', path: '/v1/sessions/:sessionId/contract', access: A('session:open'), params: { sessionId: RE.session },
      body: { t: 'object', required: ['contract', 'expectedVersion'], props: { contract: { t: 'json-object' }, expectedVersion: { t: 'int', min: 0, max: 1_000_000 } } },
      handler: (c) => ok(fw.amendIntentContract(me(c).userId, me(c).orgId, c.params.sessionId, c.body.contract, c.body.expectedVersion)) },
    { method: 'GET', path: '/v1/intents', access: A('execution:read'), query: { state: { t: 'string', max: 20, enum: ['DISPATCHED', 'COMPLETED', 'FAILED', 'UNKNOWN'] } },
      handler: (c) => ok(fw.listIntents(me(c).userId, me(c).orgId, c.query.state)) },
    { method: 'GET', path: '/v1/sessions/:sessionId/provenance', access: A('audit:read'), params: { sessionId: RE.session }, handler: (c) => ok(fw.provenance(me(c).userId, me(c).orgId, c.params.sessionId)) },
    { method: 'POST', path: '/v1/policy/simulate', access: A('simulate'),
      body: { t: 'object', required: ['agentId', 'tool', 'args'], props: { agentId: id(RE.agent), tool: id(RE.tool), args: { t: 'json-object' }, tainted: { t: 'bool' }, injectionSuspected: { t: 'bool' }, alternateRules: { t: 'json-array' } } },
      handler: async (c) => { const { alternateRules, ...h } = c.body; return ok(await fw.simulate(me(c).userId, me(c).orgId, h, alternateRules)); } },
    { method: 'GET', path: '/v1/policies/current', access: A('policy:read'), handler: (c) => ok(fw.currentPolicy(me(c).userId, me(c).orgId)) },
    { method: 'GET', path: '/v1/policies/history', access: A('policy:read'), handler: (c) => ok(fw.policyHistory(me(c).userId, me(c).orgId)) },
    { method: 'GET', path: '/v1/policies/verify', access: A('policy:read'), handler: (c) => ok(fw.verifyPolicy(me(c).userId, me(c).orgId)) },
    { method: 'POST', path: '/v1/policies', access: A('policy:write'), stepUp: true, body: { t: 'object', required: ['rules', 'note'], props: { confirmPassword: CONFIRM, confirmCode: CODE, rules: { t: 'json-array' }, note: S.text(500, 1) } },
      handler: (c) => ok(fw.publishPolicy(me(c).userId, me(c).orgId, c.body.rules, c.body.note), 201) },
    { method: 'PUT', path: '/v1/killswitch', access: A('killswitch'), stepUp: (c) => c.body.on === false, body: { t: 'object', required: ['on'], props: { confirmPassword: CONFIRM, confirmCode: CODE, on: { t: 'bool' } } },
      handler: (c) => { fw.setKillSwitch(me(c).userId, me(c).orgId, c.body.on); return ok({ on: c.body.on }); } },
    { method: 'GET', path: '/v1/approvals', access: A('approval:decide'), query: { status: { t: 'string', max: 20, enum: ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'REVOKED', 'CONSUMED'] } },
      handler: (c) => ok(fw.listApprovals(me(c).userId, me(c).orgId, c.query.status)) },
    { method: 'GET', path: '/v1/approvals/:approvalId', access: A('approval:decide'), params: { approvalId: RE.approval }, handler: (c) => ok(fw.getApproval(me(c).userId, me(c).orgId, c.params.approvalId)) },
    { method: 'POST', path: '/v1/approvals/:approvalId/decision', access: A('approval:decide'), params: { approvalId: RE.approval },
      // Batch 7.4: optional expectedBindingHash binds the decision to the reviewed record (409 APPROVAL_MISMATCH otherwise)
      body: { t: 'object', required: ['decision'], props: { decision: { t: 'string', max: 10, enum: ['APPROVED', 'REJECTED'] }, code: CODE, reason: S.text(1000), expectedBindingHash: { t: 'string', max: 64, re: /^[0-9a-f]{64}$/ }, password: { t: 'string', min: 1, max: 1024 } } },
      // C11: APPROVED also needs the caller's password (403 STEP_UP_REQUIRED / STEP_UP_FAILED); REJECTED only tightens and does not
      handler: async (c) => (noPasswordIn(c.body, c.body.password), ok(fw.decideApprovalView(me(c).userId, me(c).orgId, c.params.approvalId, c.body.decision, c.body.reason ?? '', c.body.expectedBindingHash,
        c.body.decision === 'APPROVED' ? await auth.stepUp(me(c), c.body.password, c.ip, { event: 'approval.decision_refused', data: { approvalId: c.params.approvalId, decision: 'APPROVED' } }, c.body.code) : undefined))) },
    // C11: the session ended before the approval was used; reopens it for that one operation (needs the caller's password)
    { method: 'POST', path: '/v1/approvals/:approvalId/resume', access: A('session:open'), stepUp: true, params: { approvalId: RE.approval }, body: ONLY_CONFIRM,
      // the await leaves the server's transaction: the engine opens its own, so that the record of a refusal is kept
      handler: async (c) => { await undefined; const r = fw.resumeForApproval(me(c).userId, me(c).orgId, c.params.approvalId, c.confirmed); return ok({ ...r, ...fw.issueAgentTicket(me(c).userId, me(c).orgId, r.sessionId), expiresAt: r.expiresAt, note: 'the agent signs in again with this ticket, once and within ten minutes' }); } },
    { method: 'POST', path: '/v1/approvals/:approvalId/revoke', access: A('approval:decide'), params: { approvalId: RE.approval },
      handler: (c) => {
        fw.getApproval(me(c).userId, me(c).orgId, c.params.approvalId);            // B4-F5: another tenant's or a non-existent id is 404 (NOT_FOUND), like every other route
        if (!fw.revokeApproval(me(c).userId, me(c).orgId, c.params.approvalId)) throw new AifError('INVALID_STATE', 'approval is not pending or approved');
        return ok({ revoked: true });
      } },
    { method: 'GET', path: '/v1/executions', access: A('execution:read'), query: { state: { t: 'string', max: 20, enum: EXEC_STATES } }, handler: (c) => ok(fw.listExecutions(me(c).userId, me(c).orgId, c.query.state)) },
    { method: 'GET', path: '/v1/executions/:executionId', access: A('execution:read'), params: { executionId: RE.execution }, handler: (c) => ok(fw.getExecution(me(c).userId, me(c).orgId, c.params.executionId)) },
    { method: 'POST', path: '/v1/executions/:executionId/resolve', access: A('execution:resolve'), stepUp: true, params: { executionId: RE.execution },
      body: { t: 'object', required: ['outcome', 'note'], props: { confirmPassword: CONFIRM, confirmCode: CODE, outcome: { t: 'string', max: 10, enum: ['SUCCEEDED', 'FAILED'] }, note: S.text(2000, 3), evidence: EVIDENCE } },
      handler: (c) => ok(fw.resolveExecution(me(c).userId, me(c).orgId, c.params.executionId, c.body.outcome, c.body.note, c.body.evidence)) },
    // payments and other operations: everything AIF knows of, what a person said about it, and where its memory has a gap (docs/platform/IDEMPOTENCY.md)
    { method: 'GET', path: '/v1/operations', access: A('execution:read'), query: { tool: id(RE.tool), state: { t: 'string', max: 20, enum: OPERATION_STATES }, limit: { t: 'int', min: 1, max: 1000 } }, handler: (c) => ok(fw.listOperations(me(c).userId, me(c).orgId, c.query)) },
    { method: 'POST', path: '/v1/operations/:executionId/review', access: A('execution:resolve'), stepUp: true, params: { executionId: RE.execution },
      body: { t: 'object', required: ['outcome', 'note', 'evidence'], props: { confirmPassword: CONFIRM, confirmCode: CODE, outcome: { t: 'string', max: 10, enum: ['DONE', 'NOT_DONE'] }, note: S.text(2000, 3), evidence: EVIDENCE } },
      handler: (c) => ok({ state: fw.reviewOperation(me(c).userId, me(c).orgId, c.params.executionId, c.body.outcome, c.body.note, c.body.evidence) }) },
    { method: 'POST', path: '/v1/payments', access: A('execution:resolve'), stepUp: true,
      body: { t: 'object', required: ['tool', 'args', 'at', 'note', 'evidence'], props: { confirmPassword: CONFIRM, confirmCode: CODE, tool: id(RE.tool), args: { t: 'json-object' }, at: { t: 'int', min: 0 }, note: S.text(2000, 3), evidence: EVIDENCE } },
      handler: (c) => { const { confirmPassword: _p, confirmCode: _c, ...p } = c.body; return ok(fw.recordPayment(me(c).userId, me(c).orgId, p)); } },
    { method: 'GET', path: '/v1/payments/history-gaps', access: A('execution:read'), handler: (c) => ok(fw.historyGaps(me(c).userId, me(c).orgId)) },
    { method: 'POST', path: '/v1/payments/history-gaps/:gapId/close', access: A('execution:resolve'), stepUp: true, params: { gapId: RE.gap },
      body: { t: 'object', required: ['note', 'evidence'], props: { confirmPassword: CONFIRM, confirmCode: CODE, note: S.text(2000, 3), evidence: EVIDENCE } },
      handler: (c) => { fw.closeHistoryGap(me(c).userId, me(c).orgId, c.params.gapId, c.body.note, c.body.evidence); return ok({ closed: true }); } },
    { method: 'GET', path: '/v1/audit', access: A('audit:read'),
      query: { type: S.text(80, 1), agentId: id(RE.agent), tool: id(RE.tool), decision: { t: 'string', max: 20, enum: ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'] }, from: { t: 'int', min: 0 }, to: { t: 'int', min: 0 }, correlationId: S.text(80, 1), limit: { t: 'int', min: 1, max: 5000 } },
      handler: (c) => { const { limit, ...f } = c.query; const all = fw.queryAudit(me(c).userId, me(c).orgId, f); const n = limit ?? 500; return ok({ total: all.length, entries: all.slice(-n) }); } },
    { method: 'GET', path: '/v1/audit/verify', access: A('audit:read'), handler: (c) => ok(fw.verifyAudit(me(c).userId, me(c).orgId)) },
    { method: 'GET', path: '/v1/audit/export', access: A('audit:read'), handler: (c) => ({ status: 200, raw: fw.exportAudit(me(c).userId, me(c).orgId), contentType: 'application/x-ndjson' }) },
    { method: 'GET', path: '/v1/incidents', access: A('incident:read'), handler: (c) => ok(fw.incidents(me(c).userId, me(c).orgId)) },

    /* ---- Batch 7.3: read-only monitoring views. Same permission as the existing route for the same data; GET only; no writes. ---- */
    { method: 'GET', path: '/v1/monitor/agents', access: A('agent:suspend'),
      query: { status: { t: 'string', max: 20, enum: ['active', 'suspended', 'revoked'] }, limit: PAGE_LIMIT, cursor: S.id(RE.agent) },
      handler: (c) => ok(fw.monitorAgents(me(c).userId, me(c).orgId, c.query)) },
    { method: 'GET', path: '/v1/monitor/decisions', access: A('audit:read'),
      query: { from: { t: 'int', min: 0 }, to: { t: 'int', min: 0 }, bucket: { t: 'string', max: 10, enum: ['hour', 'day'] } },
      handler: (c) => ok(fw.monitorDecisions(me(c).userId, me(c).orgId, c.query)) },
    { method: 'GET', path: '/v1/monitor/finance', access: A('execution:read'), query: { days: { t: 'int', min: 1, max: 31 } },
      handler: (c) => ok(fw.monitorFinance(me(c).userId, me(c).orgId, c.query)) },
    { method: 'GET', path: '/v1/monitor/approvals', access: A('approval:decide'),
      query: { status: { t: 'string', max: 20, enum: ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'REVOKED', 'CONSUMED'] }, limit: PAGE_LIMIT, cursor: { t: 'string', max: 60, re: /^\d{1,16}:apr_[0-9a-f]{16}$/ } },
      handler: (c) => ok(fw.monitorApprovals(me(c).userId, me(c).orgId, c.query)) },
    { method: 'GET', path: '/v1/monitor/executions', access: A('execution:read'),
      query: { state: { t: 'string', max: 20, enum: EXEC_STATES }, agentId: id(RE.agent), hasAmount: { t: 'string', max: 5, enum: ['true', 'false'] }, limit: PAGE_LIMIT, cursor: { t: 'string', max: 60, re: /^\d{1,16}:jti_[0-9a-f]{24}$/ } },
      handler: (c) => { const { hasAmount, ...q } = c.query; return ok(fw.monitorExecutions(me(c).userId, me(c).orgId, { ...q, ...(hasAmount !== undefined ? { hasAmount: hasAmount === 'true' } : {}) })); } },
    { method: 'GET', path: '/v1/monitor/incidents', access: A('incident:read'),
      query: { severity: { t: 'string', max: 20, enum: ['info', 'low', 'medium', 'high', 'critical'] }, status: { t: 'string', max: 20, enum: ['OPEN', 'CONTAINED'] }, agentId: id(RE.agent), limit: PAGE_LIMIT, cursor: { t: 'string', max: 60, re: /^\d{1,16}:inc_[0-9a-f]{12}$/ } },
      handler: (c) => ok(fw.monitorIncidents(me(c).userId, me(c).orgId, c.query)) },
    { method: 'GET', path: '/v1/monitor/audit', access: A('audit:read'),
      query: { type: S.text(80, 1), agentId: id(RE.agent), tool: id(RE.tool), decision: { t: 'string', max: 20, enum: ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'] }, from: { t: 'int', min: 0 }, to: { t: 'int', min: 0 }, limit: PAGE_LIMIT, cursor: { t: 'string', max: 16, re: /^\d{1,16}$/ },
        approvalId: id(RE.approval) },                                                  // Batch 7.4: entries that name this approval
      handler: (c) => ok(fw.monitorAudit(me(c).userId, me(c).orgId, c.query)) },

    /* ---- agent-facing (agent API key; the engine authenticates it again) ---- */
    // Bearer: a one-time ticket here, and on every other route a proof signed for exactly that request (docs/platform/CREDENTIALS.md)
    { method: 'POST', path: '/v1/agent/credential', access: { kind: 'agent', by: 'ticket' }, body: newKeySchema, handler: (c) => ok(fw.enrollAgent(c.agentToken, c.body, c.workspace), 201) },
    { method: 'POST', path: '/v1/agent/credential/renew', access: { kind: 'agent', by: 'renewal' }, body: { ...newKeySchema, props: { publicKey: PUBLIC_KEY, possession: SIGNATURE } } as Schema, handler: (c) => ok(fw.renewAgent(c.agentToken, c.body, c.workspace, c.signed), 201) },
    { method: 'POST', path: '/v1/agent/authorize', access: { kind: 'agent' }, body: agentReqSchema,
      handler: async (c) => outcome(await fw.authorize({ apiKey: c.agentKey!, ...c.body })) },
    { method: 'POST', path: '/v1/agent/execute', access: { kind: 'agent' }, body: { t: 'object', required: ['executionToken', 'args'], props: { executionToken: { t: 'string', min: 1, max: 4096 }, args: { t: 'json-object' } } },
      handler: async (c) => { const info = fw.tokenInfo(c.body.executionToken); return outcome(await fw.executeAs(c.agentKey!, c.body.executionToken, c.body.args), info ? { executionId: info.executionId } : {}); } },
    { method: 'POST', path: '/v1/agent/submit', access: { kind: 'agent' }, body: agentReqSchema,
      handler: async (c) => {
        const a = await fw.authorize({ apiKey: c.agentKey!, ...c.body });
        if (!a.execToken) return outcome(a);
        const info = fw.tokenInfo(a.execToken);
        return outcome(await fw.executeAs(c.agentKey!, a.execToken, c.body.args), { executionId: info?.executionId });
      } },
    { method: 'GET', path: '/v1/agent/executions/:executionId', access: { kind: 'agent' }, params: { executionId: RE.execution }, handler: (c) => ok(fw.agentExecutionStatus(c.agentKey, { executionId: c.params.executionId })) },
    { method: 'GET', path: '/v1/agent/executions', access: { kind: 'agent' }, query: { idempotencyKey: id(RE.idem) },
      handler: (c) => { if (!c.query.idempotencyKey) throw new ValidationError('query.idempotencyKey', 'required'); return ok(fw.agentExecutionStatus(c.agentKey, { idempotencyKey: c.query.idempotencyKey })); } },
    { method: 'GET', path: '/v1/agent/requests/:requestId', access: { kind: 'agent' }, params: { requestId: /^[A-Za-z0-9._:-]{8,128}$/ },
      handler: (c) => ok(fw.agentRequestStatus(c.agentKey, c.params.requestId)) },
    { method: 'GET', path: '/v1/agent/approvals/:approvalId', access: { kind: 'agent' }, params: { approvalId: RE.approval }, handler: (c) => ok(fw.agentApprovalStatus(c.agentKey, c.params.approvalId)) },
    { method: 'POST', path: '/v1/agent/sessions/:sessionId/content', access: { kind: 'agent' }, params: { sessionId: RE.session }, body: { t: 'object', required: ['source', 'text'], props: { source: S.text(150, 1), text: S.text(10_000) } },
      handler: (c) => ok(fw.agentIngest(c.agentKey, c.params.sessionId, c.body)) },
  ];
}

/** Deny by default: a route without an explicit access declaration (or an admin route without an explicit permission or null) refuses to load. */
export function assertRoutesDeclared(routes: RouteDef[]): void {
  const seen = new Set<string>();
  for (const d of routes) {
    const kind = (d.access as any)?.kind;
    if (!d.access || !['public', 'agent', 'admin'].includes(kind) || (kind === 'admin' && (d.access as any).perm === undefined)) throw new Error(`route ${d.method} ${d.path} has no access declaration (deny by default)`);
    if (seen.has(d.method + ' ' + d.path)) throw new Error(`duplicate route ${d.method} ${d.path}`); seen.add(d.method + ' ' + d.path);
    for (const seg of d.path.split('/')) if (seg.startsWith(':') && !d.params?.[seg.slice(1)]) throw new Error(`route ${d.method} ${d.path}: path parameter ${seg} has no format`);
  }
}

/* ------------------------------------------------------------------ server */
interface Compiled { def: RouteDef; segs: string[] }
const BEARER = /^Bearer ([A-Za-z0-9._~+/=-]{1,512})$/;

export function createApi(o: ApiOptions) {
  const { fw, auth } = o;
  const limit = o.bodyLimitBytes ?? 64 * 1024;
  const r = { perIpPerMinute: 1200, perCredentialPerMinute: 1200, loginPerIpPerMinute: 20, authFailuresPerIpPerMinute: 30, ...o.rate };
  const ipBuckets = new TokenBuckets({ perMinute: r.perIpPerMinute }), credBuckets = new TokenBuckets({ perMinute: r.perCredentialPerMinute });
  const loginBuckets = new TokenBuckets({ perMinute: r.loginPerIpPerMinute, burst: Math.max(1, Math.ceil(r.loginPerIpPerMinute / 2)) });
  const failBuckets = new TokenBuckets({ perMinute: r.authFailuresPerIpPerMinute, burst: r.authFailuresPerIpPerMinute });
  const trusted = new Set((o.trustProxy ?? []).map((a) => a.replace(/^::ffff:/, '')));
  const cors = new Set(o.corsOrigins ?? []);
  const log = o.log ?? (() => {});
  let loginsInFlight = 0;
  const loginCapacity = auth.hasher.capacity;
  const gates = { loginGate: () => {
    if (loginsInFlight >= loginCapacity) throw new HttpError(503, 'BUSY', 'authentication is temporarily overloaded; try again later', { 'retry-after': '1' });
    loginsInFlight++; let done = false; return () => { if (!done) { done = true; loginsInFlight--; } };
  } };
  const routes = buildRoutes(fw, auth, gates);
  assertRoutesDeclared(routes);
  const compiled: Compiled[] = routes.map((def) => ({ def, segs: def.path.split('/').filter(Boolean) }));
  let inFlight = 0; let closing = false;

  const clientIp = (req: http.IncomingMessage): string => {
    const peer = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');
    if (!trusted.has(peer)) return peer || 'unknown';
    const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim().replace(/^::ffff:/, '')).filter(Boolean);
    for (let i = xff.length - 1; i >= 0; i--) { if (!net.isIP(xff[i])) return peer; if (!trusted.has(xff[i])) return xff[i]; }   // rightmost address not added by a trusted proxy
    return peer;
  };
  const match = (method: string, segs: string[]) => {
    let allowed: string[] = [];
    for (const c of compiled) {
      if (c.segs.length !== segs.length) continue;
      const params: Record<string, string> = {}; let hit = true;
      for (let i = 0; i < segs.length; i++) { const p = c.segs[i]; if (p.startsWith(':')) params[p.slice(1)] = segs[i]; else if (p !== segs[i]) { hit = false; break; } }
      if (!hit) continue;
      if (c.def.method === method) return { c, params };
      allowed.push(c.def.method);
    }
    return { allowed };
  };
  const readBody = (req: http.IncomingMessage): Promise<string> => new Promise((resolve, reject) => {
    const len = req.headers['content-length'];
    if (len !== undefined && (!/^\d{1,10}$/.test(len) || Number(len) > limit)) { reject(new HttpError(413, 'PAYLOAD_TOO_LARGE', `request body exceeds ${limit} bytes`)); return; }
    const chunks: Buffer[] = []; let n = 0; let failed = false;
    req.on('data', (d: Buffer) => { if (failed) return; n += d.length; if (n > limit) { failed = true; reject(new HttpError(413, 'PAYLOAD_TOO_LARGE', `request body exceeds ${limit} bytes`)); return; } chunks.push(d); });
    req.on('end', () => { if (failed) return; const b = Buffer.concat(chunks); try { resolve(new TextDecoder('utf-8', { fatal: true }).decode(b)); } catch { reject(new HttpError(400, 'BAD_ENCODING', 'body must be UTF-8')); } });
    req.on('error', () => { if (!failed) { failed = true; reject(new HttpError(400, 'BAD_REQUEST', 'request aborted')); } });
  });

  const send = (res: http.ServerResponse, status: number, body: string, ctype: string, headers: Record<string, string> = {}) => {
    if (res.headersSent || res.destroyed) return;               // the client is gone: nothing to deliver (the ledger still holds the truth)
    try { res.writeHead(status, { ...headers, 'content-type': ctype, 'content-length': String(Buffer.byteLength(body)) }); res.end(body); } catch { /* socket closed */ }
  };

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const t0 = performance.now(); const correlationId = randomId('req', 12);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    if (o.hsts) res.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
    res.setHeader('x-correlation-id', correlationId);
    const ip = clientIp(req); let route = 'unmatched'; let status = 500;
    const fail = (e: unknown) => {
      let st = 500, code = 'INTERNAL', msg = 'internal error', hdr: Record<string, string> | undefined, field: string | undefined;
      if (e instanceof HttpError) { st = e.status; code = e.code; msg = e.message; hdr = e.headers; }
      else if (e instanceof ValidationError) { st = 400; code = 'INVALID_REQUEST'; msg = e.message; field = e.field; }
      else if (e instanceof AifError) {
        st = STATUS_OF[e.code] ?? (e instanceof CredentialRefused ? 403 : 500); code = st === 500 ? 'INTERNAL' : e.code; msg = st === 500 ? 'internal error' : e.message;
        if (e.code === 'THROTTLED' && (e as any).retryAfterMs) hdr = { 'retry-after': String(Math.ceil((e as any).retryAfterMs / 1000)) };
      } else if ((e as Error)?.name === 'RestoreRecoveryRequired' || /rollback|RESTORE|freshness/i.test(String((e as Error)?.message))) { st = 503; code = 'UNAVAILABLE'; msg = 'service unavailable (database cannot be proven current)'; }
      else if (/database is locked|SQLITE_BUSY|database is not open|readonly/i.test(String((e as Error)?.message))) { st = 503; code = 'UNAVAILABLE'; msg = 'service temporarily unavailable'; }
      if (st === 500) log({ event: 'error', correlationId, route, errorName: (e as Error)?.name ?? typeof e, errorCode: (e as AifError)?.code });
      if (st === 401) hdr = { ...hdr, 'www-authenticate': 'Bearer' };
      status = st;
      send(res, st, JSON.stringify({ ok: false, error: { code, message: msg, ...(field ? { field } : {}) }, correlationId }), 'application/json; charset=utf-8', hdr);
    };
    try {
      if (closing) throw new HttpError(503, 'SHUTTING_DOWN', 'server is shutting down', { connection: 'close' });
      const rawUrl = req.url ?? '';
      if (rawUrl.length > 2048) throw new HttpError(414, 'URI_TOO_LONG', 'request URI too long');
      if (!rawUrl.startsWith('/') || rawUrl.startsWith('//')) throw new HttpError(400, 'BAD_REQUEST', 'invalid request target');
      let url: URL; try { url = new URL(rawUrl, 'http://aif.invalid'); } catch { throw new HttpError(400, 'BAD_REQUEST', 'invalid request target'); }
      let segs: string[];
      try { segs = url.pathname.split('/').filter(Boolean).map((s) => decodeURIComponent(s)); } catch { throw new HttpError(400, 'BAD_REQUEST', 'invalid path encoding'); }
      if (segs.some((s) => s === '.' || s === '..' || s.includes('/') || s.includes('\u0000'))) throw new HttpError(400, 'BAD_REQUEST', 'invalid path');
      const now = Date.now();
      const wait = ipBuckets.take('ip:' + ip, now);
      if (wait) throw new HttpError(429, 'RATE_LIMITED', 'too many requests', { 'retry-after': String(Math.ceil(wait / 1000)) });

      const origin = req.headers.origin;
      if (typeof origin === 'string' && cors.has(origin)) { res.setHeader('access-control-allow-origin', origin); res.setHeader('vary', 'Origin'); }
      if (req.method === 'OPTIONS') {
        if (typeof origin !== 'string' || !cors.has(origin)) throw new HttpError(403, 'CORS_FORBIDDEN', 'cross-origin requests are not allowed');
        res.setHeader('access-control-allow-methods', 'GET, POST, PUT'); res.setHeader('access-control-allow-headers', 'authorization, content-type'); res.setHeader('access-control-max-age', '600');
        status = 204; res.writeHead(204); res.end(); return;
      }
      const m = match(req.method ?? '', segs);
      if (!('c' in m) || !m.c) {
        if (m.allowed && m.allowed.length) throw new HttpError(405, 'METHOD_NOT_ALLOWED', 'method not allowed', { allow: [...new Set(m.allowed)].join(', ') });
        throw new HttpError(404, 'NOT_FOUND', 'no such route');
      }
      const def = m.c.def; route = `${def.method} ${def.path}`;
      const ctx: Ctx = { req, ip, correlationId, params: {}, query: {}, body: undefined };

      // ---- 1. authentication (uniform 401 for every failure; failures are throttled per source)
      if (def.access.kind !== 'public') {
        const fwait = failBuckets.exhausted('f:' + ip, now);
        if (fwait) throw new HttpError(429, 'RATE_LIMITED', 'too many failed authentications', { 'retry-after': String(Math.ceil(fwait / 1000)) });
        const authz = req.headers.authorization; const mm = typeof authz === 'string' ? BEARER.exec(authz) : null;
        const tok = mm?.[1];
        if (def.access.kind === 'admin') {
          ctx.admin = tok && tok.startsWith('aift.') ? auth.authenticate(tok) ?? undefined : undefined;
          if (!ctx.admin) { failBuckets.take('f:' + ip, now); throw new HttpError(401, 'UNAUTHENTICATED', 'authentication required'); }
        } else {
          const a = tok && /^aif[cek]\./.test(tok) ? fw.agentIdentity(tok) : null;
          if (!a) { failBuckets.take('f:' + ip, now); throw new HttpError(401, 'UNAUTHENTICATED', 'authentication required'); }
          ctx.agent = a; ctx.agentToken = tok; ctx.workspace = fw.agentCalledFrom(tok, placeOf(req.socket, ip), ip);
        }
        const cw = credBuckets.take(ctx.admin ? 't:' + ctx.admin.tokenId : 'a:' + ctx.agent!.agentId, now);
        if (cw) throw new HttpError(429, 'RATE_LIMITED', 'too many requests for this credential', { 'retry-after': String(Math.ceil(cw / 1000)) });
      }
      if (def.path === '/v1/auth/login') {
        const lw = loginBuckets.take('l:' + ip, now);
        if (lw) throw new HttpError(429, 'THROTTLED', 'too many login attempts; try again later', { 'retry-after': String(Math.ceil(lw / 1000)) });
      }
      // ---- 2. authorization BEFORE reading the body: the engine's RBAC, org from the credential
      if (def.access.kind === 'admin' && def.access.perm) Firewall.withCorrelation(correlationId, () => fw.authorizeAdmin(ctx.admin!.userId, ctx.admin!.orgId, (def.access as { perm: Permission }).perm));

      // ---- 3. input validation: path, query, headers, body
      for (const [k, v] of Object.entries(m.params)) { const re = def.params?.[k]; if (!re || v.length > 80 || !re.test(v)) throw new ValidationError(`path.${k}`, 'invalid identifier'); ctx.params[k] = v; }
      ctx.query = checkQuery(url.searchParams, def.query ?? {});
      let sent = ''; const hasBody = req.headers['content-length'] !== undefined ? req.headers['content-length'] !== '0' : req.headers['transfer-encoding'] !== undefined;
      if (def.body === ONLY_CONFIRM && !hasBody) ctx.body = {};
      else if (def.body) {
        const ct = String(req.headers['content-type'] ?? '');
        if (!/^application\/json(\s*;\s*charset=utf-8)?$/i.test(ct)) throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'content-type must be application/json');
        const text = sent = await readBody(req);
        // a route whose only field is the confirmation accepts an empty body: the answer is then STEP_UP_REQUIRED, not a parse error
        ctx.body = check(def.body, text.trim() === '' && def.body === ONLY_CONFIRM ? {} : parseJson(text));
      } else if (hasBody) {
        const text = sent = await readBody(req);
        if (text.trim() !== '' && text.trim() !== '{}') throw new ValidationError('body', 'this route takes no body');
      }
      // An agent's call counts once, for this request exactly as it was sent
      if (def.access.kind === 'agent') {
        ctx.signed = { op: `${req.method} ${rawUrl}`, h: PAYLOAD.body(sent) };
        if (!def.access.by) try { ctx.agentKey = await fw.admitAgentDurably(ctx.agentToken, ctx.signed, ctx.workspace!, correlationId); }
        catch (e) {
          if (!(e instanceof CredentialRefused) || def.body === undefined || def.path.endsWith('/content')) throw e;
          const o = Firewall.withCorrelation(correlationId, () => fw.refusal(e, ctx.body?.tool)); status = outcomeStatus(o); send(res, status, JSON.stringify({ ok: false, data: o, correlationId }), 'application/json; charset=utf-8'); return;
        }
      }
      // ---- 4. confirmation of an authority-widening action, then the engine
      const needs = def.stepUp !== undefined && (def.stepUp === true || def.stepUp(ctx));
      const given = ctx.body?.confirmPassword; if (ctx.body && 'confirmPassword' in ctx.body) delete ctx.body.confirmPassword;   // never reaches a handler
      const code = ctx.body?.confirmCode; if (ctx.body && 'confirmCode' in ctx.body) delete ctx.body.confirmCode;
      noPasswordIn(ctx.body, given);
      if (needs) ctx.confirmed = await Firewall.withCorrelation(correlationId, () => auth.stepUp(ctx.admin!, given, ip, { event: 'admin.action_refused', data: { action: route, ...ctx.params } }, code, def.path === '/v1/auth/second-factor/start'));
      const reply = await Firewall.withCorrelation(correlationId, () => {
        if (!ctx.confirmed) return def.handler(ctx);
        let out!: Reply | Promise<Reply>; fw.backend.tx(() => { ctx.confirmed!(); out = def.handler(ctx); }); return out;
      });
      status = reply.status;
      if ('raw' in reply) send(res, reply.status, reply.raw, reply.contentType);
      else send(res, reply.status, JSON.stringify({ ok: reply.status < 400, data: reply.data, correlationId }), 'application/json; charset=utf-8', reply.headers);
    } catch (e) { fail(e); }
    finally { log({ event: 'request', method: req.method, route, status, ms: Math.round(performance.now() - t0), correlationId, source: ip }); }
  };

  const server = http.createServer({ maxHeaderSize: 16_384, requestTimeout: o.timeouts?.requestMs ?? 15_000, headersTimeout: o.timeouts?.headersMs ?? 10_000, keepAliveTimeout: o.timeouts?.keepAliveMs ?? 5_000, connectionsCheckingInterval: o.timeouts?.checkMs ?? 1_000 } as any, (req, res) => {
    inFlight++;
    // NOTE: no 'close' listener aborts anything: a client disconnect never cancels or repeats an execution.
    handle(req, res).finally(() => { inFlight--; if (closing && inFlight === 0) drained?.(); });
  });
  server.timeout = o.timeouts?.idleMs ?? 120_000;
  server.maxHeadersCount = 64; server.maxRequestsPerSocket = 1000; server.maxConnections = o.maxConnections ?? 512;
  server.on('clientError', (e: NodeJS.ErrnoException, socket) => {
    // malformed request line/headers: answer 400/431 ONLY if nothing was sent on this socket yet (never after a response), then drop it
    const sent = (socket as any)._httpMessage?.headersSent;
    if (!socket.writable || sent || e.code === 'ECONNRESET' || e.code === 'HPE_CLOSED_CONNECTION') { socket.destroy(); return; }
    const st = e.code === 'HPE_HEADER_OVERFLOW' ? '431 Request Header Fields Too Large' : e.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? '408 Request Timeout' : '400 Bad Request';
    try { socket.end(`HTTP/1.1 ${st}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`); } catch { socket.destroy(); }
  });
  let drained: (() => void) | undefined;

  return {
    server, routes,
    listen(port = 0, host = '127.0.0.1'): Promise<AddressInfo> {
      return new Promise((res, rej) => { server.once('error', rej); server.listen(port, host, () => { server.off('error', rej); void auth.hasher.warm().catch(() => {}); res(server.address() as AddressInfo); }); });
    },
    get inFlight() { return inFlight; },
    /** Graceful shutdown: stop accepting, let in-flight requests finish (executions are never cut short), then release. A hard kill is covered by startup recovery. */
    async close(opts: { drainMs?: number; closeFirewall?: boolean } = {}): Promise<void> {
      closing = true;
      const stopped = new Promise<void>((r) => server.close(() => r()));
      server.closeIdleConnections();
      if (inFlight > 0) await Promise.race([new Promise<void>((r) => (drained = r)), new Promise((r) => setTimeout(r, opts.drainMs ?? 30_000))]);
      server.closeAllConnections(); await stopped;
      if (opts.closeFirewall !== false) { await auth.hasher.close(); fw.close(); }
    },
  };
}
export type Api = ReturnType<typeof createApi>;
