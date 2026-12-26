/**
 * Batch 3: deny-by-default authorization over HTTP. The role x route matrix is GENERATED from the server's route table and the
 * engine's PERMISSIONS matrix; every admin route is called by every role with a schema-valid request that reaches the
 * engine method (so a route whose declared permission differs from the engine method's own check fails here).
 * Plus: credential classes, tenant isolation, separation of duties, escalation attempts. Both backends.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { proof } from '../helpers.ts';
import { PERMISSIONS } from '../../src/index.ts';
import type { Role } from '../../src/index.ts';
import { PW, USERS_A, apiWorld, codesOf } from './harness.ts';

const FAKE = { agentId: 'agt_000000000000', approvalId: 'apr_0000000000000000', executionId: 'jti_000000000000000000000000', sessionId: 'ses_0000000000000000', tokenId: 'tok_000000000000000000', gapId: 'gap_0000000000000000', userId: 'nobodyA' };
const fill = (p: string) => p.replace(/:(\w+)/g, (_, k) => (FAKE as any)[k]);
let uniq = 0;
/** A schema-valid body per route that refers to things that do not exist (or is harmless), so allowed roles reach the engine. */
const SAMPLE: Record<string, () => unknown> = {
  'POST /v1/admin/users': () => ({ userId: `matrix${++uniq}A`, role: 'AUDITOR', password: 'matrix long password' }),
  'POST /v1/admin/users/:userId/password': () => ({ password: 'matrix long password' }),
  'POST /v1/tools': () => ({ name: `matrix_tool_${++uniq}`, kind: 'read', adapter: 'crm', params: {} }),
  'POST /v1/agents': () => ({ name: 'matrix', grants: { get_customer: {} } }),
  'POST /v1/agents/:agentId/suspend': () => ({ reason: 'matrix' }),
  'POST /v1/agents/:agentId/reinstate': () => ({}), 'POST /v1/agents/:agentId/rotate-key': () => ({}), 'POST /v1/approvals/:approvalId/resume': () => ({}), 'POST /v1/admin/users/:userId/second-factor/reset': () => ({}),
  'POST /v1/sessions/:sessionId/ticket': () => ({}), 'POST /v1/credentials/clock-reset': () => ({}), 'POST /v1/credentials/:credentialId/revoke': () => ({ reason: 'matrix' }), 'POST /v1/agents/:agentId/compromised': () => ({ reason: 'matrix' }),
  'POST /v1/sessions': () => ({ agentId: FAKE.agentId, instruction: 'matrix' }),
  'PUT /v1/sessions/:sessionId/contract': () => ({ contract: { objective: 'matrix', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] }, expectedVersion: 1 }),
  'PUT /v1/dlp-policy': () => ({ policy: { piiInWrites: 'approve' }, expectedVersion: 99 }),
  'POST /v1/sessions/:sessionId/content': () => ({ source: 'matrix', trust: 'UNTRUSTED_EXTERNAL', text: 'hello' }),
  'POST /v1/policy/simulate': () => ({ agentId: FAKE.agentId, tool: 'get_customer', args: { id: 1 } }),
  'POST /v1/policies': () => ({ rules: [], note: 'matrix' }), 'POST /v1/canaries': () => ({ label: 'matrix' }),
  'PUT /v1/killswitch': () => ({ on: false }),
  'POST /v1/approvals/:approvalId/decision': () => ({ decision: 'REJECTED', reason: 'matrix' }),
  'POST /v1/executions/:executionId/resolve': () => ({ outcome: 'FAILED', note: 'matrix note' }),
  'POST /v1/operations/:executionId/review': () => ({ outcome: 'DONE', note: 'matrix note', evidence: proof(1) }), 'POST /v1/payments': () => ({ tool: 'no_such_tool', args: {}, at: 1, note: 'matrix note', evidence: proof(1) }), 'POST /v1/payments/history-gaps/:gapId/close': () => ({ note: 'matrix note', evidence: proof(1) }),
};

/** The REVIEWED route -> permission contract (HANDOFF 3-C). Independent of the route table, so a route whose permission is
 *  changed (looser OR stricter) without review fails here. Update only together with the documentation. */
const CONTRACT: Record<string, string> = {
  'GET /v1/status': 'audit:read',
  'POST /v1/admin/users': 'org:manage',
  'POST /v1/admin/users/:userId/disable': 'org:manage',
  'POST /v1/admin/users/:userId/password': 'org:manage',
  'GET /v1/admin/users/:userId/tokens': 'org:manage',
  'POST /v1/tools': 'integration:manage',
  'POST /v1/agents': 'agent:manage',
  'GET /v1/agents/:agentId': 'agent:suspend',
  'POST /v1/agents/:agentId/suspend': 'agent:suspend',
  'POST /v1/agents/:agentId/reinstate': 'agent:manage',
  'POST /v1/agents/:agentId/revoke': 'agent:manage',
  'POST /v1/agents/:agentId/rotate-key': 'agent:manage',
  'GET /v1/agents/:agentId/scorecard': 'audit:read',
  'POST /v1/sessions': 'session:open',
  'POST /v1/sessions/:sessionId/content': 'session:open', 'POST /v1/sessions/:sessionId/end': 'session:open',
  'GET /v1/sessions/:sessionId/provenance': 'audit:read',
  'POST /v1/policy/simulate': 'simulate',
  'GET /v1/policies/current': 'policy:read',
  'GET /v1/policies/history': 'policy:read',
  'GET /v1/policies/verify': 'policy:read',
  'POST /v1/policies': 'policy:write', 'POST /v1/canaries': 'integration:manage',
  'PUT /v1/killswitch': 'killswitch',
  'GET /v1/approvals': 'approval:decide',
  'GET /v1/approvals/:approvalId': 'approval:decide',
  'POST /v1/approvals/:approvalId/decision': 'approval:decide',
  'POST /v1/approvals/:approvalId/revoke': 'approval:decide', 'POST /v1/approvals/:approvalId/resume': 'session:open', 'POST /v1/admin/users/:userId/second-factor/reset': 'org:manage',
  'GET /v1/executions': 'execution:read',
  'GET /v1/executions/:executionId': 'execution:read',
  'POST /v1/executions/:executionId/resolve': 'execution:resolve',
  'GET /v1/operations': 'execution:read', 'POST /v1/operations/:executionId/review': 'execution:resolve', 'POST /v1/payments': 'execution:resolve', 'GET /v1/payments/history-gaps': 'execution:read', 'POST /v1/payments/history-gaps/:gapId/close': 'execution:resolve',
  'GET /v1/audit': 'audit:read',
  'GET /v1/audit/verify': 'audit:read',
  'GET /v1/audit/export': 'audit:read',
  'GET /v1/incidents': 'incident:read',
  // Batch 7.3: read-only monitoring views (each uses the permission of the existing route for the same data)
  'GET /v1/monitor/agents': 'agent:suspend',
  'GET /v1/monitor/decisions': 'audit:read',
  'GET /v1/monitor/finance': 'execution:read',
  'GET /v1/monitor/approvals': 'approval:decide',
  'GET /v1/monitor/executions': 'execution:read',
  'GET /v1/monitor/incidents': 'incident:read',
  'GET /v1/monitor/audit': 'audit:read',
  // Session 2: intent contracts and the execution intent journal
  'GET /v1/sessions/:sessionId/contract': 'session:open',
  'PUT /v1/sessions/:sessionId/contract': 'session:open',
  'GET /v1/intents': 'execution:read',
  'GET /v1/dlp-policy': 'policy:read',
  'PUT /v1/dlp-policy': 'policy:write',
  'POST /v1/audit/checkpoint': 'integration:manage',
  // short-lived agent credentials
  'POST /v1/sessions/:sessionId/ticket': 'session:open', 'POST /v1/agents/:agentId/compromised': 'agent:suspend', 'GET /v1/credentials': 'agent:suspend', 'POST /v1/credentials/:credentialId/revoke': 'agent:suspend', 'POST /v1/credentials/clock-reset': 'agent:manage',
  'GET /v1/audit/checkpoints/verify': 'audit:read'

};
test('every administrator route requires exactly the reviewed engine permission (pinned contract), and self-service routes are exactly the eight reviewed ones', async () => {
  const w = await apiWorld({ backend: 'memory' });
  try {
    const actual = Object.fromEntries(w.api.routes.filter((r) => r.access.kind === 'admin' && (r.access as any).perm).map((r) => [`${r.method} ${r.path}`, (r.access as any).perm]));
    assert.deepEqual(actual, CONTRACT);
    assert.deepEqual(w.api.routes.filter((r) => r.access.kind === 'admin' && !(r.access as any).perm).map((r) => `${r.method} ${r.path}`).sort(),
      ['GET /v1/auth/session', 'GET /v1/auth/tokens', 'POST /v1/auth/logout', 'POST /v1/auth/password', 'POST /v1/auth/second-factor/confirm', 'POST /v1/auth/second-factor/remove', 'POST /v1/auth/second-factor/start', 'POST /v1/auth/tokens/:tokenId/revoke']);
    assert.deepEqual(w.api.routes.filter((r) => r.access.kind === 'agent').map((r) => `${r.method} ${r.path}`).sort(),
      ['GET /v1/agent/approvals/:approvalId', 'GET /v1/agent/executions', 'GET /v1/agent/executions/:executionId', 'GET /v1/agent/requests/:requestId', 'POST /v1/agent/authorize', 'POST /v1/agent/credential', 'POST /v1/agent/credential/renew', 'POST /v1/agent/execute', 'POST /v1/agent/sessions/:sessionId/content', 'POST /v1/agent/submit']);
  } finally { await w.close(); }
});

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] RBAC matrix: every role x every admin route (generated from the route table): 403 exactly when the engine's matrix lacks the permission; never 401/403 otherwise`, async () => {
    const w = await apiWorld({ backend });
    try {
      const roleUser = Object.entries(USERS_A).filter(([u]) => u !== 'approver2A') as Array<[string, Role]>;
      for (const [u] of roleUser) await w.login(u);
      const adminRoutes = w.api.routes.filter((r) => r.access.kind === 'admin' && r.access.perm);
      assert.equal(adminRoutes.length, 61, 'the documented admin route list (HANDOFF 3-C + Session 2 contract/intent routes): update both together');
      const rows: string[] = []; let checked = 0;
      for (const r of adminRoutes) {
        const perm = (r.access as any).perm; const key = `${r.method} ${r.path}`;
        if (r.body && !SAMPLE[key]) throw new Error(`no sample body for ${key}: add one`);
        for (const [u, role] of roleUser) {
          const res = await w.req(r.method, fill(r.path), { token: w.tokens[u], body: SAMPLE[key]?.() });
          const allowed = PERMISSIONS[role].has(perm);
          if (allowed) assert.ok(![401, 403].includes(res.status), `${role} on ${key} (${perm}) must be allowed: got ${res.status} ${JSON.stringify(res.json?.error)}`);
          else { assert.equal(res.status, 403, `${role} on ${key} (${perm}) must be refused: got ${res.status}`); assert.equal(res.json.error.code, 'FORBIDDEN'); }
          checked++; if (!allowed) rows.push(`${role}:${perm}`);
        }
      }
      assert.equal(checked, adminRoutes.length * roleUser.length);
      // AUDITOR: read-only. Every route it may use is a GET.
      for (const r of adminRoutes) if (PERMISSIONS.AUDITOR.has((r.access as any).perm)) assert.equal(r.method, 'GET', `AUDITOR may only read: ${r.method} ${r.path}`);
      assert.ok(w.fw.audit.query('orgA', { type: 'admin.denied' }).length >= rows.length, 'every refusal is audited');
    } finally { await w.close(); }
  });

  test(`[${backend}] credential classes: agent keys never reach admin routes, admin tokens never reach agent routes, self-service needs a valid admin token (any role)`, async () => {
    const w = await apiWorld({ backend });
    try {
      for (const u of Object.keys(USERS_A)) await w.login(u);
      for (const r of w.api.routes) {
        const p = fill(r.path);
        if (r.access.kind === 'admin') assert.equal((await w.req(r.method, p, { token: w.apiKey, body: {} })).status, 401, `agent key on ${r.method} ${r.path}`);
        if (r.access.kind === 'agent') assert.equal((await w.req(r.method, p, { token: w.tokens.superA, body: {} })).status, 401, `admin token on ${r.method} ${r.path}`);
        if (r.access.kind !== 'public') assert.equal((await w.req(r.method, p, { body: {} })).status, 401, `no credential on ${r.method} ${r.path}`);
      }
      assert.deepEqual(w.api.routes.filter((r) => r.access.kind === 'public').map((r) => `${r.method} ${r.path}`).sort(), ['GET /v1/health', 'POST /v1/auth/login']);
      for (const u of Object.keys(USERS_A)) { assert.equal((await w.as(u).get('/v1/auth/session')).status, 200); assert.equal((await w.as(u).get('/v1/auth/tokens')).status, 200); }
    } finally { await w.close(); }
  });

  test(`[${backend}] tenant isolation: an org B administrator gets 404 for every org A object and changes nothing; tenant ids from clients are never accepted`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('adminA'); await w.login('adminB'); await w.login('approverB'); await w.login('approverA');
      const sid = await w.openSession();
      const pend = await w.agent().post('/v1/agent/authorize', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'iso-1' });
      const apr = pend.json.data.approvalId as string;
      const ex = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } }); const exId = ex.json.data.executionId as string;
      const B = w.as('adminB');
      for (const [m, p, b] of [['GET', `/v1/approvals/${apr}`], ['GET', `/v1/executions/${exId}`], ['GET', `/v1/agents/${w.agentId}`], ['GET', `/v1/agents/${w.agentId}/scorecard`],
        ['POST', `/v1/agents/${w.agentId}/suspend`, { reason: 'x' }], ['POST', `/v1/agents/${w.agentId}/revoke`], ['POST', `/v1/agents/${w.agentId}/rotate-key`],
        ['POST', `/v1/sessions`, { agentId: w.agentId, instruction: 'steal' }], ['POST', `/v1/sessions/${sid}/content`, { source: 'x', trust: 'OWNER', text: 'x' }],
        ['POST', `/v1/executions/${exId}/resolve`, { outcome: 'FAILED', note: 'cross tenant' }], ['POST', `/v1/policy/simulate`, { agentId: w.agentId, tool: 'get_customer', args: { id: 1 } }],
        ['GET', `/v1/admin/users/adminA/tokens`], ['POST', `/v1/admin/users/adminA/password`, { password: 'takeover long password' }]] as Array<[string, string, unknown?]>)
        assert.equal((await w.req(m, p, { token: w.tokens.adminB, body: b })).status, 404, `${m} ${p}`);
      assert.equal((await w.req('POST', `/v1/approvals/${apr}/decision`, { token: w.tokens.approverB, body: { decision: 'APPROVED', password: PW.approverB } })).status, 404);
      assert.equal(w.fw.approvals.get('orgA', apr)!.status, 'PENDING'); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'active');
      const listB = (await B.get('/v1/approvals')).json.data; assert.deepEqual(listB, []);
      const auditB = (await B.get('/v1/audit?limit=5000')).json.data.entries; assert.ok(auditB.every((e: any) => e.orgId === 'orgB'));
      assert.ok(!JSON.stringify((await B.get('/v1/executions')).json.data).includes(exId)); assert.ok(!JSON.stringify((await B.get('/v1/incidents')).json.data).includes('orgA'));
      const prov = (await B.get(`/v1/sessions/${sid}/provenance`)).json.data; assert.ok(!JSON.stringify(prov).includes('issue_refund'), 'nothing from orgA');
      for (const [m, p, b] of [['GET', '/v1/approvals?orgId=orgA'], ['GET', '/v1/audit?org=orgA'], ['POST', '/v1/policies', { rules: [], note: 'x', orgId: 'orgA' }], ['PUT', '/v1/killswitch', { on: true, orgId: 'orgA' }]] as Array<[string, string, unknown?]>)
        assert.equal((await w.req(m, p, { token: w.tokens.adminB, body: b })).status, 400, `client-supplied tenant refused: ${m} ${p}`);
      assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, false);
      // agents: an org B agent cannot see or use org A's executions, approvals or sessions; a stolen token is useless with its key
      const reg = await B.post('/v1/agents', { name: 'B-agent', grants: { get_customer: {} } }); assert.equal(reg.status, 201); const keyB = reg.json.data.apiKey; const sB = (await B.post('/v1/sessions', { agentId: reg.json.data.agentId, instruction: 'x', intentContract: { objective: 'look things up' } })).json.data.sessionId; assert.equal((await w.agent(keyB).post('/v1/agent/submit', { sessionId: sB, tool: 'get_customer', args: { id: 1 } })).status, 200);
      assert.equal((await w.agent(keyB).get(`/v1/agent/executions/${exId}`)).status, 404); assert.equal((await w.agent(keyB).get(`/v1/agent/approvals/${apr}`)).status, 404);
      assert.equal((await w.agent(keyB).post(`/v1/agent/sessions/${sid}/content`, { source: 'x', text: 'y' })).status, 403);
      const tokA = await w.agent().post('/v1/agent/authorize', { sessionId: sid, tool: 'get_customer', args: { id: 2 } });
      const stolen = await w.agent(keyB).post('/v1/agent/execute', { executionToken: tokA.json.data.executionToken, args: { id: 2 } });
      assert.equal(stolen.status, 403); assert.deepEqual(codesOf(stolen), ['TOKEN_AGENT_MISMATCH']);
      const mine = await w.agent().post('/v1/agent/execute', { executionToken: tokA.json.data.executionToken, args: { id: 2 } }); assert.equal(mine.status, 200, 'the rightful agent can still use it');
    } finally { await w.close(); }
  });

  test(`[${backend}] approvals: separation of duties (the requester cannot approve), unauthorized approvers refused, an approval decided once, the approved operation runs exactly once`, async () => {
    const w = await apiWorld({ backend });
    try {
      for (const u of ['superA', 'adminA', 'approverA', 'approver2A', 'auditorA', 'analystA', 'engineerA', 'approverB']) await w.login(u);
      const sid = await w.openSession('superA');                       // superA is the requester of everything in this session
      const pend = await w.agent().post('/v1/agent/authorize', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'sod-1' });
      assert.equal(pend.status, 202); const apr = pend.json.data.approvalId;
      const self = await w.as('superA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.superA });
      assert.equal(self.status, 403); assert.equal(self.json.error.code, 'SEPARATION_OF_DUTIES');
      for (const u of ['auditorA', 'analystA', 'engineerA']) assert.equal((await w.as(u).post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW[u] })).status, 403, u);
      assert.equal((await w.as('approverB').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverB })).status, 404);
      const ok = await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverA, reason: 'checked' }); assert.equal(ok.status, 200); assert.equal(ok.json.data.decidedBy, 'approverA');
      assert.ok(!('sig' in ok.json.data) && !('dedupeKey' in ok.json.data), 'internal signature fields are not exposed');
      assert.equal((await w.as('approver2A').post(`/v1/approvals/${apr}/decision`, { decision: 'REJECTED' })).status, 409, 'decided once');
      assert.equal((await w.agent().get(`/v1/agent/approvals/${apr}`)).json.data.status, 'APPROVED');
      const changed = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 751 }, idempotencyKey: 'sod-2', approvalId: apr });
      assert.ok(codesOf(changed).includes('APPROVAL_MISMATCH'), 'changed parameters need a new approval');
      const run = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'sod-3', approvalId: apr });
      assert.equal(run.json.data.status, 'EXECUTED');
      const again = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'sod-4', approvalId: apr });
      assert.ok(codesOf(again).includes('APPROVAL_REUSED')); assert.equal(w.pay.calls.length, 1, 'paid exactly once');
    } finally { await w.close(); }
  });
}

test('deny by default at load time: a route without an access declaration, an admin route without an explicit permission, a duplicate route, or an unvalidated path parameter is refused', async () => {
  const { assertRoutesDeclared } = await import('../../src/http/server.ts');
  const h = () => ({ status: 200 });
  assert.throws(() => assertRoutesDeclared([{ method: 'GET', path: '/v1/x', handler: h } as any]), /no access declaration/);
  assert.throws(() => assertRoutesDeclared([{ method: 'GET', path: '/v1/x', access: { kind: 'admin' }, handler: h } as any]), /no access declaration/);
  assert.throws(() => assertRoutesDeclared([{ method: 'GET', path: '/v1/x', access: { kind: 'everyone' }, handler: h } as any]), /no access declaration/);
  assert.throws(() => assertRoutesDeclared([{ method: 'GET', path: '/v1/x', access: { kind: 'public' }, handler: h }, { method: 'GET', path: '/v1/x', access: { kind: 'public' }, handler: h }] as any), /duplicate/);
  assert.throws(() => assertRoutesDeclared([{ method: 'GET', path: '/v1/x/:id', access: { kind: 'public' }, handler: h } as any]), /no format/);
  const w = await apiWorld({ backend: 'memory' });
  try { assert.doesNotThrow(() => assertRoutesDeclared(w.api.routes)); } finally { await w.close(); }
});
