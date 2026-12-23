/**
 * Batch 4 security validation: authorization and tenant isolation over the HTTP API, both backends.
 * Role changes, role manipulation attempts, approval manipulation and replay, mis-scoped / expired / revoked / rotated
 * credentials, cross-tenant reads of audit, agents, policies, approvals and financial records, separation of duties, and
 * that refusals change nothing and disclose nothing (identical answers for "another tenant's" and "does not exist").
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PW, apiWorld, codesOf } from '../http/harness.ts';

const strip = (r: any) => JSON.stringify({ s: r.status, e: r.json?.error });

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] a role change in the directory takes effect on the very next request of an existing session (both directions); no API can change a role`, async () => {
    const w = await apiWorld({ backend });
    try {
      const t = await w.login('analystA');
      assert.equal((await w.req('POST', '/v1/policies', { token: t, body: { rules: [], note: 'x' } })).status, 403);
      const setRole = (role: string) => (w.fw.backend.kind === 'sqlite' ? (w.backend as any).db.run('UPDATE users SET role=? WHERE id=?', role, 'analystA') : ((w.fw.registry as any).users.get('analystA').role = role));
      setRole('SECURITY_ENGINEER');
      assert.equal((await w.req('POST', '/v1/policies', { token: t, body: { rules: [], note: 'promoted' } })).status, 201, 'promotion is effective immediately');
      setRole('AUDITOR');
      assert.equal((await w.req('POST', '/v1/policies', { token: t, body: { rules: [], note: 'demoted' } })).status, 403, 'demotion is effective immediately: no cached privilege');
      assert.deepEqual((await w.req('GET', '/v1/auth/session', { token: t })).json.data.role, 'AUDITOR');
      await w.login('superA');
      for (const [m, p, b] of [['PUT', '/v1/admin/users/analystA', { role: 'SUPER_ADMIN' }], ['POST', '/v1/admin/users/analystA', { role: 'SUPER_ADMIN' }], ['POST', '/v1/admin/users/analystA/role', { role: 'SUPER_ADMIN' }], ['PUT', '/v1/auth/session', { role: 'SUPER_ADMIN' }]] as Array<[string, string, unknown]>)
        assert.ok([404, 405].includes((await w.req(m, p, { token: w.tokens.superA, body: b })).status), `${m} ${p}: no route changes roles`);
      assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: 'x', role: 'SUPER_ADMIN' } })).status, 400);
      assert.equal((await w.as('superA').post('/v1/admin/users', { userId: 'newA', role: 'GOD', password: 'long enough password' })).status, 400, 'unknown role refused by the schema');
    } finally { await w.close(); }
  });

  test(`[${backend}] approval manipulation and replay: forged fields, re-decision, expired, revoked, consumed, another session's or another agent's approval`, async () => {
    const w = await apiWorld({ backend });
    try {
      for (const u of ['adminA', 'approverA', 'approver2A']) await w.login(u);
      const sid = await w.openSession(); const sid2 = await w.openSession();
      const req = (s: string, amt: number, key: string, approvalId?: string) => w.agent().post('/v1/agent/submit', { sessionId: s, tool: 'issue_refund', args: { customer_id: 7, amount: amt }, idempotencyKey: key, ...(approvalId ? { approvalId } : {}) });
      const apr = (await req(sid, 750, 'am-1')).json.data.approvalId;
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverA, decidedBy: 'superA' })).status, 400, 'decider cannot be forged');
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverA, status: 'CONSUMED' })).status, 400);
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'MAYBE' })).status, 400);
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverA, reason: 'ok' })).status, 200);
      assert.equal((await w.as('approver2A').post(`/v1/approvals/${apr}/decision`, { decision: 'REJECTED' })).status, 409, 'replayed decision refused');
      assert.ok(codesOf(await req(sid2, 750, 'am-2', apr)).includes('APPROVAL_MISMATCH'), 'another session cannot use it');
      const reg = await w.as('adminA').post('/v1/agents', { name: 'second', grants: { issue_refund: { maxAmount: 1000 } } });
      const key2 = reg.json.data.apiKey; const s3 = (await w.as('adminA').post('/v1/sessions', { intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' }, agentId: reg.json.data.agentId, instruction: 'x' })).json.data.sessionId;
      const other = await w.agent(key2).post('/v1/agent/submit', { sessionId: s3, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'am-3', approvalId: apr });
      assert.ok(codesOf(other).includes('APPROVAL_MISMATCH'), 'another agent cannot use it');
      assert.equal((await req(sid, 750, 'am-4', apr)).json.data.status, 'EXECUTED');
      assert.ok(codesOf(await req(sid, 750, 'am-5', apr)).includes('APPROVAL_REUSED'), 'consumed: replay refused');
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/revoke`)).status, 409, 'a consumed approval cannot be revoked into another state');
      const apr2 = (await req(sid, 760, 'am-6')).json.data.approvalId;
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr2}/revoke`)).status, 200);
      assert.equal((await w.as('approver2A').post(`/v1/approvals/${apr2}/decision`, { decision: 'APPROVED', password: PW.approver2A })).status, 409, 'revoked: cannot be approved');
      const apr3 = (await req(sid, 770, 'am-7')).json.data.approvalId;
      w.clock.t += 16 * 60_000;
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr3}/decision`, { decision: 'APPROVED', password: PW.approverA })).status, 409, 'expired: cannot be approved');
      assert.equal(w.pay.calls.length, 1, 'exactly one payment in all of the above');
    } finally { await w.close(); }
  });

  test(`[${backend}] mis-scoped, expired, revoked and rotated credentials: refused uniformly; a read-only credential cannot write; a suspended agent authenticates but cannot act`, async () => {
    const w = await apiWorld({ backend });
    try {
      const api = w.auth.issueApiToken('orgA', 'auditorA', 'siem', 3_600_000);
      for (const [m, p, b] of [['POST', '/v1/policies', { rules: [], note: 'x' }], ['PUT', '/v1/killswitch', { on: true }], ['POST', `/v1/agents/${w.agentId}/suspend`, { reason: 'x' }], ['POST', '/v1/admin/users', { userId: 'zzA', role: 'AUDITOR', password: 'long enough password' }]] as Array<[string, string, unknown]>)
        assert.equal((await w.req(m, p, { token: api.token, body: b })).status, 403, `read-only credential: ${m} ${p}`);
      assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, false); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'active');
      w.clock.t += 3_600_001; assert.equal((await w.req('GET', '/v1/audit/verify', { token: api.token })).status, 401, 'expired');
      await w.login('adminA'); await w.login('analystA');
      const sid = await w.openSession();
      assert.equal((await w.as('analystA').post(`/v1/agents/${w.agentId}/suspend`, { reason: 'test' })).status, 200);
      const sus = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } });
      assert.equal(sus.status, 403); assert.deepEqual(codesOf(sus), ['AGENT_SUSPENDED']);
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/reinstate`)).status, 200);
      const old = w.apiKey; const rot = (await w.as('adminA').post(`/v1/agents/${w.agentId}/rotate-key`)).json.data.apiKey;
      assert.equal((await w.agent(old).post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } })).status, 401, 'rotated-out key');
      assert.equal((await w.agent(rot).post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } })).status, 200);
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/revoke`)).status, 200);
      assert.equal((await w.agent(rot).post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } })).status, 401, 'revoked agent');
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/reinstate`)).status, 409, 'a revoked agent can never be reinstated');
    } finally { await w.close(); }
  });

  test(`[B4-F5][${backend}] another organization's audit records, agents, policies, approvals, executions and money are unreachable, and "not yours" looks exactly like "does not exist"`, async () => {
    const w = await apiWorld({ backend });
    try {
      for (const u of ['adminA', 'auditorA', 'adminB']) await w.login(u);
      const sid = await w.openSession();
      const paid = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'xt-1' });
      const pend = await w.agent().post('/v1/agent/submit', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'xt-2' });
      const exId = paid.json.data.executionId, apr = pend.json.data.approvalId, cor = paid.json.data.correlationId;
      const pairs: Array<[string, string]> = [[`/v1/executions/${exId}`, '/v1/executions/jti_ffffffffffffffffffffffff'], [`/v1/approvals/${apr}`, '/v1/approvals/apr_ffffffffffffffff'],
        [`/v1/agents/${w.agentId}`, '/v1/agents/agt_ffffffffffff'], [`/v1/agents/${w.agentId}/scorecard`, '/v1/agents/agt_ffffffffffff/scorecard']];
      for (const [theirs, none] of pairs) {
        const a = await w.as('adminB').get(theirs), b = await w.as('adminB').get(none);
        assert.equal(a.status, 404, theirs); assert.equal(strip(a), strip(b), `no disclosure: ${theirs}`);
      }
      const audB = await w.as('adminB').get(`/v1/audit?correlationId=${cor}`); assert.equal(audB.json.data.total, 0, "org A's audit trail is invisible to org B");
      const audA = await w.as('auditorA').get(`/v1/audit?correlationId=${cor}`); assert.ok(audA.json.data.total > 0, 'but visible to org A');
      const exp = (await w.as('adminB').get('/v1/audit/export')).text; assert.ok(!exp.includes(exId) && !exp.includes(w.agentId) && !exp.includes('"orgA"'));
      assert.notEqual((await w.as('adminB').get('/v1/policies/current')).json.data.orgId, 'orgA');
      const execsB = JSON.stringify((await w.as('adminB').get('/v1/executions')).json.data); assert.ok(!execsB.includes(exId) && !execsB.includes('"amount":60'));
      const verB = (await w.as('adminB').get('/v1/audit/verify')).json.data; const verA = (await w.as('auditorA').get('/v1/audit/verify')).json.data;
      assert.ok(verA.checked > verB.checked, 'chains are separate per organization');
      const before = JSON.stringify([w.fw.executions.get(exId), w.fw.approvals.get('orgA', apr)?.status, w.fw.registry.agents.get(w.agentId)!.status]);
      for (const [m, p, b] of [['POST', `/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.adminB }], ['POST', `/v1/approvals/${apr}/revoke`], ['POST', `/v1/executions/${exId}/resolve`, { outcome: 'FAILED', note: 'cross tenant' }], ['POST', `/v1/agents/${w.agentId}/revoke`]] as Array<[string, string, unknown?]>)
        assert.equal((await w.req(m, p, { token: w.tokens.adminB, body: b })).status, 404, `${m} ${p}`);
      assert.equal(JSON.stringify([w.fw.executions.get(exId), w.fw.approvals.get('orgA', apr)?.status, w.fw.registry.agents.get(w.agentId)!.status]), before, 'nothing changed');
    } finally { await w.close(); }
  });

  test(`[${backend}] unauthorized administrative operations by every role that lacks the permission leave no side effect at all`, async () => {
    const w = await apiWorld({ backend });
    try {
      for (const u of ['approverA', 'auditorA', 'analystA']) await w.login(u);
      const snap = () => JSON.stringify({ pol: w.fw.policies.current('orgA').version, ks: w.fw.registry.orgs.get('orgA')!.suspended, ag: w.fw.registry.agents.get(w.agentId)!.status, ep: w.fw.registry.agents.get(w.agentId)!.epoch, users: w.fw.registry.users.has('evilA'), tool: !!w.fw.registry.tool('orgA', 'evil_tool') });
      const before = snap();
      for (const u of ['approverA', 'auditorA', 'analystA']) {
        const writes: Array<[string, string, unknown?]> = [['POST', '/v1/policies', { rules: [], note: 'x' }], ['PUT', '/v1/killswitch', { on: true }], ['POST', `/v1/agents/${w.agentId}/revoke`], ['POST', `/v1/agents/${w.agentId}/rotate-key`],
          ['POST', '/v1/admin/users', { userId: 'evilA', role: 'SUPER_ADMIN', password: 'long enough password' }], ['POST', '/v1/tools', { name: 'evil_tool', kind: 'read', adapter: 'crm', params: {} }], ['POST', '/v1/agents', { name: 'evil', grants: {} }]];
        for (const [m, p, b] of writes) { const r = await w.req(m, p, { token: w.tokens[u], body: b }); assert.equal(r.status, 403, `${u} ${m} ${p}`); assert.match(r.json.error.message, /^not permitted: [a-z:]+$/, 'the refusal names only the missing permission'); }
      }
      assert.equal(snap(), before);
      assert.ok(w.fw.audit.query('orgA', { type: 'admin.denied' }).length >= 21, 'every refusal is audited');
    } finally { await w.close(); }
  });

  test(`[${backend}] separation of duties holds for every credential of the requester (session or API token) and is not bypassed by re-requesting`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('superA'); await w.login('approverA');
      const sid = await w.openSession('superA');
      const apr = (await w.agent().post('/v1/agent/authorize', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'sod-x' })).json.data.approvalId;
      const api = w.auth.issueApiToken('orgA', 'superA', 'automation', 3_600_000);
      for (const t of [w.tokens.superA, api.token]) { const r = await w.req('POST', `/v1/approvals/${apr}/decision`, { token: t, body: { decision: 'APPROVED', password: PW.superA } }); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'SEPARATION_OF_DUTIES'); }
      const again = await w.agent().post('/v1/agent/authorize', { sessionId: sid, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'sod-y' });
      assert.equal(again.json.data.approvalId, apr, 're-requesting yields the same pending approval, not a new one with another requester');
      assert.equal((await w.as('approverA').post(`/v1/approvals/${apr}/decision`, { decision: 'APPROVED', password: PW.approverA })).status, 200);
    } finally { await w.close(); }
  });
}
