/**
 * Finding SU-1: the approval password (C11) was worth nothing while a stolen administrator session could create an approver,
 * or reset one, with a password of its own choice. Every route that WIDENS authority needs the caller's own password; every
 * route that only tightens works without it, so an emergency stop is never held up. Memory and SQLite, synthetic accounts only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { proof } from '../helpers.ts';
import { CONFIRMED, PW, apiWorld } from './harness.ts';
import type { AW } from './harness.ts';

/** REVIEWED list, independent of the route table: a new administrative write must be put on one of the two sides on purpose. */
const WIDENS = ['POST /v1/admin/users', 'POST /v1/admin/users/:userId/password', 'POST /v1/admin/users/:userId/second-factor/reset', 'POST /v1/auth/second-factor/start', 'POST /v1/auth/second-factor/remove', 'POST /v1/tools', 'POST /v1/agents', 'POST /v1/agents/:agentId/reinstate', 'POST /v1/agents/:agentId/rotate-key', 'POST /v1/approvals/:approvalId/resume', 'POST /v1/sessions/:sessionId/ticket', 'POST /v1/credentials/clock-reset',
  'PUT /v1/dlp-policy', 'POST /v1/policies', 'PUT /v1/killswitch', 'POST /v1/executions/:executionId/resolve', 'POST /v1/operations/:executionId/review', 'POST /v1/payments', 'POST /v1/payments/history-gaps/:gapId/close'].sort();
const WITHOUT = ['POST /v1/admin/users/:userId/disable', 'POST /v1/agents/:agentId/suspend', 'POST /v1/agents/:agentId/revoke', 'POST /v1/agents/:agentId/compromised', 'POST /v1/credentials/:credentialId/revoke', 'POST /v1/approvals/:approvalId/revoke',   // tighten only
  'POST /v1/approvals/:approvalId/decision',                                                                                                                         // its own check: approval-step-up.test.ts
  'POST /v1/auth/logout', 'POST /v1/auth/password', 'POST /v1/auth/tokens/:tokenId/revoke', 'POST /v1/auth/second-factor/confirm',                                                                          // self-service (password asks for the current one)
  'POST /v1/sessions', 'POST /v1/sessions/:sessionId/content', 'POST /v1/sessions/:sessionId/end', 'PUT /v1/sessions/:sessionId/contract', 'POST /v1/audit/checkpoint', 'POST /v1/canaries', 'POST /v1/policy/simulate'].sort();   // daily work inside existing grants and policy
const own = 'thief-picked-' + 'password-91';
const acts = (w: AW): Array<[string, string, Record<string, unknown>]> => [
  ['POST', '/v1/admin/users', { userId: 'ghostA', role: 'APPROVER', password: own }], ['POST', '/v1/admin/users/approverA/password', { password: own }],
  ['POST', '/v1/tools', { name: 'wide_tool', kind: 'read', adapter: 'crm', params: {} }], ['POST', '/v1/agents', { name: 'wide', grants: { issue_refund: { maxAmount: 1e6 } } }],
  ['POST', `/v1/agents/${w.agentId}/rotate-key`, {}], ['POST', `/v1/agents/${w.agentId}/reinstate`, {}], ['PUT', '/v1/dlp-policy', { policy: { piiInWrites: 'approve' }, expectedVersion: 0 }],
  ['POST', '/v1/approvals/apr_0000000000000000/resume', {}], ['POST', '/v1/sessions/ses_0000000000000000/ticket', {}], ['POST', '/v1/credentials/clock-reset', {}], ['POST', '/v1/policies', { rules: [], note: 'loosen' }], ['PUT', '/v1/killswitch', { on: false }], ['POST', '/v1/executions/jti_000000000000000000000000/resolve', { outcome: 'FAILED', note: 'release it' }],
  ['POST', '/v1/operations/jti_000000000000000000000000/review', { outcome: 'NOT_DONE', note: 'release it', evidence: proof(1) }], ['POST', '/v1/payments', { tool: 'issue_refund', args: { customer_id: 1, amount: 1 }, at: 1, note: 'invented', evidence: proof(1) }], ['POST', '/v1/payments/history-gaps/gap_0000000000000000/close', { note: 'release it', evidence: proof(1) }]];

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] authority: a stolen administrator token alone cannot widen anything, and nothing changes`, async () => {
    const w = await apiWorld({ backend });
    try {
      const session = await w.login('adminA'); const api = w.auth.issueApiToken('orgA', 'adminA', 'automation', 3_600_000).token;
      await w.login('approverA'); const held = await w.refund(w.session().id, 450, 'au-1'); assert.equal(held.status, 'PENDING_APPROVAL');
      w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); w.fw.setKillSwitch('adminA', 'orgA', true);
      const types = ['admin.user.created', 'admin.user.password_reset', 'admin.tool.registered', 'admin.agent.registered', 'admin.agent.reinstated', 'admin.killswitch', 'policy.published'];
      const state = () => JSON.stringify([w.fw.registry.users.get('ghostA'), w.fw.policies.current('orgA').version, w.fw.registry.agents.get(w.agentId)!.status, w.fw.backend.auth!.credential('approverA')!.passwordHash, types.map((t) => w.fw.audit.query('orgA', { type: t }).length)]);
      const before = state(); let n = 0;
      for (const token of [session, api]) for (const [m, p, body] of acts(w)) {
        const r = await w.req(m, p, { token, body, unconfirmed: true }); assert.equal(r.status, 403, `${m} ${p} -> ${r.status} ${r.text}`); assert.equal(r.json.error.code, 'STEP_UP_REQUIRED'); n++;
      }
      for (const wrong of [own, PW.superA, PW.approverA]) { const r = await w.req('POST', '/v1/admin/users', { token: session, body: { ...acts(w)[0][2], confirmPassword: wrong } }); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_FAILED'); n++; }
      assert.equal(state(), before); const e = w.fw.audit.query('orgA', { type: 'admin.action_refused' }); assert.equal(e.length, n); assert.ok(e.every((x) => x.data.by === 'adminA' && typeof x.data.action === 'string'));
      for (const user of ['ghostA', 'approverA']) assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: user, password: own } })).status, 401, 'the thief has no approver account');
      assert.equal(w.fw.approvals.get('orgA', held.approvalId!)!.status, 'REVOKED', 'never approved (suspending the agent above revoked it)'); assert.equal(w.fw.audit.query('orgA', { type: 'approval.decided' }).length, 0);
    } finally { await w.close(); }
  });

  test(`[${backend}] authority: the caller's own password opens it, tightening never needs one, and the password is kept nowhere`, async () => {
    const w = await apiWorld({ backend });
    try {
      const t = await w.login('adminA'); const stop = (p: string, body?: unknown, m = 'POST') => w.req(m, p, { token: t, body, unconfirmed: true });
      assert.equal((await stop(`/v1/agents/${w.agentId}/suspend`, { reason: 'stop' })).status, 200); assert.equal((await stop('/v1/killswitch', { on: true }, 'PUT')).status, 200); assert.equal((await stop('/v1/admin/users/approver2A/disable')).status, 200);
      const texts: string[] = [];
      for (const [m, p, body] of acts(w)) { const r = await w.req(m, p, { token: t, body: { ...body, confirmPassword: PW.adminA } }); texts.push(r.text); if (/resolve|resume|ticket|review|close/.test(p)) assert.equal(r.status, 404); else assert.ok(r.status < 300, `${m} ${p} -> ${r.status} ${r.text}`); }
      for (const x of [...texts, JSON.stringify(w.logs), w.fw.audit.exportJsonl('orgA'), JSON.stringify(w.fw.policies.current('orgA'))]) assert.ok(!x.includes(PW.adminA) && !x.includes('confirmPassword'));
      assert.equal(w.fw.audit.verify('orgA').ok, true);
    } finally { await w.close(); }
  });

  test(`[${backend}] authority: a disable, a password change or a sign-out during the check wins, also while the new password is being hashed`, async () => {
    const w = await apiWorld({ backend });
    try {
      const root = await w.login('superA'); void root; const hash = w.hasher.hash.bind(w.hasher), verify = w.hasher.verify.bind(w.hasher);
      const out = () => { const me = w.auth.authenticate(w.tokens.adminA)!; w.auth.revokeToken(me, me.tokenId); };
      for (const [m, p, body] of [acts(w)[0], acts(w)[1]]) { await w.login('adminA'); (w.hasher as any).hash = async (x: string) => { const h = await hash(x); (w.hasher as any).hash = hash; out(); return h; };
        const r = await w.req(m, p, { token: w.tokens.adminA, body: { ...body, confirmPassword: PW.adminA } }); assert.equal(r.status, 403, r.text); assert.equal(r.json.error.code, 'STEP_UP_FAILED'); }
      assert.equal(w.fw.registry.users.get('ghostA'), undefined); await w.login('approverA');
      await w.login('adminA'); const v = w.fw.policies.current('orgA').version; (w.hasher as any).verify = async (a: string, b: string) => { const ok = await verify(a, b); (w.hasher as any).verify = verify; out(); return ok; };
      const r = await w.req('POST', '/v1/policies', { token: w.tokens.adminA, body: { rules: [], note: 'late', confirmPassword: PW.adminA } }); assert.equal(r.status, 403, r.text); assert.equal(w.fw.policies.current('orgA').version, v);
    } finally { await w.close(); }
  });
}

test('authority: every administrative write is on the reviewed list, and a role without the permission is refused before any password work', async () => {
  const w = await apiWorld(); try {
    const writes = w.api.routes.filter((r) => r.access.kind === 'admin' && r.method !== 'GET'); const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;
    assert.deepEqual(writes.filter((r) => r.stepUp).map(key).sort(), WIDENS); assert.deepEqual(writes.filter((r) => !r.stepUp).map(key).sort(), WITHOUT);
    for (const r of writes) assert.equal(CONFIRMED.test(`${r.method} ${r.path.replace(/:\w+/g, 'x')}`), !!r.stepUp, 'the harness knows the same list');
    const t = await w.login('auditorA'); let checks = 0; const verify = w.hasher.verify.bind(w.hasher); (w.hasher as any).verify = (a: string, b: string) => { checks++; return verify(a, b); };
    for (const [m, p, body] of acts(w)) { const r = await w.req(m, p, { token: t, body: { ...body, confirmPassword: 'guess' } }); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'FORBIDDEN'); } assert.equal(checks, 0, 'no way to try passwords through these routes');
  } finally { await w.close(); }
});
