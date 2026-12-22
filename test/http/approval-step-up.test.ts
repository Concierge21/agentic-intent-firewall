/**
 * Finding C11: a bearer token alone must not approve anything. POST /v1/approvals/:id/decision with APPROVED also needs the
 * password of the signed-in account, verified under the login throttle and re-checked inside the deciding transaction.
 * REJECTED needs no password (it only tightens). Memory and SQLite, synthetic accounts only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PW, apiWorld } from './harness.ts';
import type { AW } from './harness.ts';

const DEC = (id: string) => `/v1/approvals/${id}/decision`;
let n = 0;
async function held(w: AW) { const r = await w.refund(w.session().id, 450 + ++n, 'su-' + n); assert.equal(r.status, 'PENDING_APPROVAL', JSON.stringify(r)); return r.approvalId!; }
const status = (w: AW, id: string) => w.fw.approvals.get('orgA', id)!.status;
const refusals = (w: AW) => w.fw.audit.query('orgA', { type: 'approval.decision_refused' });
const approve = (w: AW, id: string, password?: unknown, token = w.tokens.approverA) => w.req('POST', DEC(id), { token, body: { decision: 'APPROVED', ...(password !== undefined ? { password } : {}) } });

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] step-up: a stolen session or API token alone cannot approve; the right password can; a rejection needs none`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('approverA'); const id = await held(w); const api = w.auth.issueApiToken('orgA', 'approverA', 'automation', 3_600_000);
      for (const t of [w.tokens.approverA, api.token]) {
        let r = await approve(w, id, undefined, t); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_REQUIRED');
        r = await approve(w, id, 'not-the-' + 'password', t); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_FAILED');
        assert.equal(r.headers['www-authenticate'], undefined, 'not reported as an ended session');
        assert.equal((await approve(w, id, PW.approver2A, t)).json.error.code, 'STEP_UP_FAILED', "another approver's password");
      }
      for (const bad of ['', 5, null, ['x'], 'x'.repeat(1025)]) assert.equal((await approve(w, id, bad)).status, 400, JSON.stringify(bad)?.slice(0, 20));
      assert.equal(status(w, id), 'PENDING'); assert.equal(w.fw.audit.query('orgA', { type: 'approval.decided' }).length, 0);
      const e = refusals(w); assert.deepEqual(e.map((x) => x.data.code), ['STEP_UP_REQUIRED', 'STEP_UP_FAILED', 'STEP_UP_FAILED', 'STEP_UP_REQUIRED', 'STEP_UP_FAILED', 'STEP_UP_FAILED']);
      assert.ok(e.every((x) => x.data.by === 'approverA' && x.data.approvalId === id));
      const rej = await held(w); assert.equal((await w.as('approverA').post(DEC(rej), { decision: 'REJECTED' })).status, 200);
      const ok = await approve(w, id, PW.approverA); assert.equal(ok.status, 200, ok.text); assert.equal(ok.json.data.decidedBy, 'approverA');
      // the password is nowhere: responses, access log, audit chain
      for (const t of [ok.text, JSON.stringify(w.logs), w.fw.audit.exportJsonl('orgA')]) assert.ok(!t.includes(PW.approverA) && !t.includes(PW.approver2A));
      assert.equal(w.fw.audit.verify('orgA').ok, true);
    } finally { await w.close(); }
  });

  test(`[${backend}] step-up: guessing is throttled together with login, and correct passwords do not use up attempts`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('approverA'); const done = await held(w); assert.equal((await approve(w, done, PW.approverA)).status, 200);
      for (let i = 0; i < 8; i++) assert.equal((await approve(w, done, PW.approverA)).status, 409, 'right password, approval already decided: never throttled');
      const id = await held(w);
      for (let i = 0; i < 5; i++) assert.equal((await approve(w, id, 'guess-number-' + i)).status, 403);
      const r = await approve(w, id, PW.approverA); assert.equal(r.status, 429, 'the right password is not even checked now'); assert.ok(Number(r.headers['retry-after']) > 0);
      assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: PW.approverA } })).status, 429, 'one budget for both');
      assert.equal(status(w, id), 'PENDING'); assert.equal(refusals(w).at(-1)!.data.code, 'THROTTLED');
      w.clock.t += 16 * 60_000; await w.login('approverA'); const later = await held(w); assert.equal((await approve(w, later, PW.approverA)).status, 200, 'the window ends');
    } finally { await w.close(); }
  });

  test(`[${backend}] step-up: a disable, a password change or a token revocation during the password check wins`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('superA'); const admin = w.auth.authenticate(w.tokens.superA)!; const verify = w.hasher.verify.bind(w.hasher);
      const during = async (user: string, act: () => unknown) => {
        await w.login(user); const id = await held(w);
        (w.hasher as any).verify = async (p: string, h: string) => { const ok = await verify(p, h); (w.hasher as any).verify = verify; await act(); return ok; };
        const r = await approve(w, id, PW[user], w.tokens[user]);
        assert.equal(r.status, 403, r.text); assert.equal(r.json.error.code, 'STEP_UP_FAILED'); assert.equal(status(w, id), 'PENDING'); assert.equal(refusals(w).at(-1)!.data.code, 'STEP_UP_FAILED');
      };
      await during('approverA', () => { const me = w.auth.authenticate(w.tokens.approverA)!; w.auth.revokeToken(me, me.tokenId); });
      // the credential changes but the token stays active: only the credential comparison can notice
      await during('approverA', async () => { const c = w.fw.backend.auth!.credential('approverA')!; w.fw.backend.auth!.setPassword('orgA', 'approverA', c.passwordHash.slice(0, -1) + (c.passwordHash.endsWith('A') ? 'B' : 'A'), w.clock.t); });
      await during('approver2A', () => { w.fw.backend.auth!.disableCredential('orgA', 'approver2A', admin.userId, w.clock.t); });
    } finally { await w.close(); }
  });

  test(`[${backend}] step-up: a busy or failing password service decides nothing and costs no attempt when no check was made`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('approverA'); const id = await held(w); const verify = w.hasher.verify.bind(w.hasher); const { AifError } = await import('../../src/types.ts');
      (w.hasher as any).verify = async () => { throw new AifError('BUSY', 'busy (simulated)'); };
      for (let i = 0; i < 7; i++) assert.equal((await approve(w, id, PW.approverA)).status, 503);
      (w.hasher as any).verify = async () => { throw new Error('worker crashed (simulated)'); };
      assert.ok((await approve(w, id, PW.approverA)).status >= 500); assert.equal(status(w, id), 'PENDING');
      (w.hasher as any).verify = verify; assert.equal((await approve(w, id, PW.approverA)).status, 200);
    } finally { await w.close(); }
  });
}

test('UI-1: a password typed into a free-text field is refused and recorded nowhere', async () => {
  const w = await apiWorld(); try {
    await w.login('approverA'); await w.login('adminA'); const id = await held(w);
    for (const body of [{ decision: 'APPROVED', reason: PW.approverA, password: PW.approverA }, { decision: 'APPROVED', reason: `ok ${PW.approverA}`, password: PW.approverA }, { decision: 'APPROVED', reason: PW.approverA }]) { const r = await w.req('POST', `/v1/approvals/${id}/decision`, { token: w.tokens.approverA, body }); assert.ok([400, 403].includes(r.status), String(r.status)); assert.ok(!JSON.stringify(r.json).includes(PW.approverA)); }
    const n = await w.req('POST', '/v1/policies', { token: w.tokens.adminA, unconfirmed: true, body: { rules: [], note: `x ${PW.adminA}`, confirmPassword: PW.adminA } } as any); assert.equal(n.status, 400);
    assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING'); assert.ok(!w.fw.audit.exportJsonl('orgA').includes(PW.approverA) && !w.fw.audit.exportJsonl('orgA').includes(PW.adminA));
    assert.equal((await w.req('POST', `/v1/approvals/${id}/decision`, { token: w.tokens.approverA, body: { decision: 'APPROVED', reason: 'checked', password: PW.approverA } })).status, 200);
  } finally { await w.close(); }
});
