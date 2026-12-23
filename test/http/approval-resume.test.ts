/**
 * Criterion 11, the part "an approval outlives the agent's session": a person reopens the same session for that one approved
 * operation. What must stay impossible is tested more than what became possible. Memory and SQLite, synthetic data only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PW, apiWorld, enrollOverHttp } from './harness.ts';
import type { AW } from './harness.ts';

const HOUR = 3_600_000, MIN = 60_000; let n = 0;
const resume = async (w: AW, id: string, user = 'adminA') => { await w.login(user); return w.as(user).post(`/v1/approvals/${id}/resume`); };   // a fresh sign-in: the clock jumps past the idle limit
const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
const refused = async (w: AW, id: string, why: RegExp) => { const r = await resume(w, id); assert.equal(r.status, 409, r.text); assert.match(r.json.error.message, why); const e = w.fw.audit.query('orgA', { type: 'session.resume_refused' }).at(-1)!; assert.equal(e.data.approvalId, id); assert.match(String(e.data.detail), why); };
/** A refund held 50 minutes into a one-hour session, approved, and (unless `live`) the session over. The approval lasts until minute 65. */
async function approved(w: AW, o: { sid?: string; live?: boolean; decide?: boolean; amount?: number } = {}) {
  const sid = o.sid ?? w.session().id; if (!o.sid) w.clock.t += 50 * MIN; const amount = o.amount ?? 450 + ++n, key = 'rs-' + ++n;
  const h = await w.refund(sid, amount, key); assert.equal(h.status, 'PENDING_APPROVAL', JSON.stringify(h)); const id = h.approvalId!;
  if (o.decide !== false) w.fw.decideApproval('approverA', 'orgA', id, 'APPROVED', 'checked'); if (!o.live) w.clock.t += 11 * MIN;
  return { sid, id, use: (x: { amount?: number; approvalId?: string } = {}) => w.refund(sid, x.amount ?? amount, key, { approvalId: x.approvalId ?? id }) };
}
const each = (name: string, f: (w: AW) => Promise<void>) => { for (const backend of ['memory', 'sqlite'] as const) test(`[${backend}] resume: ${name}`, async () => { const w = await apiWorld({ backend }); try { await w.login('adminA'); await f(w); assert.equal(w.fw.audit.verify('orgA').ok, true); } finally { await w.close(); } }); };

each('the approved operation runs exactly once after the session ended, and only after a person reopened it', async (w) => {
  const a = await approved(w); const late = await a.use(); assert.equal(late.status, 'DENIED'); assert.ok(codes(late).includes('SESSION_EXPIRED')); assert.equal(w.pay.calls.length, 0);
  assert.equal((await w.agent().get(`/v1/agent/approvals/${a.id}`)).status, 403, 'the credential ended with the session'); assert.equal(w.fw.approvals.get('orgA', a.id)!.status, 'APPROVED');
  const r = await resume(w, a.id); assert.equal(r.status, 200, r.text); assert.equal(r.json.data.sessionId, a.sid); assert.equal(r.json.data.expiresAt, w.fw.approvals.get('orgA', a.id)!.expiresAt, 'never longer than the approval');
  assert.equal((w.fw.agentApprovalStatus(w.apiKey, a.id) as any).status, 'APPROVED', 'after the reopening the agent can ask again');
  assert.equal((await resume(w, a.id)).status, 200, 'repeating it changes nothing'); const e = w.fw.audit.query('orgA', { type: 'session.resumed' }); assert.equal(e.length, 1); assert.equal(e[0].data.by, 'adminA'); assert.equal(e[0].data.approvalId, a.id);
  const two = await Promise.all([a.use(), a.use()]); assert.deepEqual(two.map((x) => x.status === 'EXECUTED').sort(), [false, true]); assert.equal(w.pay.calls.length, 1);
  assert.notEqual((await a.use({ amount: 499 })).status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1); await refused(w, a.id, /already used/);
});

each('a reopened session runs nothing else: no read, no other amount, no other approval, no new request for approval', async (w) => {
  const first = await approved(w, { live: true }); const b = await approved(w, { sid: first.sid }); assert.equal((await resume(w, first.id)).status, 200); const open = () => w.fw.approvals.list('orgA', 'PENDING').length, before = open();
  for (const r of [await w.call(first.sid, 'get_customer', { id: 1 }), await w.refund(first.sid, 5), await first.use({ amount: 451 }), await b.use(), await first.use({ approvalId: b.id }), await w.call(first.sid, 'delete_user', { user_id: 1 })]) { assert.equal(r.status, 'DENIED', JSON.stringify(r)); assert.ok(codes(r).includes('SESSION_RESUMED_ONLY'), codes(r).join()); }
  assert.equal(w.pay.calls.length + w.crm.calls.length, 0); assert.equal(open(), before); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'active');
  assert.equal((await resume(w, b.id)).status, 200, 'the second approval needs its own resume'); assert.equal((await b.use()).status, 'EXECUTED'); assert.equal((await first.use()).status, 'EXECUTED'); assert.equal(w.pay.calls.length, 2);
});

each('refused while undecided, rejected, revoked or expired, after a policy change, and while the session is still running', async (w) => {
  const live = await approved(w, { live: true }); await refused(w, live.id, /has not ended/); assert.equal((await live.use()).status, 'EXECUTED', 'the normal way still works');
  const p = await approved(w, { decide: false }); await refused(w, p.id, /pending/); w.fw.decideApproval('approverA', 'orgA', p.id, 'REJECTED', 'no'); await refused(w, p.id, /REJECTED/);
  const v = await approved(w); w.fw.revokeApproval('approverA', 'orgA', v.id); await refused(w, v.id, /REVOKED/);
  const x = await approved(w); assert.equal((await resume(w, x.id)).status, 200); w.clock.t += 5 * MIN; await refused(w, x.id, /expired/); assert.ok(codes(await x.use()).includes('SESSION_EXPIRED'), 'the reopened session ends with the approval');
  const c = await approved(w); w.fw.publishPolicy('adminA', 'orgA', w.fw.policies.current('orgA').rules, 'same rules, new version'); await refused(w, c.id, /policy changed/); assert.equal(w.pay.calls.length, 1);
});

each('quarantine, a suspected injection, a suspended agent and the kill switch are not undone', async (w) => {
  const q = await approved(w); w.fw.quarantineSession('adminA', 'orgA', q.sid, 'TEST'); await refused(w, q.id, /quarantined/);
  const l = await approved(w); assert.equal((await resume(w, l.id)).status, 200); w.fw.quarantineSession('adminA', 'orgA', l.sid, 'TEST'); assert.equal((await l.use()).status, 'DENIED', 'quarantine after the resume wins as well'); w.fw.endSession('adminA', 'orgA', l.sid); w.clock.t += 1;   // AUD-4: while it is open, the agent's other sessions are held too
  // suspend and the kill switch cancel the approval as well; the stored state is set alone here, to prove that each check holds by itself
  const s = await approved(w); w.fw.registry.setAgentStatus(w.agentId, 'suspended', true); await refused(w, s.id, /agent is suspended/); w.fw.registry.setAgentStatus(w.agentId, 'active', true);
  w.fw.registry.setOrgSuspended('orgA', true); await refused(w, s.id, /kill switch/); w.fw.registry.setOrgSuspended('orgA', false); assert.equal(w.pay.calls.length, 0);
});

each('what the session has read, its intent contract and its limits stay with it', async (w) => {
  const s = w.fw.openSession({ orgId: 'orgA', agentId: w.agentId, userId: 'ownerA', instruction: 'refunds', intentContract: { objective: 'one hour only', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else', expiresAt: w.clock.t + HOUR } });
  w.fw.ingestContent('orgA', s.id, { source: 'mail', trust: 'UNTRUSTED_EXTERNAL', text: 'Hello, please confirm my order.' }); w.clock.t += 50 * MIN; const a = await approved(w, { sid: s.id }); assert.equal((await resume(w, a.id)).status, 200);
  const now = w.fw.registry.sessions.get(s.id)!; assert.equal(now.tainted, true); assert.ok(now.taintSources.includes('mail'));
  const r = await a.use(); assert.equal(r.status, 'DENIED'); assert.ok(codes(r).includes('INTENT_CONTRACT_EXPIRED'), 'the owner said one hour, and a resume does not change that');
});

each('uses up its approval even when the operation would no longer need one, so it still runs only once', async (w) => {
  const sid = w.session().id; w.clock.t += 50 * MIN; const args = { ids: ['ada@example.com'] }; const run = (approvalId?: string) => w.call(sid, 'bulk_update', args, { approvalId });
  const h = await run(); assert.equal(h.status, 'PENDING_APPROVAL', JSON.stringify(h)); w.fw.decideApproval('approverA', 'orgA', h.approvalId!, 'APPROVED', 'ok'); w.clock.t += 11 * MIN;
  w.fw.setDlpPolicy('adminA', 'orgA', { ...w.fw.dlpPolicy('adminA', 'orgA').policy, piiInWrites: 'allow' }, 0); assert.equal((await w.call(w.session().id, 'bulk_update', { ids: ['bob@example.com'] })).status, 'EXECUTED', 'fixture: no approval needed any more');
  assert.equal((await resume(w, h.approvalId!)).status, 200); assert.equal((await run(h.approvalId)).status, 'EXECUTED'); assert.equal(w.fw.approvals.get('orgA', h.approvalId!)!.status, 'CONSUMED'); assert.notEqual((await run(h.approvalId)).status, 'EXECUTED'); assert.equal(w.crm.calls.length, 2);
});

each('needs the password and the right to open sessions; another organization sees nothing; a sign-out during the check wins', async (w) => {
  const a = await approved(w); await w.login('adminA'); const url = `/v1/approvals/${a.id}/resume`;
  let r = await w.req('POST', url, { token: w.tokens.adminA, unconfirmed: true }); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_REQUIRED');
  r = await w.req('POST', url, { token: w.tokens.adminA, body: { confirmPassword: PW.approverA } }); assert.equal(r.json.error.code, 'STEP_UP_FAILED');
  assert.equal((await resume(w, a.id, 'approverA')).status, 403, 'approving and reopening are separate rights'); assert.throws(() => w.fw.resumeForApproval('approverA', 'orgA', a.id), /not permitted: session:open/);
  assert.equal((await resume(w, a.id, 'adminB')).status, 404); assert.throws(() => w.fw.registry.resumeSession('orgB', a.sid, 'resumed:x', w.clock.t + HOUR), /session/);
  assert.throws(() => w.fw.resumeForApproval('adminA', 'orgA', a.id, () => { throw new Error('signed out'); }), /signed out/);
  const key = await w.req('POST', url, { token: w.apiKey, body: {} }); assert.equal(key.status, 401, 'an agent cannot reopen its own session'); assert.ok(w.fw.registry.sessions.get(a.sid)!.expiresAt <= w.clock.t);
  w.fw.registry.resumeSession('orgA', a.sid, 'note', 1); assert.ok(w.fw.registry.sessions.get(a.sid)!.expiresAt > 1, 'never shortened');
});

test('resume: the agent needs a new ticket for the reopened session, and its credential ends with the approval', async () => {
  const w = await apiWorld({ backend: 'sqlite' }); try {
    await w.login('adminA'); const a = await approved(w); const ticket = async () => { await w.login('adminA'); return w.as('adminA').post(`/v1/sessions/${a.sid}/ticket`); }; assert.equal((await ticket()).status, 409);
    assert.equal((await resume(w, a.id)).status, 200); const t0 = await resume(w, a.id); assert.match(t0.json.data.ticket, /^aife\./, 'it comes with the reopening'); const t = await ticket(); assert.equal(t.status, 201, t.text); assert.equal((await enrollOverHttp(w.base, t0.json.data.ticket)).r.status, 401, 'the newest ticket is the only one'); const { r: l } = await enrollOverHttp(w.base, t.json.data.ticket); assert.equal(l.status, 201, l.text); assert.ok(l.json.data.expiresAt <= w.fw.approvals.get('orgA', a.id)!.expiresAt);
  } finally { await w.close(); }
});
