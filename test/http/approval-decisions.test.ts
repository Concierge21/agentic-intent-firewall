/**
 * Batch 7.4: human approval decisions through POST /v1/approvals/:approvalId/decision (the EXISTING route), including the
 * Batch 7.4 decision binding (expectedBindingHash), the audit of refused attempts and the approvalId audit filter.
 * Memory and SQLite. Synthetic orgs, users and simulated adapters only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PW, WEAK, apiWorld } from './harness.ts';
import type { AW } from './harness.ts';

const DEC = (id: string) => `/v1/approvals/${id}/decision`;
async function held(w: AW, amount = 450, key = 'k-' + amount, sid = w.session().id) {
  const r = await w.refund(sid, amount, key); assert.equal(r.status, 'PENDING_APPROVAL', JSON.stringify(r)); return r.approvalId!;
}
const rec = (w: AW, id: string) => w.fw.approvals.get('orgA', id)!;
const audits = (w: AW, type: string, org = 'orgA') => w.fw.audit.query(org, { type });
// C11: an approval carries the approver's own password; the refusals without it are tested in approval-step-up.test.ts
const post = (w: AW, user: string, id: string, body: any) => w.req('POST', DEC(id), { token: w.tokens[user], body: body.decision === 'APPROVED' ? { password: PW[user], ...body } : body });

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] a bound decision succeeds exactly once, is signed, audited with decider / decision / time / reason, and the response carries no secret`, async () => {
    const w = await apiWorld({ backend });
    try {
      const id = await held(w); await w.login('approverA');
      const view = (await w.as('approverA').get(`/v1/approvals/${id}`)).json.data;
      const r = await post(w, 'approverA', id, { decision: 'APPROVED', reason: 'verified with the customer', expectedBindingHash: view.bindingHash });
      assert.equal(r.status, 200, JSON.stringify(r.json));
      assert.equal(r.json.data.status, 'APPROVED'); assert.equal(r.json.data.decidedBy, 'approverA'); assert.equal(r.json.data.decidedAt, w.clock.t);
      assert.ok(!('sig' in r.json.data) && !('dedupeKey' in r.json.data) && !r.text.includes(rec(w, id).sig!), 'signature and dedupe key never leave the engine');
      const a = audits(w, 'approval.decided'); assert.equal(a.length, 1);
      assert.deepEqual({ by: a[0].data.by, approvalId: a[0].data.approvalId, decision: a[0].data.decision, reason: a[0].data.reason, tool: a[0].data.tool }, { by: 'approverA', approvalId: id, decision: 'APPROVED', reason: 'verified with the customer', tool: 'issue_refund' });
      assert.equal(a[0].ts, w.clock.t); assert.ok(a[0].data.argsHash);
      // replay of the identical request: refused, nothing changes, no second decision entry
      const again = await post(w, 'approverA', id, { decision: 'APPROVED', reason: 'verified with the customer', expectedBindingHash: view.bindingHash });
      assert.equal(again.status, 409); assert.match(again.json.error.message, /APPROVED/);
      assert.equal(audits(w, 'approval.decided').length, 1); assert.equal(rec(w, id).status, 'APPROVED');
      assert.equal(audits(w, 'approval.decision_refused').at(-1)!.data.code, 'INVALID_STATE');
      assert.equal(w.fw.audit.verify('orgA').ok, true, 'the audit chain verifies');
    } finally { await w.close(); }
  });

  test(`[${backend}] binding: a wrong, foreign or malformed expectedBindingHash, or a modified approval id, decides nothing`, async () => {
    const w = await apiWorld({ backend });
    try {
      const a = await held(w, 450, 'a'); const b = await held(w, 640, 'b'); await w.login('approverA');
      const ha = rec(w, a).bindingHash, hb = rec(w, b).bindingHash;
      // the id was modified (b) but the hash is of the reviewed record (a): refused
      let r = await post(w, 'approverA', b, { decision: 'APPROVED', expectedBindingHash: ha });
      assert.equal(r.status, 409); assert.equal(r.json.error.code, 'APPROVAL_MISMATCH');
      r = await post(w, 'approverA', a, { decision: 'REJECTED', expectedBindingHash: 'f'.repeat(64) });
      assert.equal(r.status, 409); assert.equal(r.json.error.code, 'APPROVAL_MISMATCH');
      for (const bad of ['F'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), '', 42, null])
        assert.equal((await post(w, 'approverA', a, { decision: 'APPROVED', expectedBindingHash: bad })).status, 400, String(bad));
      assert.equal(rec(w, a).status, 'PENDING'); assert.equal(rec(w, b).status, 'PENDING');
      assert.equal(audits(w, 'approval.decided').length, 0);
      const refused = audits(w, 'approval.decision_refused').filter((e) => e.data.code === 'APPROVAL_MISMATCH');
      assert.equal(refused.length, 2); assert.deepEqual(refused.map((e) => e.data.approvalId), [b, a]);
      // the correct pairing works
      assert.equal((await post(w, 'approverA', b, { decision: 'REJECTED', reason: 'no', expectedBindingHash: hb })).status, 200);
      assert.equal(rec(w, b).status, 'REJECTED');
    } finally { await w.close(); }
  });

  test(`[${backend}] authentication, RBAC, expired session, cross-tenant: refused before anything changes`, async () => {
    const w = await apiWorld({ backend });
    try {
      const id = await held(w); const h = rec(w, id).bindingHash; const body = { decision: 'APPROVED', expectedBindingHash: h };
      assert.equal((await w.req('POST', DEC(id), { body })).status, 401, 'no credential');
      assert.equal((await w.req('POST', DEC(id), { token: w.apiKey, body })).status, 401, 'agent key');
      assert.equal((await w.req('POST', DEC(id), { token: 'aift.tok_' + '0'.repeat(18) + '.' + 'A'.repeat(43), body })).status, 401, 'forged token');
      for (const u of ['auditorA', 'analystA', 'engineerA']) {
        await w.login(u); const r = await post(w, u, id, body); assert.equal(r.status, 403, u); assert.equal(r.json.error.code, 'FORBIDDEN');
      }
      assert.ok(audits(w, 'admin.denied').filter((e) => e.data.permission === 'approval:decide').length >= 3, 'RBAC denials audited');
      // another tenant: 404 exactly like a non-existent id; nothing of org A returned; org A unchanged
      await w.login('adminB');
      const x = await post(w, 'adminB', id, body); const y = await post(w, 'adminB', 'apr_' + '0'.repeat(16), body);
      assert.equal(x.status, 404); assert.equal(y.status, 404); assert.equal(x.json.error.message, y.json.error.message);
      assert.ok(!x.text.includes('issue_refund') && !x.text.includes(h));
      // expired admin session (idle timeout follows the engine clock)
      await w.login('approverA'); w.clock.t += 31 * 60_000;
      assert.equal((await post(w, 'approverA', id, body)).status, 401, 'idle-expired session');
      assert.equal(rec(w, id).status, 'PENDING', 'nothing changed'); assert.equal(audits(w, 'approval.decided').length, 0);
    } finally { await w.close(); }
  });

  test(`[${backend}] separation of duties: the user who opened the session cannot decide; the attempt is audited`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s = w.fw.openSession({ orgId: 'orgA', agentId: w.agentId, userId: 'adminA', instruction: 'refunds (opened by an admin)', intentContract: { objective: 'refunds', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } } as any);
      const id = await held(w, 450, 'sod', s.id); await w.login('adminA');
      const r = await post(w, 'adminA', id, { decision: 'APPROVED', expectedBindingHash: rec(w, id).bindingHash });
      assert.equal(r.status, 403); assert.equal(r.json.error.code, 'SEPARATION_OF_DUTIES');
      assert.equal(rec(w, id).status, 'PENDING');
      const e = audits(w, 'approval.decision_refused').at(-1)!; assert.deepEqual([e.data.by, e.data.approvalId, e.data.code, e.data.bound], ['adminA', id, 'SEPARATION_OF_DUTIES', true]);
      // another administrator may decide it
      await w.login('approverA'); assert.equal((await post(w, 'approverA', id, { decision: 'APPROVED', expectedBindingHash: rec(w, id).bindingHash })).status, 200);
    } finally { await w.close(); }
  });

  test(`[${backend}] expired, revoked, rejected and consumed approvals cannot be decided; approve -> one execution -> CONSUMED`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('approverA');
      const exp = await held(w, 450, 'exp'); w.clock.t += 16 * 60_000; await w.login('approverA');
      let r = await post(w, 'approverA', exp, { decision: 'APPROVED', expectedBindingHash: rec(w, exp).bindingHash }); assert.equal(r.status, 409); assert.match(r.json.error.message, /expired/);
      const rev = await held(w, 451, 'rev'); assert.equal((await w.as('approverA').post(`/v1/approvals/${rev}/revoke`, {})).status, 200);
      r = await post(w, 'approverA', rev, { decision: 'APPROVED', expectedBindingHash: rec(w, rev).bindingHash }); assert.equal(r.status, 409); assert.match(r.json.error.message, /REVOKED/);
      const rej = await held(w, 452, 'rej'); assert.equal((await post(w, 'approverA', rej, { decision: 'REJECTED', expectedBindingHash: rec(w, rej).bindingHash })).status, 200);
      r = await post(w, 'approverA', rej, { decision: 'APPROVED', expectedBindingHash: rec(w, rej).bindingHash }); assert.equal(r.status, 409);
      // approve, execute once, consumed; a second use and a later decision are refused
      const sid = w.session().id; const ok = await w.refund(sid, 777, 'use'); const id = ok.approvalId!;
      assert.equal((await post(w, 'approverA', id, { decision: 'APPROVED', expectedBindingHash: rec(w, id).bindingHash })).status, 200);
      const run1 = await w.refund(sid, 777, 'use', { approvalId: id }); assert.equal(run1.status, 'EXECUTED', JSON.stringify(run1));
      assert.equal(rec(w, id).status, 'CONSUMED');
      const run2 = await w.refund(sid, 777, 'use-2', { approvalId: id }); assert.notEqual(run2.status, 'EXECUTED', 'single use');
      r = await post(w, 'approverA', id, { decision: 'REJECTED', expectedBindingHash: rec(w, id).bindingHash }); assert.equal(r.status, 409); assert.match(r.json.error.message, /CONSUMED/);
      assert.equal(audits(w, 'execution').filter((e) => e.data.approvalId === id && e.data.executionState === 'SUCCEEDED').length, 1, 'executed exactly once');
      assert.deepEqual(audits(w, 'approval.decision_refused').map((e) => e.data.code), ['INVALID_STATE', 'INVALID_STATE', 'INVALID_STATE', 'INVALID_STATE']);
      assert.equal(w.fw.audit.verify('orgA').ok, true);
    } finally { await w.close(); }
  });

  test(`[${backend}] concurrent decisions (24 mixed approve / reject from two approvers, same and different hashes): exactly one is recorded`, async () => {
    const w = await apiWorld({ backend, auth: { throttle: { perAccount: 100 } }, hasher: { ...WEAK, maxQueue: 64 } });     // 16 simultaneous password checks: this test is about the decision, not the login limits
    try {
      const id = await held(w); const h = rec(w, id).bindingHash; await w.login('approverA'); await w.login('approver2A');
      const rs = await Promise.all(Array.from({ length: 24 }, (_, i) => post(w, i % 2 ? 'approverA' : 'approver2A', id, { decision: i % 3 ? 'APPROVED' : 'REJECTED', reason: `race ${i}`, expectedBindingHash: h })));
      const ok = rs.filter((r) => r.status === 200);
      assert.equal(ok.length, 1, rs.map((r) => r.status).join(','));
      assert.ok(rs.filter((r) => r.status !== 200).every((r) => r.status === 409));
      assert.equal(rec(w, id).status, ok[0].json.data.status); assert.equal(rec(w, id).decidedBy, ok[0].json.data.decidedBy);
      assert.equal(audits(w, 'approval.decided').length, 1); assert.equal(audits(w, 'approval.decision_refused').length, 23);
      assert.equal(w.fw.audit.verify('orgA').ok, true);
    } finally { await w.close(); }
  });

  test(`[${backend}] malformed and oversized bodies are refused before any decision`, async () => {
    const w = await apiWorld({ backend });
    try {
      const id = await held(w); const h = rec(w, id).bindingHash; await w.login('approverA');
      for (const body of [{}, { decision: 'MAYBE', expectedBindingHash: h }, { decision: 'approved', expectedBindingHash: h }, { decision: 'APPROVED', expectedBindingHash: h, extra: 1 },
        { decision: 'APPROVED', reason: 'x'.repeat(1001), expectedBindingHash: h }, { decision: ['APPROVED'] }, { decision: 'APPROVED', reason: 5 }])
        assert.equal((await post(w, 'approverA', id, body)).status, 400, JSON.stringify(body).slice(0, 60));
      assert.equal((await w.req('POST', DEC(id), { token: w.tokens.approverA, rawBody: '{"decision":"APPROVED",', headers: { 'content-type': 'application/json' } })).status, 400, 'invalid JSON');
      assert.equal((await w.req('POST', DEC(id), { token: w.tokens.approverA, rawBody: '"APPROVED"', headers: { 'content-type': 'application/json' } })).status, 400, 'not an object');
      const big = await w.req('POST', DEC(id), { token: w.tokens.approverA, rawBody: JSON.stringify({ decision: 'APPROVED', reason: 'x'.repeat(2_000_000) }), headers: { 'content-type': 'application/json' } });
      assert.ok(big.status === 413 || big.status === 400, String(big.status));
      assert.equal((await post(w, 'approverA', 'apr_' + 'Z'.repeat(16), { decision: 'APPROVED' })).status, 400, 'malformed id');
      assert.equal(rec(w, id).status, 'PENDING'); assert.equal(audits(w, 'approval.decided').length, 0);
    } finally { await w.close(); }
  });

  test(`[${backend}] fail closed: a store failure during the decision returns an error and leaves the approval undecided`, async () => {
    const w = await apiWorld({ backend });
    try {
      const id = await held(w); await w.login('approverA');
      const orig = w.fw.approvals.decide.bind(w.fw.approvals);
      (w.fw.approvals as any).decide = () => { throw new Error('disk I/O error (simulated)'); };
      const r = await post(w, 'approverA', id, { decision: 'APPROVED', expectedBindingHash: rec(w, id).bindingHash });
      assert.ok(r.status >= 500, String(r.status)); assert.ok(!r.text.includes('disk I/O'), 'internal detail not exposed');
      (w.fw.approvals as any).decide = orig;
      assert.equal(rec(w, id).status, 'PENDING'); assert.equal(audits(w, 'approval.decided').length, 0);
      assert.equal(audits(w, 'approval.decision_refused').length, 0, 'an infrastructure failure is not recorded as a policy refusal');
    } finally { await w.close(); }
  });

  test(`[${backend}] audit references: GET /v1/monitor/audit?approvalId= returns exactly the entries naming that approval, tenant-isolated`, async () => {
    const w = await apiWorld({ backend });
    try {
      const sid = w.session().id; const r1 = await w.refund(sid, 777, 'ref'); const id = r1.approvalId!; await held(w, 640, 'other');
      await w.login('approverA'); await post(w, 'approverA', id, { decision: 'APPROVED', reason: 'ok', expectedBindingHash: rec(w, id).bindingHash });
      await w.refund(sid, 777, 'ref', { approvalId: id });
      await w.login('auditorA');
      const got = (await w.as('auditorA').get(`/v1/monitor/audit?approvalId=${id}`)).json.data;
      const want = w.fw.audit.query('orgA').filter((e) => (e.data as any)?.approvalId === id).map((e) => e.seq).reverse();
      assert.deepEqual(got.items.map((e: any) => e.seq), want); assert.equal(got.total, want.length);
      assert.deepEqual(new Set(got.items.map((e: any) => e.type)), new Set(['decision', 'approval.requested', 'approval.decided', 'execution']));
      await w.login('adminB'); assert.equal((await w.as('adminB').get(`/v1/monitor/audit?approvalId=${id}`)).json.data.total, 0, 'other tenant sees none');
      assert.equal((await w.as('auditorA').get('/v1/monitor/audit?approvalId=nope')).status, 400);
    } finally { await w.close(); }
  });
}
