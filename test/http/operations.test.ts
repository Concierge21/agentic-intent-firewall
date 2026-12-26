/** One intention, one effect over the HTTP API: the declaration, the warning, what the agent is told and what the approver sees. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LATER, proof } from '../helpers.ts';
import { apiWorld } from './harness.ts';

const W = async (run: (w: any) => Promise<void>) => { const w = await apiWorld({ backend: 'sqlite' }); try { await run(w); } finally { await w.close(); } };
test('a payment tool without an identity contract is not registered, and the answer says what is missing; one that looks like a payment is not let through quietly', () => W(async (w) => {
  await w.login('adminA'); const admin = w.as('adminA'); const tool = { name: 'pay_invoice', kind: 'financial', adapter: 'pay', params: { invoice: 'string', amount: 'number' }, amountField: 'amount' }, operation = { identity: ['invoice'], reference: ['invoice'], currency: 'EUR' };
  const plain = await admin.post('/v1/tools', tool); assert.equal(plain.status, 400, plain.text); assert.match(plain.text, /'pay_invoice' is a payment tool, but it does not say what identifies a payment/); assert.equal(w.fw.registry.tool('orgA', 'pay_invoice'), undefined);
  const said = await admin.post('/v1/tools', { ...tool, operation }); assert.equal(said.status, 201, said.text); assert.ok(!/warnings/.test(said.text)); assert.deepEqual(w.fw.registry.tool('orgA', 'pay_invoice')!.operation, operation);
  for (const o of [{ identity: ['nope'] }, { identity: [] }, { ...operation, scope: 'agent' }, { ...operation, remember: 7 }, { ...operation, reference: undefined }, { ...operation, reference: 'none', identity: ['amount'] }]) assert.equal((await admin.post('/v1/tools', { ...tool, operation: o })).status, 400, JSON.stringify(o));
  assert.equal((await admin.post('/v1/tools', { ...tool, operation: { ...operation, currency: 'USD' } })).status, 409, 'changing it needs a second administrator'); assert.match((await admin.post('/v1/tools', { ...tool, name: 'send_payout', kind: 'write' })).text, /CLASSIFICATION_TOO_LOW/, 'not by calling it something else'); assert.match((await admin.post('/v1/tools', { ...tool, name: 'remit_now', kind: 'write' })).text, /looks like a payment/);
}));
test('the agent hears that it is a repeat; the approver sees which one, its identity and its evidence', () => W(async (w) => {
  const s = w.session().id; await w.refund(s, 40, 'k1'); const r = await w.refund(s, 40, 'k2'); assert.equal(r.status, 'PENDING_APPROVAL'); const first = w.fw.executions.list('orgA')[0].id; assert.ok(!JSON.stringify(r).includes(first));
  await w.login('approverA'); const a = await w.as('approverA').get('/v1/approvals?status=PENDING'); assert.equal(a.status, 200); assert.match(a.text, new RegExp(`EARLIER ONE: CARRIED OUT.*Execution ${first}.*customer_id=7, amount=40`)); assert.match(a.text, /it happens AGAIN/);
}));
test('payments over HTTP: the list, looking again, writing one down, closing a gap; only with evidence, only for those who may settle', () => W(async (w) => {
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async () => { throw new Error('ECONNRESET'); } });
  const s = w.session().id; assert.equal((await w.refund(s, 40, 'k1')).status, 'FAILED_CLOSED'); for (const u of ['adminA', 'auditorA', 'approverA']) await w.login(u); const admin = w.as('adminA');
  const [o] = (await w.as('auditorA').get('/v1/operations?state=UNKNOWN')).json.data; assert.deepEqual([o.state, o.args.customer_id, o.tool], ['UNKNOWN', 7, 'issue_refund']); assert.ok(!('providerKey' in o)); assert.equal((await w.as('approverA').get('/v1/operations')).status, 403); assert.equal((await w.as('auditorA').get('/v1/operations?state=NONSENSE')).status, 400);
  const look = (outcome: string, evidence?: object) => admin.post(`/v1/operations/${o.executionId}/review`, { outcome, note: 'looked again', evidence }); assert.equal((await look('NOT_DONE', proof(w.clock.t))).status, 409, 'an unknown one is settled first');
  w.clock.t += LATER; assert.equal((await admin.post(`/v1/executions/${o.executionId}/resolve`, { outcome: 'FAILED', note: 'not there', evidence: proof(w.clock.t) })).status, 200); assert.equal((await look('NOT_DONE')).status, 400); assert.equal((await look('DONE', proof(w.clock.t))).status, 200); assert.equal((await look('NOT_DONE', proof(w.clock.t))).status, 409, 'what is done stays done');
  const p = { tool: 'issue_refund', args: { customer_id: 9, amount: 12 }, at: w.clock.t - 1, note: 'by hand', evidence: proof(w.clock.t) }; assert.equal((await admin.post('/v1/payments', { ...p, evidence: undefined })).status, 400); assert.equal((await w.as('auditorA').post('/v1/payments', p)).status, 403); assert.equal((await admin.post('/v1/payments', p)).status, 200); assert.equal((await admin.post('/v1/payments', p)).status, 409);
  w.fw.executions.openGap({ id: 'gap_0123456789abcdef', orgId: 'orgA', reason: 'test', knownUntil: 1, foundAt: w.clock.t }); assert.equal((await w.as('auditorA').get('/v1/payments/history-gaps')).json.data[0].id, 'gap_0123456789abcdef'); const close = (evidence?: object) => admin.post('/v1/payments/history-gaps/gap_0123456789abcdef/close', { note: 'compared', evidence }); assert.equal((await close()).status, 400); assert.equal((await close(proof(w.clock.t))).status, 200); assert.equal((await close(proof(w.clock.t))).status, 409);
}));
