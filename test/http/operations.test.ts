/** One intention, one effect over the HTTP API: the declaration, the warning, what the agent is told and what the approver sees. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { apiWorld } from './harness.ts';

test('a payment tool is registered with or without its identity; without it the answer warns; a mistake is refused', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    await w.login('adminA'); const admin = w.as('adminA'); const tool = { name: 'pay_invoice', kind: 'financial', adapter: 'pay', params: { invoice: 'string', amount: 'number' }, amountField: 'amount' };
    const plain = await admin.post('/v1/tools', tool); assert.equal(plain.status, 201, plain.text); assert.match(JSON.stringify(plain.json), /pay_invoice.*does not say what makes two operations the same/);
    const said = await admin.post('/v1/tools', { ...tool, operation: { identity: ['invoice'], remember: 'always' } }); assert.equal(said.status, 201, said.text); assert.ok(!/warnings/.test(said.text)); assert.deepEqual(w.fw.registry.tool('orgA', 'pay_invoice')!.operation, { identity: ['invoice'], remember: 'always' });
    for (const operation of [{ identity: ['nope'] }, { identity: [] }, { identity: ['invoice'], scope: 'everyone' }]) assert.equal((await admin.post('/v1/tools', { ...tool, operation })).status, 400, JSON.stringify(operation));
    assert.equal((await admin.post('/v1/tools', tool)).status, 409, 'taking the declaration away needs a second administrator');
  } finally { await w.close(); }
});
test('the agent hears that it is a repeat; the approver sees which one', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    const s = w.session().id; await w.refund(s, 40, 'k1'); const r = await w.refund(s, 40, 'k2'); assert.equal(r.status, 'PENDING_APPROVAL'); const first = w.fw.executions.list('orgA')[0].id; assert.ok(!JSON.stringify(r).includes(first));
    await w.login('approverA'); const a = await w.as('approverA').get('/v1/approvals?status=PENDING'); assert.equal(a.status, 200); assert.match(a.text, new RegExp(`EARLIER ONE: execution ${first}`)); assert.match(a.text, /it happens AGAIN/);
  } finally { await w.close(); }
});
