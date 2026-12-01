/**
 * Session 3, Priority 6: the two Session 2 "equivalent" mutation survivors (B01 token replay, B03 spend limit) are each
 * guarded by TWO layers. These tests are run by scripts/s3/layer-isolation.sh with layer 1 disabled, layer 2 disabled and
 * both disabled, to show what each layer stops ON ITS OWN. Run normally, they test the composed defence.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { world } from '../helpers.ts';

const refundArgs = (amount: number) => ({ customer_id: 7, amount });
test('L-TOKEN-SEQ: a token executed once is refused when presented again later', async () => {
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: refundArgs(5), idempotencyKey: 'seq', requestId: 'rq-seq-0001' });
  assert.equal((await w.fw.execute(a.execToken!, refundArgs(5))).status, 'EXECUTED');
  const again = await w.fw.execute(a.execToken!, refundArgs(5));
  assert.notEqual(again.status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1);
});
test('L-TOKEN-CONC: the same token executed concurrently reaches the provider exactly once', async () => {
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: refundArgs(5), idempotencyKey: 'conc', requestId: 'rq-conc-0001' });
  const rs = await Promise.all([w.fw.execute(a.execToken!, refundArgs(5)), w.fw.execute(a.execToken!, refundArgs(5)), w.fw.execute(a.execToken!, refundArgs(5))]);
  assert.equal(rs.filter((r) => r.status === 'EXECUTED').length, 1); assert.equal(w.pay.calls.length, 1);
});
test('L-SPEND-SEQ: a refund that would exceed the daily limit after earlier spending is refused', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  assert.equal((await w.refund(s.id, 60)).status, 'EXECUTED');
  const r = await w.refund(s.id, 60);
  assert.notEqual(r.status, 'EXECUTED'); assert.equal(w.pay.calls.reduce((n, c) => n + Number(c.args.amount), 0), 60);
});
test('L-SPEND-CONC: concurrent refunds that each fit but together exceed the limit: at most the limit is paid', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  const auths = await Promise.all([1, 2, 3].map((i) => w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7 + i, amount: 60 }, idempotencyKey: `c${i}`, requestId: `rq-spend-conc-${i}` })));
  await Promise.all(auths.filter((a) => a.execToken).map((a, i) => w.fw.execute(a.execToken!, { customer_id: 8 + i, amount: 60 })));
  assert.ok(w.pay.calls.reduce((n, c) => n + Number(c.args.amount), 0) <= 100, 'never more than the daily limit');
});
