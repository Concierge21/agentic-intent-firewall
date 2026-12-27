// The check "the notice carries no arguments" (test/support/notice-exposure.ts): it finds real leaks, and digits that random ids contain by chance are no leak.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { WebhookNotifier } from '../../src/notifier.ts';
import { noticeExposures, type Notice } from '../support/notice-exposure.ts';
import { world } from '../helpers.ts';
const secret = 'webhook-secret-0123456789', VALUES = [450, 450.75, 104711, 'customer_id'], hex = (s: string) => Buffer.from(s).toString('hex'), b64 = (s: string) => Buffer.from(s).toString('base64');
const sign = (b: any): Notice => { const body = JSON.stringify(b); return { body, headers: { 'x-aif-signature': `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`, 'x-aif-delivery-attempt': '1' } }; };
/** A real notice of the real engine and notifier. */
async function real() {
  let sent: Notice | undefined; const notifier = new WebhookNotifier({ url: 'https://hook.example/x', secret, orgId: 'orgA', fetchImpl: (async (_u: unknown, o: any) => { sent = { body: o.body, headers: o.headers }; return new Response('', { status: 200 }); }) as any });
  const w = world({ fw: { notifier } }); const r = await w.call(w.session().id, 'issue_refund', { customer_id: 104711, amount: 450.75 }, { idempotencyKey: 'n1' });
  assert.equal(r.status, 'PENDING_APPROVAL'); return { sent: sent!, known: { approvalId: r.approvalId!, noticeId: (w.fw.audit.query('orgA', { type: 'approval.requested' }).at(-1)!.data as any).notice.id as string, secret } };
}

test('no false alarm: the digits inside the approval id, the notice id and the signature, at every place', async () => {
  const { sent, known } = await real(); assert.deepEqual(noticeExposures(sent, known, VALUES), []); let n = 0;
  for (const digits of ['450', '45075', '104711']) for (const [k, prefix, size, name] of [['workflow', 'apr_', 16, 'approvalId'], ['id', 'ntf_', 32, 'noticeId']] as const) for (let at = 0; at + digits.length <= size; at++) {
    const r = '9f3ac5e08b72d614'.repeat(2).slice(0, size), id = prefix + r.slice(0, at) + digits + r.slice(at + digits.length), b = { ...JSON.parse(sent.body), [k]: id }; assert.ok(JSON.stringify(b).includes(digits), 'the old search would have stopped here');
    assert.deepEqual(noticeExposures(sign(b), { ...known, [name]: id }, VALUES), [], id); n++; }
  assert.equal(n, 14 + 30 + 12 + 28 + 11 + 27); /* the key changes and not the notice: a time can contain 450 itself */ let k = 0, hit: Notice, key: string; do { key = `${secret}-${k++}`; hit = { body: sent.body, headers: { ...sent.headers, 'x-aif-signature': `sha256=${createHmac('sha256', key).update(sent.body).digest('hex')}` } }; } while (!String(hit.headers['x-aif-signature']).includes('450')); assert.deepEqual(noticeExposures(hit, { ...known, secret: key }, VALUES), [], 'the signature is not searched, it is checked');
});
test('a real leak is found when a reason stands in the notice again', async () => {
  for (const text of ['amount 450.75 exceeds the ceiling', 'refund of $450', "resource '104711' is outside the contract", 'field customer_id', 'Customer-ID missing']) { const { sent, known } = await real(); assert.deepEqual(noticeExposures(sign({ ...JSON.parse(sent.body), reasons: [text] }), known, VALUES), ['reasons', 'reasons.0'], text); }
});
test('a real leak is found in every field and field name, at any depth; a new field always asks for a look', async () => {
  const { sent, known } = await real(), b = JSON.parse(sent.body), at = (x: any) => noticeExposures(sign(x), known, VALUES);
  for (const k of Object.keys(b)) for (const v of ['104711', 'x 450.75 y', 104711, 450, { a: [{ b: '104711' }] }, ['ok', ['450.75']], { customer_id: 1 }]) assert.notDeepEqual(at({ ...b, [k]: v }), [], `${k} ${JSON.stringify(v)}`);
  assert.deepEqual(at({ ...b, args: {} }), ['args']); assert.deepEqual(at({ ...b, 104711: 1 }).join().includes('104711'), false, 'the report does not repeat the value'); assert.notDeepEqual(at({ ...b, reasons: [{ 'KD-104711': true }] }), []);
});
test('an id is only itself, in its own field', async () => {
  const { sent, known } = await real(), b = JSON.parse(sent.body), other = 'apr_104711abcdef0123', at = (x: any, k = known) => noticeExposures(sign(x), k, VALUES);
  assert.deepEqual(at({ ...b, workflow: other }), ['workflow'], 'another id'); assert.deepEqual(at({ ...b, workflow: 'apr_9f3ac5e08b72d614' }), ['workflow'], 'also without the digits'); assert.deepEqual(at({ ...b, id: 'ntf_104711abcdef0123104711abcdef0123' }), ['id']);
  assert.deepEqual(at({ ...b, workflow: other, details: 'see ' + other }, { ...known, approvalId: other }), ['details'], 'the same id elsewhere is searched'); assert.throws(() => at(b, { ...known, approvalId: '104711' }), /not one of AIF/);
  assert.deepEqual(noticeExposures({ ...sent, headers: { ...sent.headers, 'x-aif-signature': 'sha256=104711' } }, known, VALUES), ['x-aif-signature']); assert.deepEqual(noticeExposures({ ...sent, headers: { ...sent.headers, 'x-aif-about': 'customer 104711' } }, known, VALUES), ['x-aif-about']);
});
test('another way of writing it, or pieces in neighbouring fields, hides nothing; ordinary reasons are no alarm', async () => {
  const { sent, known } = await real(), b = JSON.parse(sent.body), at = (...details: unknown[]) => noticeExposures(sign({ ...b, details }), known, VALUES), wide = (s: string) => s.replace(/\d/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0));
  const arabic = (s: string) => s.replace(/\d/g, (c) => String.fromCharCode(0x660 + Number(c)));
  for (const v of ['104711', '450.75']) for (const x of [v, [...v].join(' '), [...v].join('-'), v.replace('7', '\u200b7'), v.replace('.', ','), wide(v), arabic(v), [...v].reverse().join(''), b64('about ' + v + ' now'), b64(b64('about ' + v + ' now')), hex(' ' + v + ' '), hex(' ' + v + ' ').toUpperCase(), [...v].map((c) => '%' + hex(c)).join(''), [...v].map((c) => `&#${c.charCodeAt(0)};`).join(''), [...v].map((c) => '\\u00' + hex(c)).join(''), JSON.stringify({ a: { b: v } })])
    for (const y of [x, `before ${x} after`]) for (const nest of [[y], [{ a: [{ b: y }] }], [{ [y]: 1 }]]) assert.notDeepEqual(at(...nest), [], JSON.stringify(nest));
  for (const x of ['CUSTOMER_ID', 'customer id', 'customerId', b64('the customer_id is')]) assert.notDeepEqual(at(x), [], x);
  assert.notDeepEqual(at('customer 104', '711'), []); assert.notDeepEqual(at({ a: '104' }, { b: 711 }), []);
  for (const x of ["Policy 'refund-approval': refunds above $100 require human approval", 'Risk HIGH (score 4) maps to REQUIRE_APPROVAL', 'customer 104712', 'amount 45.17', b64('about 104712')]) assert.deepEqual(at(x), [], x);
});
test('a notice that cannot be read, or nothing to look for, is an error and not "nothing found"', async () => {
  const { sent, known } = await real(); for (const v of [[], [7], ['ab']]) assert.throws(() => noticeExposures(sent, known, v), /three characters/); for (const body of ['', '[1]', '{"type":"104711","type":"x"}']) assert.throws(() => noticeExposures({ ...sent, body }, known, VALUES));
});
