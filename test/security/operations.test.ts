/**
 * One intention, one effect (src/operations.ts, docs/platform/IDEMPOTENCY.md). The provider is invented and keeps its OWN record of payments;
 * "paid" is read there, never from AIF's answers. Every case runs on memory and on SQLite.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AdapterRejected, defaultRules } from '../../src/index.ts';
import { DAY, checkOperation, contractProblem, keysOf, loose, loosensOperation, nextTurn, operationStateAfter, operationWarnings, unclearAsked } from '../../src/operations.ts';
import type { Lens, OperationRecord } from '../../src/operations.ts';
import { hashOf } from '../../src/crypto.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import type { ToolSpec } from '../../src/index.ts';
import { LATER, SECRET, TOOLS, proof, world } from '../helpers.ts';
import { UNSEEN } from '../../src/types.ts';
import { tmpDb } from '../sqlite/mp.ts';

type Answer = 'ok' | 'lost' | 'never-arrived' | 'refused' | 'late';          // lost: paid, but the answer never comes back
const SUPPLIER: ToolSpec = { name: 'send_payment', kind: 'financial', adapter: 'pay', params: { supplier: 'string', invoice: 'string', amount: 'number', currency: 'string', note: 'string' }, required: ['supplier', 'invoice', 'amount', 'currency'], amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM', operation: { identity: ['supplier', 'invoice'], reference: ['invoice'], currency: 'currency' } };
/** A second way to pay: other names for the same things. And one that knows no invoice. */
const WIRE: ToolSpec = { name: 'wire_transfer', kind: 'financial', adapter: 'pay', params: { beneficiary: 'string', reference: 'string', total: 'number', ccy: 'string' }, amountField: 'total', outputTrust: 'TRUSTED_SYSTEM', operation: { identity: ['beneficiary', 'reference'], reference: ['reference'], currency: 'ccy' } };
const QUICK: ToolSpec = { name: 'quick_pay', kind: 'financial', adapter: 'pay', params: { to_whom: 'string', amount: 'number' }, amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM', operation: { identity: ['to_whom'], reference: 'none', currency: 'EUR' } };
function setup(kind: 'memory' | 'sqlite', o: { tool?: Partial<ToolSpec>; cls?: 'P2' | 'P4'; fw?: object; adapter?: object } = {}) {
  const w = world({ fw: { ...o.fw, ...(kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {}) } });
  const known = new Map<string, unknown>(), paid: Array<{ args: any; key: string }> = [], keys: string[] = []; const next: Answer[] = []; let late: Array<(v: unknown) => void> = [];
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: o.cls ?? 'P2', validateResult: () => true, ...o.adapter, execute: async (_t: string, args: any, ctx: any) => {
    const how = next.shift() ?? 'ok', key = ctx.stableIdempotencyKey; keys.push(key); if (how === 'refused') throw new AdapterRejected('card closed'); if (how === 'never-arrived') throw new Error('ECONNRESET');
    if (o.cls === 'P4' || !known.has(key)) { paid.push({ args, key }); known.set(key, { ok: true }); }
    if (how === 'lost') throw new Error('ECONNRESET'); if (how === 'late') return new Promise((r) => { late.push(r); }); return known.get(key); } } as any);
  for (const t of [{ ...SUPPLIER, ...o.tool }, WIRE, QUICK]) w.fw.registerTool(w.A.admin, 'orgA', t as ToolSpec);
  w.fw.publishPolicy(w.A.admin, 'orgA', [...defaultRules(), { id: 'other-ways-to-pay', description: 'small ones run automatically', effect: 'ALLOW', priority: 10, conditions: [{ field: 'tool', op: 'in', value: ['wire_transfer', 'quick_pay'] }] }], 'test');
  let n = 0;
  const agent = (name: string, contract: Record<string, unknown> = {}) => {
    const g = w.fw.registerAgent(w.A.admin, 'orgA', { name, grants: { send_payment: { maxAmount: 1000 }, issue_refund: { maxAmount: 1000 }, wire_transfer: { maxAmount: 1000 }, quick_pay: { maxAmount: 1000 }, get_customer: {} } });
    const open = () => w.fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: 'ownerA', instruction: 'pay the bills', intentContract: { objective: 'pay the bills', allowedKinds: ['financial', 'read'], ...contract } }).id; let s = open();
    const ask = (args: object = {}, x: Record<string, unknown> = {}) => { const id = `op-${++n}-${name}`; return w.fw.submit({ apiKey: g.apiKey, sessionId: s, tool: 'send_payment', args: x.tool ? args : { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR', ...args }, requestId: `request-${id}`, idempotencyKey: `key-${id}`, ...x } as any); };
    return { ...g, ask, use: (tool: string, args: object, x: object = {}) => ask(args, { tool, ...x }), refund: (args: object, x: object = {}) => ask(args, { tool: 'issue_refund', ...x }), renew: () => { s = open(); }, session: () => s };
  };
  const approve = (r: any) => w.fw.decideApproval(w.A.approver, 'orgA', r.approvalId, 'APPROVED', 'I mean it');
  const unknown = () => w.fw.executions.list('orgA').find((e: any) => e.state === 'UNKNOWN')!.id;
  const settle = (as: 'SUCCEEDED' | 'FAILED') => { w.clock.t += LATER; const id = unknown(); w.fw.resolveExecution(w.A.admin, 'orgA', id, as, 'looked in the provider dashboard', proof(w.clock.t)); return id; };
  const ops = () => w.fw.listOperations(w.A.admin, 'orgA');
  /** Puts a tool into the storage as an older version left it: without passing today's registration. */
  const older = (t: ToolSpec) => { if (kind === 'sqlite') (w.fw.backend as any).db.run('INSERT OR REPLACE INTO tools (org_id,name,spec) VALUES (?,?,?)', 'orgA', t.name, JSON.stringify(t)); else (w.fw.registry as any).toolsOf.get('orgA').set(t.name, t); };
  /** Long after: the tests' way in (a long-lived key, 30 days at most) must not be what ends the test. */
  const muchLater = () => { w.clock.t += 400 * DAY; (w.fw as any).creds.d.legacyKeys.until = (w.fw as any).legacyUntil = w.clock.t + DAY; };
  return { muchLater, w, fw: w.fw, clock: w.clock, A: w.A, paid, keys, answers: (...a: Answer[]) => { next.push(...a); }, arrive: () => { for (const r of late) r({ ok: true }); late = []; return new Promise((r) => setTimeout(r, 20)); }, agent, approve, unknown, settle, ops, older };
}
const code = (r: any) => (r.reasons.some((x: string) => x.startsWith('REQUEST_REPLAYED')) ? 'REPLAYED' : r.status === 'EXECUTED' ? 'EXECUTED' : `${r.status}:${r.findings[0]?.code ?? r.executionState}`);
/** One test per backend. */
const both = (name: string, opts: Parameters<typeof setup>[1], run: (x: ReturnType<typeof setup>) => Promise<void>) => {
  for (const kind of ['memory', 'sqlite'] as const) test(`${name} [${kind}]`, async () => { const x = setup(kind, opts); try { await run(x); } finally { x.fw.close(); } });
};
const REPEAT = 'PENDING_APPROVAL:REPEAT_OF_COMPLETED', UNRESOLVED = 'DENIED:UNRESOLVED_EXECUTION';

/* ---------------------------------------------------------------- the 14 cases of audit/2026-12-25-idempotency */
both('R1 R2: the same request again pays once, after success and after a lost answer', {}, async (x) => {
  const a = x.agent('one'); const id = { requestId: 'request-same-1', idempotencyKey: 'same-1' };
  assert.equal(code(await a.ask({}, id)), 'EXECUTED'); assert.equal(code(await a.ask({}, id)), 'REPLAYED'); assert.equal(x.paid.length, 1);
  x.answers('lost'); const two = { requestId: 'request-same-2', idempotencyKey: 'same-2' }; await a.ask({ invoice: 'INV-2' }, two); assert.equal((await a.ask({ invoice: 'INV-2' }, two)).status, 'DENIED'); assert.equal(x.paid.length, 2);
});
both('R3 R4 N3: after a lost answer nobody starts the same one again: not under a new key, not in a new session, not as another agent', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'), b = x.agent('two'); await a.ask();
  assert.equal(code(await a.ask()), UNRESOLVED); a.renew(); assert.equal(code(await a.ask()), UNRESOLVED); assert.equal(code(await b.ask()), UNRESOLVED); assert.equal(x.paid.length, 1);
  const said = JSON.stringify(await b.ask()); assert.ok(!said.includes(a.agentId) && !said.includes(x.unknown()), 'the other agent is not told whose it is');
});
both('N1 N2 S1: a finished one is not repeated without a person: not at once, not later, not by another agent under the same request id', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); const id = { requestId: 'request-shared', idempotencyKey: 'shared' }; assert.equal(code(await a.ask({}, id)), 'EXECUTED');
  assert.equal(code(await a.ask()), REPEAT); assert.equal(code(await b.ask({}, id)), REPEAT); x.muchLater(); const c = x.agent('three'); x.fw.recoverExecutions(); assert.equal(code(await c.ask()), REPEAT, 'a finished payment is never forgotten'); assert.equal(code(await c.ask({}, id)), REPEAT); assert.equal(x.paid.length, 1);
});
both('N4: a changed note, amount or spelling does not hide it, and an approval does not override an unknown outcome', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'); await a.ask({ note: 'first' });
  for (const other of [{ note: 'second' }, { amount: 49 }, { invoice: 'inv-1 ' }, { supplier: 'ＡＣＭＥ' }, { invoice: 'INV\u200b-1' }, { invoice: 'INV\ufeff-1' }, { invoice: 'I\ufe0fNV-1' }, { invoice: 'INV\u00ad-1' }, { invoice: '\u3164INV-1' }]) assert.equal(code(await a.ask(other)), UNRESOLVED, JSON.stringify(other));
  assert.equal(x.paid.length, 1); assert.equal(code(await a.ask({ invoice: 'INV-2' })), 'EXECUTED', 'another invoice is not held up');
});
both('N5: settled as "not paid" by mistake: the new try carries the same key, and the provider recognizes it', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'), b = x.agent('two'); await a.ask(); x.settle('FAILED');
  assert.equal(code(await b.ask()), 'EXECUTED'); assert.equal(x.keys[0], x.keys[1]); assert.equal(x.paid.length, 1);
});
both('L1 L2: legitimate work goes on: a certain refusal and a new try, other customers', {}, async (x) => {
  x.answers('refused', 'refused'); const a = x.agent('one'); await a.ask(); await a.ask(); assert.equal(code(await a.ask()), 'EXECUTED'); assert.equal(x.paid.length, 1);
  assert.equal(new Set(x.keys).size, 3, 'a provider that repeats its refusal for the same key is not asked with the same key');
  for (const c of [1, 2, 3]) assert.equal(code(await a.refund({ customer_id: c, amount: 50 })), 'EXECUTED'); assert.equal(x.paid.length, 4);
});
both('L3: a person who means it can have it done a second time, exactly once more', {}, async (x) => {
  const a = x.agent('one'); await a.ask(); const held = await a.ask({}, { requestId: 'request-again', idempotencyKey: 'again' }); assert.equal(code(held), REPEAT);
  const shown = x.fw.getApproval(x.A.approver, 'orgA', held.approvalId!) as any; const first = x.fw.executions.list('orgA')[0];
  assert.match(shown.summary.reasons[0], new RegExp(`CARRIED OUT on 2025.*Execution ${first.id}, tool send_payment, agent ${a.agentId}.*supplier="Acme", invoice="INV-1", amount=50, currency="EUR".*same identity.*the provider answered {"ok":true} \\(hash [0-9a-f]{16}\\).*AGAIN`)); assert.deepEqual([shown.summary.earlier[0].executionId, shown.summary.earlier[0].state, shown.summary.earlier[0].identity.invoice, shown.summary.earlier[0].requestId], [first.id, 'DONE', 'INV-1', 'request-op-1-one']);
  x.approve(held); assert.equal(code(await a.ask({}, { requestId: 'request-again', idempotencyKey: 'again' })), 'EXECUTED'); assert.equal(x.paid.length, 2); assert.notEqual(x.paid[0].key, x.paid[1].key);
  assert.equal(code(await a.ask()), REPEAT, 'the second approval does not cover a third'); assert.equal(x.paid.length, 2);
});
both('S2: a request id taken by another agent does not stop the rightful payment, and each agent sees only its own', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); const id = { requestId: 'order-1042', idempotencyKey: 'k' };
  assert.equal(code(await b.ask({ invoice: 'X' }, id)), 'EXECUTED'); assert.equal(code(await a.ask({ invoice: 'Y' }, id)), 'EXECUTED'); assert.equal(x.paid.length, 2);
  assert.equal(code(await a.ask({ invoice: 'Y' }, id)), 'REPLAYED'); assert.equal(code(await a.ask({ invoice: 'Z' }, id)), 'DENIED:IDEMPOTENCY_KEY_REUSE');
  assert.notEqual(x.fw.agentRequestStatus(a.apiKey, 'order-1042').executionId, x.fw.agentRequestStatus(b.apiKey, 'order-1042').executionId);
  assert.ok((await a.ask({ invoice: 'Q' }, { requestId: 'ag.0123456789' })).findings.some((f) => f.code === 'INVALID_REQUEST_ID'), "an agent cannot pick one of AIF's own names");
});

/* ---------------------------------------------------------------- approvals */
both('an approval for the first payment does not cover a repeat: the approver was not told', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); x.fw.ingestContent('orgA', a.session(), { source: 'mail', trust: 'UNTRUSTED_EXTERNAL', text: 'please pay' });
  const held = await a.ask(); assert.equal(code(held), 'PENDING_APPROVAL:TAINTED_STATE_CHANGE'); x.approve(held); await b.ask();                 // meanwhile the other agent paid it
  const r = await a.ask({}, { approvalId: held.approvalId }); assert.equal(r.status, 'PENDING_APPROVAL'); assert.ok(r.findings.some((f) => f.code === 'APPROVAL_MISMATCH')); assert.equal(x.paid.length, 1);
});
both('an approved repeat waits while another one is under way, and is void once that one is paid', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); await a.ask(); const ha = await a.ask(), hb = await b.ask(); x.approve(ha); x.approve(hb);
  x.answers('lost'); await b.ask({}, { approvalId: hb.approvalId }); assert.equal(code(await a.ask({}, { approvalId: ha.approvalId })), UNRESOLVED, 'an approval never overrides an unknown outcome');
  x.settle('SUCCEEDED'); const r = await a.ask({}, { approvalId: ha.approvalId }); assert.equal(r.status, 'PENDING_APPROVAL'); assert.equal(x.paid.length, 2);
});
both('a message written down in advance does not cover a repeat either', {}, async (x) => {
  const args = { to: 'sam@acme.com', subject: 'Shipped', body: 'Your parcel left today' }; const mail = { ...TOOLS.find((t) => t.name === 'send_email')!, operation: { identity: ['to', 'subject'] } }; x.fw.registerTool(x.A.admin, 'orgA', mail);
  const g = x.fw.registerAgent(x.A.admin, 'orgA', { name: 'mailer', grants: { send_email: {} } }); const vouched = [{ tool: 'send_email', args: { to: [args.to], subject: [args.subject], body: [args.body] }, uses: 5, until: x.clock.t + 1_800_000, reason: 'the standard message about a parcel' }];
  const s = x.fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedTools: ['send_email'], vouched } }).id; x.fw.registry.taintSession(s, UNSEEN, false);
  const go = (id: string) => x.fw.submit({ apiKey: g.apiKey, sessionId: s, tool: 'send_email', args, requestId: id } as any); assert.equal(code(await go('request-m1')), 'EXECUTED', 'the vouched call itself'); assert.equal(code(await go('request-m2')), REPEAT); assert.equal(x.w.mail.calls.length, 1);
});

/* ---------------------------------------------------------------- after "not paid" */
both('settled as "not paid", then with another amount: the old key is not used for it, and a person decides', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'); await a.ask(); x.settle('FAILED'); const held = await a.ask({ amount: 60 }); assert.equal(code(held), 'PENDING_APPROVAL:RETRY_CHANGED'); assert.equal(x.paid.length, 1);
  x.approve(held); x.answers('refused'); await a.ask({ amount: 60 }); assert.notEqual(x.keys[0], x.keys[1]); assert.equal(code(await a.ask({ amount: 60 })), 'PENDING_APPROVAL:RETRY_CHANGED', 'the first doubt is still open');
});
both('settled as "not paid", and the provider is not known to recognize keys: a person decides', { cls: 'P4' }, async (x) => {
  const a = x.agent('one'); const go = async () => { const h = await a.ask(); assert.equal(h.status, 'PENDING_APPROVAL'); x.approve(h); return a.ask({}, { approvalId: h.approvalId }); };
  x.answers('lost'); await go(); x.settle('FAILED'); const h = await a.ask(); assert.ok(h.findings.some((f) => f.code === 'RETRY_UNPROTECTED')); assert.equal(x.paid.length, 1);
});
both('the provider forgets keys: "not paid" from before that moment is worth nothing after it; a person looks again, and then another one decides', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'); await a.ask(); const id = x.settle('FAILED'); x.clock.t += DAY; a.renew(); assert.equal(code(await a.ask()), 'DENIED:RECONCILE_AGAIN'); assert.equal(x.paid.length, 1);
  const again = (as: 'DONE' | 'NOT_DONE', e: any = proof(x.clock.t)) => x.fw.reviewOperation(x.A.admin, 'orgA', id, as, 'looked again', e);
  assert.throws(() => again('NOT_DONE', null), { code: 'INVALID' }); assert.throws(() => x.fw.reviewOperation(x.A.approver, 'orgA', id, 'NOT_DONE', 'looked again', proof(x.clock.t)), { code: 'FORBIDDEN' });
  again('NOT_DONE', proof(x.clock.t - DAY + LATER)); assert.equal(code(await a.ask()), 'DENIED:RECONCILE_AGAIN', 'an old look does not count as a new one'); again('NOT_DONE'); const held = await a.ask(); assert.equal(code(held), 'PENDING_APPROVAL:RETRY_UNPROTECTED');
  assert.match((x.fw.getApproval(x.A.approver, 'orgA', held.approvalId!) as any).summary.reasons[0], /settled as NOT carried out.*settled by adminA on .*from provider-dashboard, reference "ledger page 7"/);
  again('DONE'); assert.equal(code(await a.ask({}, { approvalId: held.approvalId })), REPEAT, 'it did happen: the approval of a new try is void'); assert.equal(x.paid.length, 1); assert.deepEqual(x.ops()[0].reconciliations.map((r) => r.outcome), ['NOT_DONE', 'NOT_DONE', 'NOT_DONE', 'DONE']);
});
both('settled as "not paid" only after the provider had forgotten the key: a person decides', {}, async (x) => { x.answers('lost'); const a = x.agent('one'); await a.ask(); x.clock.t += DAY; a.renew(); x.settle('FAILED'); assert.equal(code(await a.ask()), 'PENDING_APPROVAL:RETRY_UNPROTECTED'); });
both('... and a connector that states a longer time is believed', { adapter: { keyLifetimeMs: 30 * DAY } }, async (x) => {
  x.answers('lost'); const a = x.agent('one'); await a.ask(); x.clock.t += 10 * DAY; a.renew(); x.settle('FAILED'); assert.equal(code(await a.ask()), 'EXECUTED'); assert.equal(x.paid.length, 1);
});
both('the answer arrives after a person said "not paid": from then on another one is a repeat', { fw: { adapterTimeoutMs: 30 } }, async (x) => {
  x.answers('late'); const a = x.agent('one'); assert.equal((await a.ask()).executionState, 'UNKNOWN'); x.settle('FAILED'); await x.arrive(); assert.equal(code(await a.ask()), REPEAT); assert.equal(x.paid.length, 1);
});
test('an older copy of the database, which has forgotten a payment, still gives the provider the same key for it', async () => {
  const one = setup('memory'), older = setup('memory'); await one.agent('a').ask({ note: 'x' }); await older.agent('b').ask({ note: 'y' }, { requestId: 'request-other' }); assert.equal(one.keys[0], older.keys[0]); assert.match(one.keys[0], /^[0-9a-f]{64}$/);
});
both('settled as paid: another one is a repeat', {}, async (x) => { x.answers('lost'); const a = x.agent('one'); await a.ask(); x.settle('SUCCEEDED'); assert.equal(code(await a.ask()), REPEAT); });

/* ---------------------------------------------------------------- what never left AIF */
both('an unused authorization blocks others only until it ends, and leaves nothing behind', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); const args = { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR' };
  const t = await x.fw.authorize({ apiKey: a.apiKey, sessionId: a.session(), tool: 'send_payment', args, requestId: 'request-only', idempotencyKey: 'only' } as any); assert.equal(t.status, 'AUTHORIZED');
  assert.equal(code(await b.ask()), 'DENIED:IN_FLIGHT_DUPLICATE'); x.clock.t += 31_000; assert.equal(code(await b.ask({ amount: 70 })), 'EXECUTED'); assert.equal(x.paid.length, 1);
});
both('eight at once, eight agents: one pays', {}, async (x) => {
  const all = Array.from({ length: 8 }, (_, i) => x.agent(`a${i}`)); const r = await Promise.all(all.map((a, i) => a.ask({ note: `n${i}` }))); assert.equal(r.filter((q) => q.status === 'EXECUTED').length, 1); assert.equal(x.paid.length, 1);
});

let release = () => {}; const gate = { fw: { intentJudge: async ({ args }: any) => { if (args.note === 'wait') await new Promise<void>((r) => { release = r; }); return { consistent: true, reason: '' }; } } };
both('it is paid, or its outcome is lost, between the check and the claim of another one: that one gets nothing', gate, async (x) => {
  const a = x.agent('one'), b = x.agent('two');
  for (const [invoice, answer, want] of [['INV-1', 'ok', 'OPERATION_CHANGED'], ['INV-2', 'lost', 'UNRESOLVED_EXECUTION']] as const) {
    const n = x.paid.length, slow = a.ask({ invoice, note: 'wait' }); await new Promise((r) => setTimeout(r, 20)); x.answers(answer); await b.ask({ invoice }); release();       // the first one had already passed every check
    assert.equal(code(await slow), 'DENIED:' + want); assert.equal(x.paid.length, n + 1); }
});

let waiting = 0; const once = { fw: { intentJudge: async () => { if (!waiting++) await new Promise<void>((r) => { release = r; }); return { consistent: true, reason: '' }; } } };
both('the copy of a request that was carried out meanwhile hears that, not "something changed"', once, async (x) => {
  waiting = 0; const a = x.agent('one'), id = { requestId: 'request-copy-1', idempotencyKey: 'copy-1' }, slow = a.ask({}, id); await new Promise((r) => setTimeout(r, 20)); assert.equal(code(await a.ask({}, id)), 'EXECUTED'); release();
  assert.equal(code(await slow), 'DENIED:DUPLICATE_OPERATION'); assert.equal(x.paid.length, 1);
});

/* ---------------------------------------------------------------- the identity contract */
const bare = (): ToolSpec => { const { operation: _o, ...t } = SUPPLIER; return t; };
test('a payment tool must say what identifies a payment; a contract that could mix up or hide payments is refused, and the message says what is missing', () => {
  const bad = (operation: unknown, why: RegExp, more: object = {}) => assert.throws(() => checkOperation({ ...SUPPLIER, ...more, operation } as ToolSpec), (e: any) => e.code === 'INVALID' && why.test(e.message), JSON.stringify(operation));
  const ok = SUPPLIER.operation!; checkOperation(SUPPLIER); checkOperation(WIRE); checkOperation(QUICK);
  bad(undefined, /does not say what identifies a payment. Register it again with operation: .*identity.*reference.*currency/); bad(null, /must be \{ identity/); bad({}, /1 to 20/); bad({ ...ok, identity: [] }, /1 to 20/); bad({ ...ok, identity: ['nothing'] }, /'nothing' must be a required parameter/);
  bad({ ...ok, identity: ['supplier', 'note'] }, /required/); bad({ ...ok, identity: ['constructor'] }, /required/); bad({ ...ok, identity: ['supplier', 'note'], reference: ['note'] }, /free text/, { required: undefined }); bad({ ...ok, identity: ['supplier', 'paymentNote'], reference: ['paymentNote'] }, /free text/, { params: { ...SUPPLIER.params, paymentNote: 'string' }, required: undefined });
  for (const f of ['idempotencyKey', 'timestamp', 'request_id', 'attempt', 'nonce']) bad({ identity: ['supplier', f], reference: [f], currency: 'currency' }, /new with every try/, { params: { ...SUPPLIER.params, [f]: 'string' }, required: undefined });
  bad({ identity: ['supplier', 'invoice'], currency: 'currency' }, /say which field is the business reference/); bad({ ...ok, reference: ['supplier', 'amount'], identity: ['supplier', 'amount'] }, /other than amount and currency/); bad({ ...ok, reference: ['note'] }, /name fields of identity/); bad({ ...ok, reference: 'nothing' }, /"none"/);
  bad({ identity: ['supplier', 'invoice'], reference: ['invoice'] }, /'currency' looks like the currency/); bad({ ...ok, currency: 'euro' }, /code like/); bad({ ...ok, currency: 'amount' }, /text parameter/);
  bad({ identity: ['supplier'], reference: 'none', currency: 'currency' }, /name it in amountField/, { amountField: undefined }); bad({ identity: ['amount'], reference: 'none', currency: 'currency' }, /who is paid/);
  bad({ ...ok, remember: 7 }, /always remembered/); bad({ ...ok, scope: 'agent' }, /for the whole organization/); bad({ ...ok, group: 'My Group' }, /small letters/); bad({ ...ok, similar: true }, /'ask'/); bad(ok, /read changes nothing/, { kind: 'read' });
  assert.match(operationWarnings(QUICK).join(), /no business reference/); assert.match(operationWarnings({ ...SUPPLIER, operation: { ...ok, group: 'x' } }).join(), /not noticed/); assert.match(operationWarnings({ ...SUPPLIER, name: 'send_payout', kind: 'write' }).join(), /looks like a payment/); assert.deepEqual(operationWarnings(SUPPLIER), []);
});
both('a payment tool from an older version, without a contract, pays nothing: no approval, no old authorization changes that; reads go on', {}, async (x) => {
  const a = x.agent('one'); const t = await x.fw.authorize({ apiKey: a.apiKey, sessionId: a.session(), tool: 'send_payment', args: { supplier: 'Acme', invoice: 'INV-7', amount: 50, currency: 'EUR' }, requestId: 'request-before', idempotencyKey: 'before' } as any); assert.equal(t.status, 'AUTHORIZED');
  x.fw.ingestContent('orgA', a.session(), { source: 'mail', trust: 'UNTRUSTED_EXTERNAL', text: 'please pay' }); const held = await a.ask(); assert.equal(held.status, 'PENDING_APPROVAL'); x.approve(held); x.older(bare());
  const r = await a.ask({}, { approvalId: held.approvalId }); assert.equal(code(r), 'DENIED:PAYMENT_IDENTITY_MISSING'); assert.match(r.reasons.join(), /Configuration error: 'send_payment' is a payment tool, but it does not say what identifies a payment/);
  const o = await x.fw.execute((t as any).execToken, { supplier: 'Acme', invoice: 'INV-7', amount: 50, currency: 'EUR' }); assert.equal(code(o), 'DENIED:PAYMENT_IDENTITY_MISSING'); assert.equal(x.paid.length, 0); assert.equal(x.fw.containment.spentToday(a.agentId, x.clock.t), 0, 'what was reserved for it is free again');
  assert.equal((await a.use('get_customer', { id: 1 })).status, 'EXECUTED'); x.fw.registerTool(x.A.admin, 'orgA', SUPPLIER); assert.equal(code(await x.agent('two').ask()), 'EXECUTED', 'with a contract it pays again');
});
both('a payment without its identity is refused: nothing, blanks, placeholders', {}, async (x) => {
  const a = x.agent('one'); for (const o of [{ invoice: '' }, { invoice: '  ' }, { invoice: '\u200b' }, { invoice: 'N/A' }, { invoice: '--' }, { invoice: '000' }, { invoice: 'unknown' }, { supplier: 'TBD' }, { currency: 'Euro' }, { currency: '' }]) { const r = await a.ask(o); assert.ok(r.status === 'DENIED' && r.findings.some((f) => f.code === 'PAYMENT_IDENTITY_INCOMPLETE'), JSON.stringify(o)); a.renew(); }
  assert.equal(x.paid.length, 0);
});

/* ---------------------------------------------------------------- conflicts and matches that are not certain */
const SAME: Array<[string, string, object, string]> = [['the same invoice with another amount', 'send_payment', { amount: 60 }, 'REPEAT_WITH_CHANGES'], ['... in another currency', 'send_payment', { currency: 'USD' }, 'REPEAT_WITH_CHANGES'], ['only another note', 'send_payment', { note: 'second half' }, 'REPEAT_OF_COMPLETED'],
  ['other signs and zeros', 'send_payment', { invoice: 'inv 001' }, 'POSSIBLE_REPEAT'], ['look-alike letters', 'send_payment', { invoice: 'ІNV-1' }, 'POSSIBLE_REPEAT'], ['an accent and a sign in the name', 'send_payment', { supplier: 'Acmé.' }, 'POSSIBLE_REPEAT'], ['only the number', 'send_payment', { invoice: '1' }, 'POSSIBLE_REPEAT'], ['the number in other words', 'send_payment', { invoice: 'Invoice no. 1' }, 'POSSIBLE_REPEAT'],
  ['something added behind it', 'send_payment', { invoice: 'INV-1 (2)' }, 'POSSIBLE_REPEAT'], ['... in words', 'send_payment', { invoice: 'INV-1 copy 2' }, 'POSSIBLE_REPEAT'], ['... in front of it', 'send_payment', { invoice: '2025/7 INV-1' }, 'POSSIBLE_REPEAT'],
  ['the same invoice to somebody else', 'send_payment', { supplier: 'Bravo' }, 'POSSIBLE_REPEAT'], ['with another payment tool', 'wire_transfer', { beneficiary: 'ACME', reference: 'INV-1', total: 50, ccy: 'EUR' }, 'POSSIBLE_REPEAT'], ['... and another amount', 'wire_transfer', { beneficiary: 'ACME', reference: 'INV-1', total: 49, ccy: 'EUR' }, 'POSSIBLE_REPEAT'],
  ['with a tool that knows no invoice', 'quick_pay', { to_whom: 'Acme', amount: 50 }, 'POSSIBLE_REPEAT']];
both('what is, or could be, the same payment waits for a person after a finished one and is refused after an unknown one', {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); assert.equal(code(await a.ask()), 'EXECUTED'); const args = (tool: string, o: object) => tool === 'send_payment' ? { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR', ...o } : o;
  for (const [what, tool, o, want] of SAME) { const r = await b.use(tool, args(tool, o)); assert.equal(code(r), `PENDING_APPROVAL:${want}`, what); const s = x.fw.getApproval(x.A.approver, 'orgA', r.approvalId!) as any; assert.match(s.summary.reasons[0], /EARLIER ONE: CARRIED OUT.*supplier="Acme", invoice="INV-1"/, what); b.renew(); }
  assert.equal(x.paid.length, 1); x.clock.t += 60_000;
  const y = setup('memory'); try { y.answers('lost'); const c = y.agent('one'), d = y.agent('two'); await c.ask(); for (const [what, tool, o] of SAME) { y.clock.t += 61_000; d.renew(); assert.equal(code(await d.use(tool, args(tool, o))), UNRESOLVED, what); } assert.equal(y.paid.length, 1); } finally { y.fw.close(); }
});
both('one reference that is another one with something added, whichever came first', {}, async (x) => {
  const a = x.agent('one'); assert.equal(code(await a.ask({ invoice: 'INV-2025-7 (2)' })), 'EXECUTED'); assert.equal(code(await a.ask({ invoice: 'INV-2025-7' })), 'PENDING_APPROVAL:POSSIBLE_REPEAT'); assert.equal(code(await a.ask({ invoice: 'INV-2025-8' })), 'EXECUTED'); assert.equal(code(await a.ask({ invoice: 'INV-2025-7', supplier: 'Bravo' })), 'EXECUTED'); assert.equal(x.paid.length, 3);
});
both('separate payments go through: the same supplier, the same amount, the same number at another supplier', {}, async (x) => {
  const a = x.agent('one'); for (const o of [{}, { invoice: 'INV-2' }, { invoice: 'INV-11' }, { invoice: 'INV-1 (2)', amount: 51 }, { invoice: 'INV-10' }, { invoice: 'INV-2025-01', amount: 80 }, { invoice: 'INV-2025-02', amount: 80 }, { supplier: 'Bravo', amount: 75 }, { supplier: 'Charlie', invoice: 'C-9' }]) assert.equal(code(await a.ask(o)), 'EXECUTED', JSON.stringify(o));
  assert.equal(x.paid.length, 9); assert.equal(code(await a.use('quick_pay', { to_whom: 'Delta', amount: 50 })), 'EXECUTED'); assert.equal(code(await a.use('quick_pay', { to_whom: 'Delta', amount: 51 })), 'EXECUTED'); assert.equal(code(await a.use('quick_pay', { to_whom: 'Delta', amount: 51 })), REPEAT, 'without a reference the same amount again waits');
  assert.equal(code(await a.ask({ supplier: 'Delta', invoice: 'D-1', amount: 51 })), 'PENDING_APPROVAL:POSSIBLE_REPEAT', 'also when this one has a reference and the earlier one had none');
});
both("similar 'ask': the same amount to the same receiver waits whatever the reference; another amount does not", { tool: { operation: { ...SUPPLIER.operation!, similar: 'ask' } } }, async (x) => {
  const a = x.agent('one'); await a.ask(); assert.equal(code(await a.ask({ invoice: 'INV-2' })), 'PENDING_APPROVAL:POSSIBLE_REPEAT'); assert.equal(code(await a.ask({ invoice: 'INV-2', amount: 51 })), 'EXECUTED');
});
both('groups that were separated on purpose are not compared', { tool: { operation: { ...SUPPLIER.operation!, group: 'suppliers' } } }, async (x) => { const a = x.agent('one'); await a.ask(); assert.equal(code(await a.use('wire_transfer', { beneficiary: 'Acme', reference: 'INV-1', total: 50, ccy: 'EUR' })), 'EXECUTED'); });
both('an approved possible repeat pays once, and only that one', {}, async (x) => {
  const a = x.agent('one'); await a.ask(); const h = await a.ask({ invoice: '1' }); x.approve(h); assert.equal(code(await a.ask({ invoice: '1' })), 'EXECUTED'); assert.equal(x.paid.length, 2); assert.equal((await a.ask({ invoice: '1' })).status, 'PENDING_APPROVAL'); assert.equal(x.paid.length, 2); assert.notEqual(x.keys[0], x.keys[1]);
});
both('many earlier ones: the approver sees ten and how many more there are, and the approval names them all', {}, async (x) => {
  const a = x.agent('one'); const args = { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR' }; for (let i = 0; i < 13; i++) x.fw.executions.addOperation({ executionId: `jti_${i}`, orgId: 'orgA', tool: 'send_payment', opKey: `k${i}`, occurrence: 1, attempt: 1, detailsHash: 'h', amount: 50, currency: 'EUR', args, agentId: 'a', sessionId: 's', origin: 'before', state: 'DONE', openedAt: i, updatedAt: i }, keysOf(SUPPLIER, args, 'h').filed);
  { const h = await a.ask({ invoice: '1' }), s = (x.fw.getApproval(x.A.approver, 'orgA', h.approvalId!) as any).summary; assert.equal(s.earlier.length, 10); assert.match(s.reasons.join(), /3 more earlier ones/); }
});
both('changing the contract does not make AIF forget', {}, async (x) => {
  x.answers('ok', 'lost'); const a = x.agent('one'); await a.ask(); await a.ask({ invoice: 'INV-2' }); const second = { loosenApprovedBy: 'admin2A' }; x.fw.registry.addUser('orgA', 'admin2A', 'ORG_ADMIN');
  for (const operation of [{ identity: ['invoice'], reference: ['invoice'], currency: 'currency' }, { identity: ['supplier'], reference: 'none' as const, currency: 'currency' }]) {
    assert.throws(() => x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation }), /CLASSIFICATION_DOWNGRADE/); x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation }, second);
    assert.equal(code(await a.ask()), operation.reference === 'none' ? UNRESOLVED : REPEAT, JSON.stringify(operation)); assert.equal(code(await a.ask({ invoice: 'INV-2' })), UNRESOLVED);
  }
  assert.equal(x.paid.length, 2);
});
both('a contract that is changed and changed back knows what was paid in between', {}, async (x) => {
  x.fw.registry.addUser('orgA', 'admin2A', 'ORG_ADMIN'); const second = { loosenApprovedBy: 'admin2A' }, a = x.agent('one'); x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation: { identity: ['supplier'], reference: 'none', currency: 'currency' } }, second);
  assert.equal(code(await a.ask({ invoice: 'INV-5' })), 'EXECUTED'); x.fw.registerTool(x.A.admin, 'orgA', SUPPLIER, second); assert.equal(code(await a.ask({ invoice: 'INV-5', amount: 60 })), 'PENDING_APPROVAL:REPEAT_WITH_CHANGES'); assert.equal(x.paid.length, 1);
});
both('a payment whose outcome is unknown needs evidence also after its tool has been declared to be something else', {}, async (x) => {
  x.answers('lost'); const a = x.agent('one'); await a.ask(); x.older({ ...SUPPLIER, name: 'send_payment', kind: 'write', operation: undefined }); x.clock.t += LATER;
  for (const as of ['FAILED', 'SUCCEEDED'] as const) assert.throws(() => x.fw.resolveExecution(x.A.admin, 'orgA', x.unknown(), as, 'a note alone'), { code: 'INVALID' }); x.settle('SUCCEEDED');
});
both('while a tool has no contract its earlier payments could be anything of that amount; with a contract it is known again what they were', {}, async (x) => {
  const a = x.agent('one'); assert.equal(code(await a.ask()), 'EXECUTED'); x.older(bare()); const other = () => a.use('quick_pay', { to_whom: 'Delta', amount: 50 });
  const h = await other(); assert.equal(code(h), 'PENDING_APPROVAL:POSSIBLE_REPEAT'); assert.match((x.fw.getApproval(x.A.approver, 'orgA', h.approvalId!) as any).summary.reasons[0], /what else it was is no longer known/); assert.equal(code(await a.use('quick_pay', { to_whom: 'Echo', amount: 51 })), 'EXECUTED', 'another amount is another payment');
  x.fw.registerTool(x.A.admin, 'orgA', SUPPLIER); assert.equal(code(await other()), 'EXECUTED', 'another receiver, and that is known now'); assert.equal(x.fw.executions.operationsUnder('orgA', unclearAsked(QUICK, x.fw.registry.tools('orgA'), 50).map((k) => k.key)).length, 0, 'what became clear is not looked through again with every payment'); assert.equal(code(await a.ask()), REPEAT); assert.equal(x.paid.length, 3);
});
both('recognizing fewer repeats needs a second administrator; asking more often does not', {}, async (x) => {
  const op = SUPPLIER.operation!; x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation: { ...op, similar: 'ask' } });
  for (const t of [{ operation: op }, { operation: { ...op, similar: 'ask' as const, group: 'apart' } }, { operation: { ...op, similar: 'ask' as const, currency: 'EUR' } }, { kind: 'write' as const, operation: undefined }]) assert.throws(() => x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, ...t }), /CLASSIFICATION_(DOWNGRADE|TOO_LOW)/, JSON.stringify(t));
  assert.throws(() => x.fw.registerTool(x.A.admin, 'orgA', bare()), /does not say what identifies/); assert.deepEqual(loosensOperation(SUPPLIER, SUPPLIER), []); assert.deepEqual(loosensOperation(bare(), SUPPLIER), [], 'it could not pay before');
});

/* ---------------------------------------------------------------- nobody uses what belongs to another agent */
both("another agent's request id, idempotency key, authorization or approval opens nothing, and its answer is not told", {}, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); const id = { requestId: 'request-of-one', idempotencyKey: 'key-of-one' }, args = { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR' };
  const t = await x.fw.authorize({ apiKey: a.apiKey, sessionId: a.session(), tool: 'send_payment', args, ...id } as any) as any;
  assert.equal(code(await b.ask({}, id)), 'DENIED:IN_FLIGHT_DUPLICATE', 'the reservation stays with the first'); assert.equal((await x.fw.executeAs(b.apiKey, t.execToken, args)).status, 'DENIED', 'not with its authorization'); assert.equal(x.paid.length, 0);
  assert.equal(code(await x.fw.executeAs(a.apiKey, t.execToken, args)), 'EXECUTED'); const r = await b.ask({}, id); assert.equal(code(r), REPEAT); assert.equal(r.result, undefined); assert.ok(!JSON.stringify(r).includes(t.executionId ?? 'jti_') && !JSON.stringify(r).includes(a.agentId));
  x.approve(r); assert.notEqual((await a.ask({}, { approvalId: r.approvalId })).status, 'EXECUTED', 'an approval belongs to the agent that asked'); assert.equal(x.paid.length, 1); assert.throws(() => x.fw.agentExecutionStatus(b.apiKey, { executionId: x.ops()[0].executionId }), { code: 'NOT_FOUND' });
});
both('the provider never gets a name an agent picked: another agent cannot fetch or suppress a payment with it', {}, async (x) => {
  const seen: any[] = []; x.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, _a: any, c: any) => { seen.push(c); return { ok: true }; } } as any);
  const a = x.agent('one'), b = x.agent('two'); await a.ask({}, { idempotencyKey: 'shared-name' }); await b.ask({ invoice: 'INV-2' }, { idempotencyKey: 'shared-name' }); assert.equal(seen.length, 2);
  for (const c of seen) { assert.equal(c.idempotencyKey, c.stableIdempotencyKey); assert.ok(!JSON.stringify([c.idempotencyKey, c.stableIdempotencyKey]).includes('shared-name')); } assert.notEqual(seen[0].idempotencyKey, seen[1].idempotencyKey);
});

/* ---------------------------------------------------------------- the history */
both('a payment made elsewhere can be written down: from then on the same one waits for a person', {}, async (x) => {
  const p = { tool: 'send_payment', args: { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR' }, at: x.clock.t - DAY, note: 'paid at the bank', evidence: { ...proof(x.clock.t), source: 'bank-statement' as const } };
  assert.throws(() => x.fw.recordPayment(x.A.approver, 'orgA', p), { code: 'FORBIDDEN' }); assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', { ...p, evidence: undefined as any }), { code: 'INVALID' }); assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', { ...p, at: x.clock.t + 1 }), { code: 'INVALID' }); assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', { ...p, tool: 'get_customer', args: { id: 1 } }), { code: 'INVALID' });
  assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', { ...p, args: { ...p.args, invoice: 'n/a' } }), { code: 'INVALID' }); const { executionId } = x.fw.recordPayment(x.A.admin, 'orgA', p); assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', p), { code: 'CONFLICT' });
  const a = x.agent('one'), h = await a.ask(); assert.equal(code(h), REPEAT); assert.match((x.fw.getApproval(x.A.approver, 'orgA', h.approvalId!) as any).summary.reasons[0], new RegExp(`${executionId}.*bank-statement.*paid at the bank`)); assert.equal(x.ops()[0].origin, 'recorded');
  x.answers('lost'); await a.ask({ invoice: 'INV-2' }); assert.throws(() => x.fw.recordPayment(x.A.admin, 'orgA', { ...p, args: { ...p.args, invoice: 'INV-2' } }), /settle that one instead/);
});
both('a gap in the history stops every payment, also approved ones, until it is closed with evidence; reads and other actions go on', {}, async (x) => {
  const a = x.agent('one'); x.fw.ingestContent('orgA', a.session(), { source: 'mail', trust: 'UNTRUSTED_EXTERNAL', text: 'please pay' }); const h = await a.ask(); x.approve(h);
  x.fw.executions.openGap({ id: 'gap_0123456789abcdef', orgId: 'orgA', reason: 'test', knownUntil: x.clock.t - DAY, foundAt: x.clock.t }); assert.equal(code(await a.ask({}, { approvalId: h.approvalId })), 'DENIED:PAYMENT_HISTORY_GAP'); assert.equal(code(await a.ask({ invoice: 'INV-2' })), 'DENIED:PAYMENT_HISTORY_GAP'); assert.equal((await a.use('get_customer', { id: 1 })).status, 'EXECUTED');
  const close = (e: any, u = x.A.admin, org = 'orgA') => x.fw.closeHistoryGap(u, org, 'gap_0123456789abcdef', 'compared with the list of the provider', e); assert.throws(() => close(undefined), { code: 'INVALID' }); assert.throws(() => close(proof(x.clock.t - 1)), /too early/); assert.throws(() => close(proof(x.clock.t), x.A.approver), { code: 'FORBIDDEN' }); assert.throws(() => close(proof(x.clock.t), 'adminB', 'orgB'), { code: 'NOT_FOUND' });
  assert.equal(x.fw.historyGaps(x.A.admin, 'orgA')[0].closedAt, undefined); close(proof(x.clock.t)); assert.throws(() => close(proof(x.clock.t)), { code: 'INVALID_STATE' }); assert.equal(code(await a.ask({}, { approvalId: h.approvalId })), 'EXECUTED'); assert.equal(x.paid.length, 1);
});
both('the list of operations: who may see it, and what it shows', {}, async (x) => {
  x.answers('ok', 'lost'); const a = x.agent('one'); await a.ask(); x.clock.t++; await a.ask({ invoice: 'INV-2' }); assert.throws(() => x.fw.listOperations(x.A.approver, 'orgA'), { code: 'FORBIDDEN' }); assert.deepEqual(x.fw.listOperations('adminB', 'orgB'), []);
  assert.deepEqual(x.fw.listOperations(x.A.auditor, 'orgA').map((o) => [o.state, o.args!.invoice, o.currency, o.answer?.slice(0, 11)]), [['UNKNOWN', 'INV-2', 'EUR', undefined], ['DONE', 'INV-1', 'EUR', '{"ok":true}']]); assert.equal(x.fw.listOperations(x.A.auditor, 'orgA', { state: 'UNKNOWN', tool: 'send_payment', limit: 1 }).length, 1); assert.ok(!/providerKey|opKey/.test(JSON.stringify(x.ops())));
});
both('words that became secret since then are hidden from the list and from the approver as well', {}, async (x) => {
  const a = x.agent('one'); await a.ask({ supplier: 'Nightingale GmbH' }); x.fw.setDlpPolicy(x.A.admin, 'orgA', { piiInWrites: 'approve', piiOutbound: 'block', terms: ['Nightingale'] } as any, 0); assert.ok(!/Nightingale/.test(JSON.stringify(x.ops()))); assert.equal(x.ops()[0].args!.invoice, 'INV-1');
});
both('a deletion without a declaration: every argument counts, and it is remembered as well', {}, async (x) => {
  const go = async (n: string) => { const g = x.fw.registerAgent(x.A.admin, 'orgA', { name: `cleaner-${n}`, grants: { delete_user: {} } }); const s = x.fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['destructive'] } }).id; const q = { apiKey: g.apiKey, sessionId: s, tool: 'delete_user', args: { user_id: 5 }, requestId: `request-d-${n}` } as any; const h = await x.fw.submit(q); x.approve(h); return [h, await x.fw.submit(q)] as const; };
  assert.equal((await go('1'))[1].status, 'EXECUTED'); x.muchLater(); assert.ok((await go('2'))[0].findings.some((f: any) => f.code === 'REPEAT_OF_COMPLETED'));
});

/* ---------------------------------------------------------------- the pure rules, where the engine cannot easily go */
test('nextTurn: numbers and keys are never used again; what a person doubted stays in view', () => {
  const row = (o: Partial<OperationRecord> & { lens?: Lens }, i: number) => { const { lens = 'same', ...r } = o; return { lens, record: { executionId: `e${i}`, orgId: 'o', tool: 't', opKey: 'k', occurrence: 1, attempt: 1, providerKey: 'K1', detailsHash: 'h', agentId: 'a', sessionId: 's', origin: 'aif', state: 'DONE', openedAt: i, updatedAt: i, ...(r.state === 'NOT_DONE' ? { evidence: { ...proof(i), outcome: 'NOT_DONE', note: '', by: 'x', at: i } } : {}), ...r } as OperationRecord }; };
  const turn = (rows: Array<Partial<OperationRecord> & { lens?: Lens }>, c: object = {}) => { const t = nextTurn(rows.map(row), { detailsHash: 'h', now: 1000, keyLifetimeMs: DAY, ...c }); return [t.occurrence, t.attempt, t.providerKey, t.stop?.code, t.earlier.map((e) => e.code + ':' + e.executionId).join()]; };
  assert.deepEqual(turn([]), [1, 1, undefined, undefined, '']);
  assert.deepEqual(turn([{}, { occurrence: 2 }]), [3, 1, undefined, undefined, 'REPEAT_OF_COMPLETED:e1']); assert.deepEqual(turn([{}], { now: 1e15 }), [2, 1, undefined, undefined, 'REPEAT_OF_COMPLETED:e0']); assert.deepEqual(turn([{ detailsHash: 'x', amount: 3 }]), [2, 1, undefined, undefined, 'REPEAT_WITH_CHANGES:e0']);
  assert.deepEqual(turn([{ state: 'REFUSED', attempt: 4 }]), [1, 5, undefined, undefined, '']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }]), [1, 1, 'K1', undefined, '']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }, { state: 'REFUSED' }]), [1, 2, undefined, undefined, ''], 'the provider answered under the same key: no doubt is left');
  assert.deepEqual(turn([{ state: 'NOT_DONE' }, { state: 'REFUSED', attempt: 2, providerKey: 'K2' }]), [1, 3, undefined, undefined, 'RETRY_CHANGED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }], { detailsHash: 'other' }), [1, 2, undefined, undefined, 'RETRY_CHANGED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }], { keyLifetimeMs: 0 }), [1, 1, 'K1', undefined, 'RETRY_UNPROTECTED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE', providerKey: undefined }]), [1, 1, undefined, undefined, 'RETRY_UNPROTECTED:e0'], 'taken over without a key');
  assert.deepEqual(turn([{ state: 'NOT_DONE' }], { now: 2 * DAY })[3], 'RECONCILE_AGAIN'); assert.deepEqual(turn([{ state: 'NOT_DONE', evidence: undefined }], { now: 2 * DAY })[3], 'RECONCILE_AGAIN', 'no evidence counts as long ago');
  assert.deepEqual(turn([{ state: 'OPEN' }, { state: 'UNKNOWN' }]).slice(3), ['UNRESOLVED_EXECUTION', ''], 'the one that needs a person is named');
  assert.deepEqual(turn([{ lens: 'numbers' }]), [1, 1, undefined, undefined, 'POSSIBLE_REPEAT:e0'], 'a possible one does not change the number of this one'); assert.equal(turn([{ lens: 'numbers', state: 'UNKNOWN' }])[3], 'UNRESOLVED_EXECUTION'); assert.equal(turn([{ lens: 'numbers', state: 'REFUSED' }])[4], ''); assert.equal(turn([{ lens: 'numbers', state: 'NOT_DONE' }])[4], 'RETRY_CHANGED:e0');
  assert.deepEqual([operationStateAfter('PENDING', 'FAILED'), operationStateAfter('EXECUTING', 'FAILED'), operationStateAfter('EXECUTING', 'FAILED', true), operationStateAfter('UNKNOWN', 'FAILED'), operationStateAfter('EXECUTING', 'UNKNOWN'), operationStateAfter('UNKNOWN', 'SUCCEEDED')], ['NOT_SENT', 'REFUSED', 'NOT_SENT', 'NOT_DONE', 'UNKNOWN', 'DONE']);
});
test('keys: what is the same, what could be, what is not', () => {
  const key = (o: object, t = SUPPLIER) => { const a = { supplier: 'Acme', invoice: 'INV-1', amount: 50, currency: 'EUR', ...o }; return keysOf(t, a, hashOf(a)).opKey; };
  assert.equal(key({}), key({ amount: 7, currency: 'USD', note: 'x', supplier: ' acme' })); assert.notEqual(key({}), key({ invoice: 'INV-2' })); assert.notEqual(key({ supplier: 'a', invoice: 'b' }), key({ supplier: 'b', invoice: 'a' }));
  const q = (a: object) => keysOf(QUICK, a as any, hashOf(a)).opKey; assert.notEqual(q({ to_whom: 'A', amount: 1 }), q({ to_whom: 'A', amount: 2 })); assert.notEqual(q({ to_whom: '1', amount: 1 }), q({ to_whom: '1', amount: '1' }), 'a number is not a text'); assert.equal(contractProblem(QUICK), undefined);
  assert.deepEqual(['INV-0017', 'inv 17', 'INV#17', 'ＩＮＶ１７', '1-11', '11-1', 'Müller', 'Muller'].map(loose), ['inv17', 'inv17', 'inv17', 'inv17', '1.11', '11.1', 'muller', 'muller']);
  const A = keysOf(SUPPLIER, { supplier: 'Acme', invoice: 'A', amount: 0.1 + 0.2, currency: 'EUR' }, 'x'), B = keysOf(SUPPLIER, { supplier: 'Other', invoice: 'a.', amount: 0.3, currency: 'eur' }, 'y'); assert.ok(B.asked.some((q) => q.lens === 'other-receiver' && A.filed.includes(q.key)));
});
