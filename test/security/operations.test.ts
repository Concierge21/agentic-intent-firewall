/**
 * One intention, one effect (src/operations.ts, docs/platform/IDEMPOTENCY.md). The provider is invented and keeps its OWN record of payments;
 * "paid" is read there, never from AIF's answers. Every case runs on memory and on SQLite.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AdapterRejected } from '../../src/index.ts';
import { DAY, checkOperation, loosensOperation, nextTurn, operationKey, operationStateAfter } from '../../src/operations.ts';
import type { OperationRecord } from '../../src/operations.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import type { ToolSpec } from '../../src/index.ts';
import { SECRET, TOOLS, world } from '../helpers.ts';
import { UNSEEN } from '../../src/types.ts';
import { tmpDb } from '../sqlite/mp.ts';

type Answer = 'ok' | 'lost' | 'never-arrived' | 'refused' | 'late';          // lost: paid, but the answer never comes back
const SUPPLIER: ToolSpec = { name: 'send_payment', kind: 'financial', adapter: 'pay', params: { supplier: 'string', invoice: 'string', amount: 'number', note: 'string' }, required: ['supplier', 'invoice', 'amount'], amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM', operation: { identity: ['supplier', 'invoice'], remember: 'always' } };
function setup(kind: 'memory' | 'sqlite', o: { tool?: Partial<ToolSpec>; cls?: 'P2' | 'P4'; fw?: object; adapter?: object } = {}) {
  const w = world({ fw: { ...o.fw, ...(kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {}) } });
  const known = new Map<string, unknown>(), paid: Array<{ args: any; key: string }> = [], keys: string[] = []; const next: Answer[] = []; let late: Array<(v: unknown) => void> = [];
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: o.cls ?? 'P2', validateResult: () => true, ...o.adapter, execute: async (_t: string, args: any, ctx: any) => {
    const how = next.shift() ?? 'ok', key = ctx.stableIdempotencyKey; keys.push(key); if (how === 'refused') throw new AdapterRejected('card closed'); if (how === 'never-arrived') throw new Error('ECONNRESET');
    if (o.cls === 'P4' || !known.has(key)) { paid.push({ args, key }); known.set(key, { ok: true }); }
    if (how === 'lost') throw new Error('ECONNRESET'); if (how === 'late') return new Promise((r) => { late.push(r); }); return known.get(key); } } as any);
  w.fw.registerTool(w.A.admin, 'orgA', { ...SUPPLIER, ...o.tool } as ToolSpec);
  let n = 0;
  const agent = (name: string, contract: Record<string, unknown> = {}) => {
    const g = w.fw.registerAgent(w.A.admin, 'orgA', { name, grants: { send_payment: { maxAmount: 1000 }, issue_refund: { maxAmount: 1000 } } });
    const open = () => w.fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: 'ownerA', instruction: 'pay the bills', intentContract: { objective: 'pay the bills', allowedKinds: ['financial'], ...contract } }).id; let s = open();
    const ask = (args: object = {}, x: Record<string, unknown> = {}) => { const id = `op-${++n}-${name}`; return w.fw.submit({ apiKey: g.apiKey, sessionId: s, tool: 'send_payment', args: { supplier: 'Acme', invoice: 'INV-1', amount: 50, ...args }, requestId: `request-${id}`, idempotencyKey: `key-${id}`, ...x } as any); };
    return { ...g, ask, refund: (args: object, x: object = {}) => ask({}, { tool: 'issue_refund', args, ...x }), renew: () => { s = open(); }, session: () => s };
  };
  const approve = (r: any) => w.fw.decideApproval(w.A.approver, 'orgA', r.approvalId, 'APPROVED', 'I mean it');
  const unknown = () => w.fw.executions.list('orgA').find((e: any) => e.state === 'UNKNOWN')!.id;
  const settle = (as: 'SUCCEEDED' | 'FAILED') => w.fw.resolveExecution(w.A.admin, 'orgA', unknown(), as, 'looked in the provider dashboard');
  return { w, fw: w.fw, clock: w.clock, A: w.A, paid, keys, answers: (...a: Answer[]) => { next.push(...a); }, arrive: () => { for (const r of late) r({ ok: true }); late = []; return new Promise((r) => setTimeout(r, 20)); }, agent, approve, unknown, settle };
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
  assert.equal(code(await a.ask()), REPEAT); x.clock.t += 20 * DAY; a.renew(); b.renew(); assert.equal(code(await a.ask()), REPEAT, "'always' does not end"); assert.equal(code(await b.ask({}, id)), REPEAT); assert.equal(x.paid.length, 1);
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
  assert.match(shown.summary.reasons[0], new RegExp(`execution ${first.id} by agent ${a.agentId}.*amount 50.*AGAIN`)); assert.equal(shown.summary.earlier[0].executionId, first.id);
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
both('a message written down in advance does not cover a repeat either', { tool: { operation: undefined } }, async (x) => {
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
both('the provider forgets keys: after its time a person decides, also for a good provider', {}, async (x) => {
  x.answers('lost', 'lost'); const a = x.agent('one'); await a.ask(); x.clock.t += DAY; a.renew(); x.settle('FAILED'); assert.equal(code(await a.ask()), 'PENDING_APPROVAL:RETRY_UNPROTECTED');
});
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
  const a = x.agent('one'), b = x.agent('two'); const args = { supplier: 'Acme', invoice: 'INV-1', amount: 50 };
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

/* ---------------------------------------------------------------- the declaration */
both('without a declaration every argument counts for 7 days, and registration says so', { tool: { operation: undefined } }, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); await a.ask({ note: 'x' }); assert.equal(code(await b.ask({ note: 'X ' })), REPEAT); assert.equal(code(await a.ask({ note: 'y' })), 'EXECUTED', 'known limit: another note is another payment');
  assert.match(JSON.stringify(x.fw.audit.query('orgA', { type: 'admin.tool.registered' }).filter((e: any) => e.data.tool === 'send_payment').at(-1)), /does not say what makes two operations the same/);
  x.clock.t += 7 * DAY + 1; a.renew(); assert.equal(code(await a.ask({ note: 'x' })), 'EXECUTED'); assert.equal(new Set(x.paid.map((p) => p.key)).size, 3, 'a new key: an old one could bring back the old answer');
});
both("scope 'agent': each agent has its own, with its own keys", { tool: { operation: { identity: ['invoice'], scope: 'agent' } } }, async (x) => {
  const a = x.agent('one'), b = x.agent('two'); x.answers('lost'); await a.ask(); assert.equal(code(await b.ask()), 'EXECUTED'); assert.equal(code(await a.ask()), UNRESOLVED); assert.notEqual(x.keys[0], x.keys[1]);
});
both('changing the declaration does not make AIF forget', { tool: { operation: undefined } }, async (x) => {
  x.answers('ok', 'lost'); const a = x.agent('one'); await a.ask(); await a.ask({ invoice: 'INV-2' });
  x.fw.registerTool(x.A.admin, 'orgA', SUPPLIER); assert.equal(code(await a.ask()), REPEAT); assert.equal(code(await a.ask({ invoice: 'INV-2' })), UNRESOLVED);
  x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation: { identity: ['invoice'], remember: 'always' } }); assert.equal(code(await a.ask()), REPEAT); assert.equal(code(await a.ask({ invoice: 'INV-2' })), UNRESOLVED); assert.equal(x.paid.length, 2);
});
both('recognizing fewer repeats needs a second administrator', {}, async (x) => {
  for (const operation of [undefined, { identity: ['supplier', 'invoice', 'amount'], remember: 'always' as const }, { ...SUPPLIER.operation!, scope: 'agent' as const }, { ...SUPPLIER.operation!, remember: 30 }])
    assert.throws(() => x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, required: ['supplier', 'invoice', 'amount'], operation }), /CLASSIFICATION_DOWNGRADE/, JSON.stringify(operation));
  x.fw.registerTool(x.A.admin, 'orgA', { ...SUPPLIER, operation: { identity: ['invoice'], remember: 'always' } });
});
test('a declaration that could mix up two operations is refused', () => {
  const bad = (operation: unknown, more: object = {}) => assert.throws(() => checkOperation({ ...SUPPLIER, ...more, operation } as ToolSpec), { code: 'INVALID' }, JSON.stringify(operation));
  for (const o of [null, {}, { identity: [] }, { identity: ['nothing'] }, { identity: ['note'] }, { identity: ['constructor'] }, { identity: ['invoice'], scope: 'all' }, { identity: ['invoice'], remember: 0.5 }, { identity: ['invoice'], remember: Infinity }, { identity: ['invoice'], forget: 1 }]) bad(o);
  bad({ identity: ['invoice'] }, { kind: 'read' }); checkOperation(SUPPLIER);
  assert.deepEqual(loosensOperation(SUPPLIER, SUPPLIER), []); assert.ok(loosensOperation(SUPPLIER, { ...SUPPLIER, kind: 'write', operation: undefined }).length);
});

/* ---------------------------------------------------------------- the pure rules, where the engine cannot easily go */
test('nextTurn: numbers and keys are never used again; what a person doubted stays in view', () => {
  const row = (o: Partial<OperationRecord>, i: number): OperationRecord => ({ executionId: `e${i}`, orgId: 'o', tool: 't', opKey: 'k', rule: 'all', scopeId: '', occurrence: 1, attempt: 1, providerKey: 'K1', detailsHash: 'h', agentId: 'a', sessionId: 's', state: 'DONE', openedAt: i, updatedAt: i, ...o });
  const turn = (rows: Array<Partial<OperationRecord>>, c: object = {}) => { const t = nextTurn(rows.map(row), { detailsHash: 'h', now: 1000, rememberDays: Infinity, keyLifetimeMs: DAY, ...c }); return [t.occurrence, t.attempt, t.providerKey, t.open?.executionId, t.earlier.map((e) => e.code + ':' + e.executionId).join()]; };
  assert.deepEqual(turn([]), [1, 1, undefined, undefined, '']);
  assert.deepEqual(turn([{}, { occurrence: 2 }]), [3, 1, undefined, undefined, 'REPEAT_OF_COMPLETED:e1']);
  assert.deepEqual(turn([{ state: 'REFUSED', attempt: 4 }]), [1, 5, undefined, undefined, '']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }]), [1, 1, 'K1', undefined, '']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }, { state: 'REFUSED' }]), [1, 2, undefined, undefined, ''], 'the provider answered under the same key: no doubt is left');
  assert.deepEqual(turn([{ state: 'NOT_DONE' }, { state: 'REFUSED', attempt: 2, providerKey: 'K2' }]), [1, 3, undefined, undefined, 'RETRY_CHANGED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }], { detailsHash: 'other' }), [1, 2, undefined, undefined, 'RETRY_CHANGED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE' }], { keyLifetimeMs: 0 }), [1, 1, 'K1', undefined, 'RETRY_UNPROTECTED:e0']);
  assert.deepEqual(turn([{ state: 'NOT_DONE', providerKey: undefined }]), [1, 1, undefined, undefined, 'RETRY_UNPROTECTED:e0'], 'taken over without a key');
  assert.deepEqual(turn([{ state: 'OPEN' }, { state: 'UNKNOWN' }]).slice(3), ['e1', ''], 'the one that needs a person is named');
  assert.deepEqual(turn([{}], { now: 10 * DAY, rememberDays: 7 }), [2, 1, undefined, undefined, '']);
  assert.deepEqual([operationStateAfter('PENDING', 'FAILED'), operationStateAfter('EXECUTING', 'FAILED'), operationStateAfter('EXECUTING', 'FAILED', true), operationStateAfter('UNKNOWN', 'FAILED'), operationStateAfter('EXECUTING', 'UNKNOWN'), operationStateAfter('UNKNOWN', 'SUCCEEDED')], ['NOT_SENT', 'REFUSED', 'NOT_SENT', 'NOT_DONE', 'UNKNOWN', 'DONE']);
  assert.notEqual(operationKey('["a"]', { a: '1' }, 'h'), operationKey('["a"]', { a: 1 }, 'h'), 'a number is not a text'); assert.notEqual(operationKey('["a","b"]', { a: 'x', b: 'y' }, 'h'), operationKey('["a","b"]', { a: 'y', b: 'x' }, 'h'));
});
