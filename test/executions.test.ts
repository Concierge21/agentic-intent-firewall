import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AdapterRejected } from '../src/index.ts';
import { world, LATER, proof } from './helpers.ts';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
const spent = (w: ReturnType<typeof world>) => w.fw.containment.spentToday(w.agentId, w.clock.t);
const states = (w: ReturnType<typeof world>) => w.fw.listExecutions(w.A.auditor, 'orgA').map((e) => e.state);
/** an adapter that records what it was given and takes `delay` ms; `outcome` decides how it ends */
const adapter = (w: ReturnType<typeof world>, delay: number, outcome: 'ok' | 'fail' | 'hang' = 'ok') => {
  const ctxs: any[] = []; let completed = 0;
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true,
    execute: (_t: string, a: any, ctx: any) => { ctxs.push(ctx); if (outcome === 'hang') return new Promise(() => {}); return sleep(delay).then(() => { if (outcome === 'fail') throw new Error('late failure'); completed++; return { refunded: a.amount }; }); } } as any);
  return { ctxs, completed: () => completed };
};

test('lifecycle: PENDING -> EXECUTING -> SUCCEEDED is recorded with history, and the outcome carries the state', async () => {
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'k' });
  assert.deepEqual(states(w), ['PENDING']); assert.equal(spent(w), 50);                              // reserved at authorization, adapter not yet called
  assert.equal(w.pay.calls.length, 0);
  const r = await w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 });
  assert.equal(r.status, 'EXECUTED'); assert.equal(r.executionState, 'SUCCEEDED');
  const rec = w.fw.listExecutions(w.A.auditor, 'orgA')[0];
  assert.deepEqual(rec.history.map((h) => h.state), ['PENDING', 'EXECUTING', 'SUCCEEDED']); assert.equal(rec.argsHash.length, 64);
  assert.equal(spent(w), 50);                                                                         // success keeps the spend
});

test('timeout is NOT cancellation: outcome UNKNOWN, spend stays reserved, retries blocked, late success recorded', async () => {
  const w = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 30 } }); const s = w.session(); const slow = adapter(w, 150);
  const r1 = await w.refund(s.id, 60, 'k1');
  assert.equal(r1.status, 'FAILED_CLOSED'); assert.equal(r1.executionState, 'UNKNOWN'); assert.match(r1.explanation, /may STILL have happened/);
  assert.match(slow.ctxs[0].idempotencyKey, /^[0-9a-f]{64}$/); assert.equal(slow.ctxs[0].idempotencyKey, slow.ctxs[0].stableIdempotencyKey, 'AIF\'s key for the payment, not the name the agent picked'); assert.ok(slow.ctxs[0].executionId); assert.equal(slow.ctxs[0].signal.aborted, true);   // downstream can dedupe; abort is only cooperative
  assert.deepEqual(states(w), ['UNKNOWN']); assert.equal(spent(w), 60);                               // reservation NOT released
  assert.equal(codes(await w.refund(s.id, 60, 'k1'))[0], 'DUPLICATE_OPERATION');                      // same key
  assert.equal(codes(await w.refund(s.id, 60, 'k2'))[0], 'UNRESOLVED_EXECUTION');                     // NEW key, identical operation: still refused
  assert.equal(codes(await w.call(s.id, 'issue_refund', { customer_id: 8, amount: 60 }, { idempotencyKey: 'k3' }))[0], 'DAILY_SPEND_LIMIT');   // the 60 still counts
  assert.ok(w.fw.incidents(w.A.analyst, 'orgA').some((i) => i.category === 'Execution outcome unknown'));
  assert.equal(slow.completed(), 0);
  await sleep(250);                                                                                    // the provider DID complete after our timeout
  assert.equal(slow.completed(), 1); assert.deepEqual(states(w), ['SUCCEEDED']);
  assert.equal(w.fw.audit.query('orgA', { type: 'execution.late_result' }).length, 1);
  assert.equal(spent(w), 60);                                                                          // still counted: the money moved
  assert.equal(slow.completed(), 1);                                                                   // and nothing was ever retried
});

test('a late FAILURE is not evidence: the execution stays UNKNOWN', async () => {
  const w = world({ fw: { adapterTimeoutMs: 30 } }); const s = w.session(); adapter(w, 80, 'fail');
  assert.equal((await w.refund(s.id, 20, 'k1')).executionState, 'UNKNOWN'); await sleep(200);
  assert.deepEqual(states(w), ['UNKNOWN']);
});

test('UNKNOWN only blocks the IDENTICAL operation; a different one may proceed while spend allows', async () => {
  const w = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 30 } }); const s = w.session(); adapter(w, 0, 'hang');
  await w.refund(s.id, 40, 'a');
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any) => ({ refunded: a.amount }) } as any);
  const r = await w.call(s.id, 'issue_refund', { customer_id: 8, amount: 40 }, { idempotencyKey: 'b' });
  assert.equal(r.status, 'EXECUTED'); assert.equal(spent(w), 80);
});

test('administrators reconcile UNKNOWN with evidence: FAILED releases spend and unblocks, SUCCEEDED keeps it', async () => {
  const w = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 30 } }); const s = w.session(); adapter(w, 0, 'hang');
  await w.refund(s.id, 60, 'k1'); const id = w.fw.listExecutions(w.A.auditor, 'orgA')[0].id;
  assert.throws(() => w.fw.resolveExecution(w.A.approver, 'orgA', id, 'FAILED', 'looked at the provider'), { code: 'FORBIDDEN' });     // approvers cannot reconcile
  assert.throws(() => w.fw.resolveExecution('adminB', 'orgA', id, 'FAILED', 'looked at the provider'), { code: 'FORBIDDEN' });         // other tenant
  assert.throws(() => w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', ' '), { code: 'INVALID' });                              // evidence required
  assert.throws(() => w.fw.resolveExecution(w.A.admin, 'orgA', 'jti_missing', 'FAILED', 'looked at the provider'), { code: 'NOT_FOUND' });
  assert.throws(() => w.fw.listExecutions(w.A.approver, 'orgA'), { code: 'FORBIDDEN' });
  const say = (e?: any) => () => w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', 'provider dashboard shows no charge, ticket 4411', e);
  assert.throws(say(), { code: 'INVALID' }, 'a note alone does not release a payment'); assert.throws(say(proof(w.clock.t)), /too early/, 'it may still be on its way'); w.clock.t += LATER; assert.throws(say(proof(w.clock.t - 1000)), /too early/);
  for (const e of [{ ...proof(w.clock.t), source: 'a feeling' }, { ...proof(w.clock.t), reference: 'n/a' }, proof(w.clock.t + 120_000)]) assert.throws(say(e), { code: 'INVALID' }, JSON.stringify(e)); assert.deepEqual(states(w), ['UNKNOWN']);
  say(proof(w.clock.t))();
  assert.equal(spent(w), 0); assert.deepEqual(states(w), ['FAILED']);
  assert.throws(() => w.fw.resolveExecution(w.A.admin, 'orgA', id, 'SUCCEEDED', 'second thoughts'), { code: 'INVALID_STATE' });  // terminal
  assert.equal(codes(await w.refund(s.id, 60, 'k1'))[0], 'DUPLICATE_OPERATION');                       // the old key stays consumed
  adapter(w, 0, 'ok'); assert.equal((await w.refund(s.id, 60, 'k-new')).status, 'EXECUTED');             // a deliberate retry under a new key is allowed
  assert.equal(w.fw.audit.query('orgA', { type: 'admin.execution.resolved' }).length, 1);
  // and the opposite verdict
  const w2 = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 30 } }); adapter(w2, 0, 'hang'); await w2.refund(w2.session().id, 60, 'z');
  w2.fw.resolveExecution(w2.A.admin, 'orgA', w2.fw.listExecutions(w2.A.auditor, 'orgA')[0].id, 'SUCCEEDED', 'provider confirms the charge', proof(w2.clock.t));
  assert.equal(spent(w2), 60); assert.deepEqual(states(w2), ['SUCCEEDED']);
});

test('only AdapterRejected (or a read) PROVES nothing happened; any other failure of a side-effecting tool is UNKNOWN', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async () => { throw new AdapterRejected('invalid account'); } } as any);
  const a = await w.refund(s.id, 60, 'a'); assert.equal(a.executionState, 'FAILED'); assert.equal(spent(w), 0);                  // proven: released
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async () => { throw new Error('connection reset'); } } as any);
  const b = await w.refund(s.id, 60, 'b'); assert.equal(b.executionState, 'UNKNOWN'); assert.equal(spent(w), 60);                // ambiguous: kept
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => false, execute: async () => ({ weird: true }) } as any);
  const c = await w.call(s.id, 'issue_refund', { customer_id: 9, amount: 10 }, { idempotencyKey: 'c' });
  assert.equal(c.executionState, 'UNKNOWN');                                                                                       // it replied, we cannot interpret it: not "failed"
  w.crm.handlers.get_customer = () => { throw new Error('boom'); };
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).executionState, 'FAILED');                                         // reads have no side effects: retry-safe
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).executionState, 'FAILED');                                         // ...and are never blocked as unresolved
});

test('an authorization that is never executed expires: FAILED, spend released, key stays consumed, token dead', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'never' });
  assert.equal(spent(w), 60); assert.equal(codes(await w.refund(s.id, 60, 'blocked-now'))[0], 'IN_FLIGHT_DUPLICATE');       // identical op is pending: not re-authorized
  w.clock.t += 31_000;                                                                                  // token expires
  assert.equal(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 60 }))[0], 'TOKEN_EXPIRED');
  const next = await w.refund(s.id, 60, 'next');                                                          // housekeeping releases the reservation
  assert.equal(next.status, 'EXECUTED'); assert.equal(spent(w), 60);
  assert.deepEqual(states(w).sort(), ['FAILED', 'SUCCEEDED']);
  assert.equal(w.fw.audit.query('orgA', { type: 'execution.expired' }).length, 1);
  assert.equal(codes(await w.refund(s.id, 60, 'never'))[0], 'DUPLICATE_OPERATION');
});

test('integration unavailable / revoked credentials: nothing is sent, the pending authorization is released or expires', async () => {
  const w = world({ limits: { dailySpend: 100 }, adapters: false }); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'k' });
  assert.equal(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 60 }))[0], 'INTEGRATION_UNAVAILABLE');
  assert.deepEqual(states(w), ['FAILED']); assert.equal(spent(w), 0);                                    // definitive: released immediately
  w.fw.registerAdapter(w.pay);
  const b = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'k2' });
  w.fw.suspendAgent(w.A.analyst, 'orgA', w.agentId, 'test');
  assert.equal(codes(await w.fw.execute(b.execToken!, { customer_id: 7, amount: 60 }))[0], 'TOKEN_REVOKED'); assert.equal(w.pay.calls.length, 0);
  w.clock.t += 31_000; w.fw.recoverExecutions();
  assert.equal(spent(w), 0);                                                                              // released when the revoked token expired
});

test('interrupted executions (runner gone mid-call) are recovered as UNKNOWN, never as "not run"; idempotent', async () => {
  const w = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 1000 } }); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 40 }, idempotencyKey: 'ck' });
  const jti = w.fw.listExecutions(w.A.auditor, 'orgA')[0].id; assert.equal(a.status, 'AUTHORIZED');
  assert.equal(w.fw.executions.begin(jti, w.clock.t), 'ok');                                              // a runner claimed it, then died without recording an outcome
  assert.equal(w.fw.recoverExecutions(), 0);                                                              // still inside the grace window: may be alive
  w.clock.t += 60_000;
  assert.equal(w.fw.recoverExecutions(), 1); assert.deepEqual(states(w), ['UNKNOWN']);
  assert.equal(spent(w), 40);                                                                              // reservation kept
  assert.equal(w.fw.audit.query('orgA', { type: 'execution.recovered' }).length, 1);
  assert.ok(w.fw.incidents(w.A.analyst, 'orgA').some((i) => i.category === 'Execution outcome unknown'));
  assert.equal(w.fw.recoverExecutions(), 0);
  assert.equal(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 40 }))[0], 'TOKEN_EXPIRED'); assert.equal(w.pay.calls.length, 0);   // the interrupted token cannot be run again
});

test('the full path is unchanged for the happy case: a read, a refund and an approved refund each run exactly once', async () => {
  const w = world(); const s = w.session();
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).status, 'EXECUTED'); assert.equal((await w.refund(s.id, 50)).status, 'EXECUTED');
  const p = await w.refund(s.id, 750, 'k9'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
  assert.equal((await w.refund(s.id, 750, 'k10', { approvalId: p.approvalId })).status, 'EXECUTED');
  assert.deepEqual(w.pay.calls.map((c) => c.args.amount), [50, 750]); assert.ok(states(w).every((x) => x === 'SUCCEEDED'));
});
