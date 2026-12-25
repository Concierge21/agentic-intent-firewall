import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ExecutionLedger, TRANSITIONS } from '../src/index.ts';
import { Firewall } from './support/agent-client.ts';
import { SECRET, world } from './helpers.ts';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const mulberry32 = (seed: number) => () => { let t = (seed += 0x6d2b79f5); t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const executed = (rs: Array<{ status: string }>) => rs.filter((r) => r.status === 'EXECUTED').length;
const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
const NOBREAKER = { breakerThreshold: 100_000 };           // isolates each race from the circuit breaker (tested separately)

/* ============ 1. approvals: atomic, single-use ============ */
test('R1 regression: one human approval authorizes exactly ONE execution under concurrent submissions', async () => {
  const w = world({ fw: NOBREAKER }); const s = w.session();
  const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
  const rs = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.refund(s.id, 750, 'race' + i, { approvalId: p.approvalId })));
  assert.equal(executed(rs), 1); assert.equal(w.pay.calls.length, 1);
  assert.equal(w.fw.approvals.get('orgA', p.approvalId!)!.status, 'CONSUMED');
  for (const r of rs.filter((x) => x.status !== 'EXECUTED')) assert.ok(codes(r).some((c) => c === 'APPROVAL_REUSED' || c === 'IN_FLIGHT_DUPLICATE'), codes(r).join());
});
test('approval consume() is a compare-and-set: true for exactly one caller, never after revoke, never before approval', async () => {
  const w = world(); const s = w.session();
  const p = await w.refund(s.id, 750, 'k0');
  assert.equal(w.fw.approvals.consume(p.approvalId!), false);                                    // still PENDING
  w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
  assert.deepEqual([1, 2, 3].map(() => w.fw.approvals.consume(p.approvalId!)), [true, false, false]);
  const q = await w.refund(s.id, 800, 'k1'); w.fw.decideApproval(w.A.approver, 'orgA', q.approvalId!, 'APPROVED', 'ok');
  assert.equal(w.fw.revokeApproval(w.A.approver, 'orgA', q.approvalId!), true);
  assert.equal(w.fw.approvals.consume(q.approvalId!), false);                                    // revoked wins
  assert.equal(w.fw.approvals.consume('apr_does_not_exist'), false);
});
test('a claim that fails because state changed mid-request does NOT burn the approval (all-or-nothing)', async () => {
  const w = world({ limits: { dailySpend: 1000 } }); const s = w.session(), s2 = w.session();
  const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
  // the async gap between "evaluated" and "committed": content that taints the session arrives inside it
  (w.pay as any).describeImpact = async () => { w.fw.ingestContent('orgA', s.id, { source: 'mail', trust: 'UNTRUSTED_EXTERNAL', text: 'hello' }); return {}; };
  const r = await w.refund(s.id, 750, 'k1', { approvalId: p.approvalId });
  assert.equal(r.decision, 'BLOCK'); assert.ok(codes(r).includes('SESSION_STATE_CHANGED')); assert.equal(w.pay.calls.length, 0);
  assert.equal(w.fw.approvals.get('orgA', p.approvalId!)!.status, 'APPROVED');                   // NOT consumed by the failed claim
  assert.equal(w.fw.containment.idemLookup('orgA', w.agentId, 'k1'), undefined);                 // key NOT recorded
  assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 0);                            // spend NOT reserved
  assert.equal(w.fw.executions.list('orgA').length, 0);                                          // no ledger record
  // same for a credential change inside the gap (epoch moved)
  const q = await w.refund(s2.id, 760, 'k2'); w.fw.decideApproval(w.A.approver, 'orgA', q.approvalId!, 'APPROVED', 'ok');
  (w.pay as any).describeImpact = async () => { w.fw.rotateAgentKey(w.A.admin, 'orgA', w.agentId); return {}; };
  const r2 = await w.refund(s2.id, 760, 'k3', { approvalId: q.approvalId });
  assert.ok(codes(r2).includes('AGENT_CHANGED')); assert.equal(w.fw.approvals.get('orgA', q.approvalId!)!.status, 'APPROVED'); assert.equal(w.pay.calls.length, 0);
});

/* ============ 2. idempotency / duplicate prevention ============ */
test('R2 regression: one idempotency key + identical request runs once, however many concurrent copies', async () => {
  const w = world({ fw: NOBREAKER }); const s = w.session();
  const rs = await Promise.all([1, 2, 3, 4, 5, 6].map(() => w.refund(s.id, 50, 'same-key')));
  assert.equal(executed(rs), 1); assert.equal(w.pay.calls.length, 1);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => codes(r).some((c) => c === 'DUPLICATE_OPERATION' || c === 'IN_FLIGHT_DUPLICATE')));
});
test('one idempotency key cannot be reused concurrently for DIFFERENT operations', async () => {
  const w = world({ fw: NOBREAKER }); const s = w.session();
  const rs = await Promise.all([50, 51, 52, 53, 54, 55].map((amt) => w.call(s.id, 'issue_refund', { customer_id: 7, amount: amt }, { idempotencyKey: 'shared' })));
  assert.equal(executed(rs), 1); assert.equal(w.pay.calls.length, 1);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => codes(r).includes('IDEMPOTENCY_KEY_REUSE')));
});
test('identical operations under DIFFERENT keys never overlap in flight; a later one (after the first finished) runs when a person means it', async () => {
  const w = world(); const s = w.session(); let inflight = 0, maxInflight = 0; let began!: () => void, finish!: () => void; const running = new Promise<void>((r) => (began = r)), end = new Promise<void>((r) => (finish = r));
  (w.pay as any).execute = async (tool: string, args: any) => { inflight++; maxInflight = Math.max(maxInflight, inflight); w.pay.calls.push({ tool, args }); began(); await end; inflight--; return { refunded: args.amount }; };
  const first = w.refund(s.id, 50, 'a'); await Promise.race([running, first]);
  const second = await w.refund(s.id, 50, 'b');                                                  // same args, new key, while the first is still executing
  assert.equal(codes(second)[0], 'IN_FLIGHT_DUPLICATE'); assert.equal(second.status, 'DENIED'); assert.equal(inflight, 1, 'answered while the first is still under way'); finish();
  assert.equal((await first).status, 'EXECUTED');
  const later = await w.refund(s.id, 50, 'c'); assert.deepEqual([later.status, codes(later)[0], w.pay.calls.length], ['PENDING_APPROVAL', 'REPEAT_OF_COMPLETED', 1]);   // first is SUCCEEDED now: it can be right, but only a person knows
  w.fw.decideApproval(w.A.approver, 'orgA', later.approvalId!, 'APPROVED', 'owed twice'); assert.equal((await w.refund(s.id, 50, 'c')).status, 'EXECUTED');
  assert.equal(maxInflight, 1); assert.equal(w.pay.calls.length, 2);
  const [x, y] = await Promise.all([w.call(s.id, 'issue_refund', { customer_id: 1, amount: 5 }, { idempotencyKey: 'd' }), w.call(s.id, 'issue_refund', { customer_id: 2, amount: 5 }, { idempotencyKey: 'e' })]);
  assert.deepEqual([x.status, y.status], ['EXECUTED', 'EXECUTED']);                              // different operations may run concurrently
});

test('identical operations under DIFFERENT keys submitted in the SAME tick: only one is authorized (the check inside claim(), not just inspect())', async () => {
  const w = world({ fw: NOBREAKER }); const s = w.session(); let inflight = 0, maxInflight = 0;
  (w.pay as any).execute = async (tool: string, args: any) => { inflight++; maxInflight = Math.max(maxInflight, inflight); w.pay.calls.push({ tool, args }); await sleep(20); inflight--; return { refunded: args.amount }; };
  const rs = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.refund(s.id, 50, 'diff' + i)));      // all six pass inspect() before any of them commits
  assert.equal(executed(rs), 1); assert.equal(maxInflight, 1); assert.equal(w.pay.calls.length, 1);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => codes(r).includes('IN_FLIGHT_DUPLICATE')));
  assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 50);                              // only the winner holds a reservation
});

/* ============ 3. spend limits ============ */
test('R3 regression: concurrent spends can never jointly exceed the daily limit', async () => {
  const w = world({ limits: { dailySpend: 100 }, fw: NOBREAKER }); const s = w.session();
  const rs = await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.call(s.id, 'issue_refund', { customer_id: i, amount: 60 }, { idempotencyKey: 'sp' + i })));
  assert.equal(executed(rs), 1); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 60);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => codes(r).includes('DAILY_SPEND_LIMIT')));
});
test('with the circuit breaker active, a spend race still never overspends (the breaker may suspend the agent before the winner runs)', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.call(s.id, 'issue_refund', { customer_id: i, amount: 60 }, { idempotencyKey: 'sp' + i })));
  const paid = w.pay.calls.reduce((a, c) => a + Number(c.args.amount), 0);
  assert.ok(paid <= 100, `paid ${paid}`); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'suspended');
});

/* ============ 4. token replay ============ */
test('R5 regression: one execution token authorizes exactly one execution, even while the first is still running', async () => {
  const w = world(); const s = w.session(); let inflight = 0, maxInflight = 0; let began!: () => void, finish!: () => void; const running = new Promise<void>((r) => (began = r)), end = new Promise<void>((r) => (finish = r));
  (w.pay as any).execute = async (tool: string, args: any) => { inflight++; maxInflight = Math.max(maxInflight, inflight); w.pay.calls.push({ tool, args }); began(); await end; inflight--; return { refunded: args.amount }; };
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'x' });
  const first = w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 });
  await Promise.race([running, first]);                                                             // first is EXECUTING now
  const rs = await Promise.all([1, 2, 3, 4, 5].map(() => w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 })));
  assert.ok(rs.every((r) => codes(r)[0] === 'TOKEN_REPLAYED'));                                     // refused immediately: they do not wait and then run
  assert.equal(inflight, 1, 'all five were answered while the first is still under way'); finish();
  assert.equal((await first).status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1); assert.equal(maxInflight, 1);
  assert.equal(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 }))[0], 'TOKEN_REPLAYED');   // and after completion
});
test('a refused attempt (wrong args) does not burn the token; the right attempt then works exactly once', async () => {
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 2 } });
  assert.equal(codes(await w.fw.execute(a.execToken!, { id: 3 }))[0], 'ARGS_MISMATCH');
  assert.equal((await w.fw.execute(a.execToken!, { id: 2 })).status, 'EXECUTED');
  assert.equal(codes(await w.fw.execute(a.execToken!, { id: 2 }))[0], 'TOKEN_REPLAYED');
});
test('a validly-signed token is useless to any firewall instance that did not issue it (no replay across restart/instances)', async () => {
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } });
  const other = new Firewall({ signingKey: SECRET, now: () => w.clock.t });                          // same key, empty state (e.g. after a restart)
  other.registerAdapter(w.crm);
  assert.equal(codes(await other.execute(a.execToken!, { id: 1 }))[0], 'TOKEN_UNKNOWN'); assert.equal(w.crm.calls.length, 0);
});

test('a suspension between admission and dispatch: nothing is sent, and the admission holds neither its place nor its amount', async () => {
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session(); const ex = w.fw.execute.bind(w.fw);
  (w.fw as any).execute = async (...a: any[]) => { assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 60); w.fw.suspendAgent(w.A.analyst, 'orgA', w.agentId, 'just now'); return (ex as any)(...a); };
  const r = await w.refund(s.id, 60, 'k1'); assert.equal(codes(r)[0], 'TOKEN_REVOKED'); assert.equal(w.pay.calls.length, 0);
  assert.deepEqual(w.fw.executions.list('orgA').map((e) => e.state), ['FAILED']); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 0);
});

/* ============ 5. ledger unit tests ============ */
const rec = (id: string, over: Record<string, unknown> = {}) => ({ id, orgId: 'o', agentId: 'a', sessionId: 's', tool: 't', argsHash: 'h', sideEffecting: true, correlationId: 'c', authorizedAt: 0, expiresAt: 1000, ...over });
test('ledger: begin() is a one-shot compare-and-set and enforces expiry atomically', () => {
  const l = new ExecutionLedger(); l.open(rec('x'));
  assert.deepEqual([l.begin('x', 10), l.begin('x', 11), l.begin('nope', 10)], ['ok', 'replayed', 'unknown_token']);
  l.open(rec('y', { expiresAt: 100 })); assert.equal(l.begin('y', 100), 'expired'); assert.equal(l.get('y')!.state, 'PENDING');
  assert.throws(() => l.open(rec('x')), /already exists/);
});
test('ledger: only legal transitions are possible; terminal states are final; stale expectations fail instead of overwriting', () => {
  const l = new ExecutionLedger(); l.open(rec('x')); l.begin('x', 1);
  assert.equal(l.transition('x', 'SUCCEEDED', ['PENDING'], 2), false);                              // wrong expected state: no effect
  assert.throws(() => l.transition('x', 'PENDING', ['EXECUTING'], 2), /illegal/);
  assert.equal(l.transition('x', 'UNKNOWN', ['EXECUTING'], 2, 'timeout'), true);
  assert.equal(l.transition('x', 'SUCCEEDED', ['UNKNOWN'], 3), true);
  for (const to of ['PENDING', 'EXECUTING', 'FAILED', 'UNKNOWN', 'SUCCEEDED'] as const) assert.throws(() => l.transition('x', to, ['SUCCEEDED'], 4), /illegal/);   // terminal: nothing is reachable
  assert.equal(l.transition('x', 'FAILED', ['UNKNOWN'], 4), false);                                // stale expectation: refused, no overwrite
  assert.deepEqual(l.get('x')!.history.map((h) => h.state), ['PENDING', 'EXECUTING', 'UNKNOWN', 'SUCCEEDED']);
  assert.deepEqual(Object.fromEntries(Object.entries(TRANSITIONS).map(([k, v]) => [k, [...v]])), { PENDING: ['EXECUTING', 'FAILED'], EXECUTING: ['SUCCEEDED', 'FAILED', 'UNKNOWN'], UNKNOWN: ['SUCCEEDED', 'FAILED'], SUCCEEDED: [], FAILED: [] });
});
test('ledger: blocking() covers pending/executing/unknown side-effecting duplicates only; expiry, recovery and pruning', () => {
  const l = new ExecutionLedger(); l.open(rec('a')); l.open(rec('r', { sideEffecting: false, argsHash: 'hr' }));
  assert.equal(l.blocking('o', 'a', 't', 'h')?.id, 'a'); assert.equal(l.blocking('o', 'a', 't', 'hr'), undefined);      // reads never block
  assert.equal(l.blocking('o2', 'a', 't', 'h'), undefined); assert.equal(l.blocking('o', 'a2', 't', 'h'), undefined);   // tenant/agent scoped
  assert.equal(l.expirePending(999).length, 0); assert.equal(l.expirePending(1000).length, 2); assert.equal(l.get('a')!.state, 'FAILED'); assert.equal(l.blocking('o', 'a', 't', 'h'), undefined);
  l.open(rec('e')); l.begin('e', 5); assert.equal(l.recoverStale(5, 6).length, 0); assert.equal(l.recoverStale(6, 7)[0].id, 'e'); assert.equal(l.get('e')!.state, 'UNKNOWN');
  assert.equal(l.blocking('o', 'a', 't', 'h')?.state, 'UNKNOWN');                                    // unresolved keeps blocking
  assert.equal(l.prune(10_000_000, 1000), 2);                                                         // finished records only (a, r); UNKNOWN is kept
  assert.ok(l.has('e') && !l.has('a'));
});

/* ============ 6. randomized interleavings: invariants must hold for every schedule ============ */
async function round(rand: () => number, scenario: string) {
  const w = world({ limits: scenario === 'spend' || scenario === 'mixed' ? { dailySpend: 100 } : undefined, fw: NOBREAKER }); const s = w.session();
  let inflight = 0, maxInflight = 0;
  const jitter = (max: number) => sleep(Math.floor(rand() * max));
  (w.pay as any).describeImpact = async () => { await jitter(4); return {}; };                       // widens the evaluate->commit window on the approval path
  (w.pay as any).execute = async (tool: string, args: any) => { inflight++; maxInflight = Math.max(maxInflight, inflight); w.pay.calls.push({ tool, args }); await jitter(8); inflight--; return { refunded: args.amount }; };
  const n = 2 + Math.floor(rand() * 7); const idx = Array.from({ length: n }, (_, i) => i);
  const sameTick = rand() < 0.4;                                                                     // 40% of rounds: every request starts in the same tick (no jitter at all)
  const go = <T>(f: (i: number) => Promise<T>) => Promise.all(idx.map(async (i) => { if (!sameTick) await jitter(5); return f(i); }));
  const paid = () => w.pay.calls.reduce((a, c) => a + Number(c.args.amount), 0);
  // Enough identical requests at once suspend the agent (LOOP_DETECTED). With SQLite, requests that arrive together are decided in one commit, so the suspension
  // can come before the one admitted call starts: that call is then refused as well, and nothing is paid. Without such a suspension: exactly one, as always.
  const one = (rs: any[]): number => { const has = (r: any, c: string) => r.findings.some((f: any) => f.code === c); const stopped = rs.filter((r) => has(r, 'TOKEN_REVOKED')).length; if (!stopped) return 1;
    assert.equal(stopped, 1); assert.ok(rs.some((r) => has(r, 'LOOP_DETECTED')), 'refused without a suspension'); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'suspended'); return 0; };
  switch (scenario) {
    case 'approval': {
      const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
      const rs = await go((i) => w.refund(s.id, 750, 'r' + i, { approvalId: p.approvalId })); assert.equal(w.pay.calls.length, one(rs), 'approval used more than once or not at all'); break; }
    case 'token': {
      const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'x' });
      await go(() => w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 })); assert.equal(w.pay.calls.length, 1, 'token consumed more than once'); break; }
    case 'idempotency': {
      const rs = await go(() => w.refund(s.id, 50, 'same')); assert.equal(w.pay.calls.length, one(rs), 'idempotency key executed more than once'); break; }
    case 'spend': {
      await go((i) => w.call(s.id, 'issue_refund', { customer_id: i, amount: 60 }, { idempotencyKey: 'sp' + i })); assert.equal(w.pay.calls.length, 1); assert.equal(paid(), 60); break; }
    case 'mixed': {
      await go((i) => w.call(s.id, 'issue_refund', { customer_id: i, amount: 10 + Math.floor(rand() * 50) }, { idempotencyKey: 'm' + i }));
      assert.ok(paid() <= 100, `overspent: ${paid()}`); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), paid(), 'reservation accounting drifted'); break; }
    case 'duplicates': {
      const rs = await go((i) => w.refund(s.id, 50, 'dup' + i)); assert.ok(maxInflight === 1 || (maxInflight === 0 && one(rs) === 0), 'identical operations overlapped in flight, or none ran without a suspension'); break; }
  }
  assert.equal(maxInflight <= 1 || scenario === 'mixed' || scenario === 'spend', true);
  assert.equal(w.fw.executions.list('orgA').filter((e) => e.state === 'EXECUTING' || e.state === 'PENDING').length, 0, 'ledger left records in flight');
}
for (const seed of [1, 7, 42, 2024]) {
  test(`randomized schedules (seed ${seed}): no approval, token, idempotency key or spend reservation is ever used twice`, async () => {
    const rand = mulberry32(seed);
    for (let i = 0; i < 30; i++) for (const sc of ['approval', 'token', 'idempotency', 'spend', 'mixed', 'duplicates']) await round(rand, sc).catch((e) => { e.message = `[seed ${seed} round ${i} ${sc}] ` + e.message; throw e; });
  });
}
