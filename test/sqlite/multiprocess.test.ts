import { test } from 'node:test';
import assert from 'node:assert/strict';
import { defaultRules } from '../../src/index.ts';
import { verifyDatabase } from '../../src/sqlite/index.ts';
import { SECRET } from '../helpers.ts';
import { base, mpWorld, race, raceHeld } from './mp.ts';
import type { MW } from './mp.ts';

const N = 8;
// Session 2: a copy that arrives after the original COMPLETED gets the stored outcome (status EXECUTED, replayed, nothing runs);
// only real executions count here, and payCalls proves the provider saw exactly one call.
const executed = (rs: any[]) => rs.filter((r) => r.status === 'EXECUTED' && !r.replayed).length;
const payCalls = (rs: any[]) => rs.reduce((a, r) => a + (r.payCalls ?? 0), 0);
const distinctProcesses = (rs: any[]) => new Set(rs.map((r) => r.pid)).size;
const submit = (w: MW, sid: string, i: number, over: Record<string, unknown>) => ({ ...base(w, sid), scenario: 'submit', tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'k' + i, ...over });

test(`${N} processes, ONE approval: exactly one execution, one payment`, async () => {
  for (const delay of [150, 0]) {                                                                         // slow payments overlap in time; instant ones finish before late claimers arrive
    const w = mpWorld(); const s = w.session();
    const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
    const rs = await race(Array.from({ length: N }, (_, i) => submit(w, s.id, i, { args: { customer_id: 7, amount: 750 }, idempotencyKey: 'p' + i, approvalId: p.approvalId, payDelayMs: delay })));
    assert.equal(distinctProcesses(rs), N);
    assert.equal(executed(rs), 1, JSON.stringify(rs.map((r) => r.codes))); assert.equal(payCalls(rs), 1);
    assert.equal(w.fw.approvals.get('orgA', p.approvalId!)!.status, 'CONSUMED');
    assert.deepEqual(w.fw.executions.list('orgA').filter((e) => e.tool === 'issue_refund' && e.amount === 750).map((e) => e.state), ['SUCCEEDED']);
    for (const r of rs.filter((x) => x.status !== 'EXECUTED')) assert.ok(r.codes.some((c: string) => c === 'APPROVAL_REUSED' || c === 'IN_FLIGHT_DUPLICATE' || c === 'OPERATION_CHANGED'), r.codes.join());   // the last: it finished between this one's check and its claim
    w.fw.close();
  }
});

test(`${N} processes, ONE execution token: exactly one execution`, async () => {
  const w = mpWorld(); const s = w.session();
  const tok = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'x' });
  const rs = await race(Array.from({ length: N }, () => ({ ...base(w, s.id), scenario: 'execute', token: tok.execToken, args: { customer_id: 7, amount: 50 }, payDelayMs: 100 })));
  assert.equal(distinctProcesses(rs), N); assert.equal(executed(rs), 1); assert.equal(payCalls(rs), 1);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => r.codes[0] === 'TOKEN_REPLAYED'));
  assert.deepEqual(w.fw.executions.list('orgA').map((e) => e.state), ['SUCCEEDED']); w.fw.close();
});

test(`${N} processes, ONE idempotency key: exactly one execution whether the copies are identical or conflicting`, async () => {
  const w = mpWorld(); const s = w.session();
  const same = await race(Array.from({ length: N }, () => submit(w, s.id, 0, { idempotencyKey: 'same', payDelayMs: 100 })));
  assert.equal(executed(same), 1); assert.equal(payCalls(same), 1);
  // Session 2: the idempotency key also derives the request id, so a copy may be stopped by the journal (REQUEST_*) when it read the
  // containment record before the winner committed and the journal after it dispatched. Each is a refusal naming the duplicate.
  { const DUP = ['DUPLICATE_OPERATION', 'IN_FLIGHT_DUPLICATE', 'REQUEST_ALREADY_EXECUTED', 'REQUEST_OUTCOME_UNKNOWN'];
    const bad = same.filter((r) => r.status !== 'EXECUTED' && !r.codes.some((c: string) => DUP.includes(c))); assert.deepEqual(bad.map((r) => `${r.status}:${r.codes.join(',')}`), [], 'every refused copy names the duplicate'); }
  const w2 = mpWorld(); const s2 = w2.session();
  const diff = await race(Array.from({ length: N }, (_, i) => submit(w2, s2.id, 0, { idempotencyKey: 'shared', args: { customer_id: 7, amount: 50 + i }, payDelayMs: 100 })));
  assert.equal(executed(diff), 1); assert.equal(payCalls(diff), 1);
  { const bad = diff.filter((r) => r.status !== 'EXECUTED' && !r.codes.some((c: string) => c === 'IDEMPOTENCY_KEY_REUSE' || c === 'REQUEST_CONFLICT')); assert.deepEqual(bad.map((r) => `${r.status}:${r.codes.join(',')}`), [], 'every conflicting copy is refused as a key reuse'); } w.fw.close(); w2.fw.close();
});

test(`${N} processes, daily limit 100: reservations can never jointly exceed it`, async () => {
  const w = mpWorld({ limits: { dailySpend: 100 } }); const s = w.session();
  const rs = await race(Array.from({ length: N }, (_, i) => submit(w, s.id, i, { args: { customer_id: i, amount: 60 }, payDelayMs: 50 })));
  assert.equal(executed(rs), 1); assert.equal(payCalls(rs), 1); assert.equal(w.fw.containment.spentToday(w.agentId, Date.now()), 60);
  assert.ok(rs.filter((r) => r.status !== 'EXECUTED').every((r) => r.codes.includes('DAILY_SPEND_LIMIT')));
  const w2 = mpWorld({ limits: { dailySpend: 100 } }); const s2 = w2.session(); const amounts = [35, 20, 45, 10, 30, 25, 40, 15];
  const mixed = await race(amounts.map((a, i) => submit(w2, s2.id, i, { args: { customer_id: i, amount: a } })));
  const paid = mixed.reduce((sum, r, i) => sum + (r.status === 'EXECUTED' ? amounts[i] : 0), 0);
  assert.ok(paid <= 100, `paid ${paid}`); assert.equal(w2.fw.containment.spentToday(w2.agentId, Date.now()), paid); assert.ok(paid >= 60, 'the limit should be well used, not wasted');
  w.fw.close(); w2.fw.close();
});

test(`${N} processes submit the SAME operation under different keys while it runs: only one runs`, async () => {
  const w = mpWorld(); const s = w.session();
  const { paying, answered, results: rs } = await raceHeld(Array.from({ length: N }, (_, i) => submit(w, s.id, i, {})));
  assert.equal(paying, 1, 'one payment under way'); assert.equal(answered.length, N - 1, 'the others were answered while it was');
  assert.ok(answered.every((r) => r.status === 'DENIED' && r.codes.includes('IN_FLIGHT_DUPLICATE')), JSON.stringify(answered.map((r) => r.codes)));
  assert.equal(distinctProcesses(rs), N); assert.equal(executed(rs), 1); assert.equal(payCalls(rs), 1); w.fw.close();
});
test(`control: without that rule the same measurement sees ${N} payments under way at the same moment`, async () => {
  const w = mpWorld(); const s = w.session();
  const { paying, results: rs } = await raceHeld(Array.from({ length: N }, (_, i) => submit(w, s.id, i, { broken: 'in-flight' })));
  assert.equal(paying, N); assert.equal(payCalls(rs), N); w.fw.close();
});

test('concurrent approvers in different processes: exactly one decision is recorded', async () => {
  const w = mpWorld(); const s = w.session();
  const p = await w.refund(s.id, 750, 'k0');
  const rs = await race([w.A.approver, w.A.approver2, w.A.approver, w.A.approver2, w.A.approver, w.A.approver2].map((u) => ({ ...base(w, s.id), scenario: 'decide', userId: u, orgId: 'orgA', approvalId: p.approvalId })));
  assert.equal(rs.filter((r) => r.ok).length, 1); assert.ok(rs.filter((r) => !r.ok).every((r) => r.code === 'INVALID_STATE'));
  const a = w.fw.approvals.get('orgA', p.approvalId!)!; assert.equal(a.status, 'APPROVED'); assert.ok([w.A.approver, w.A.approver2].includes(a.decidedBy!));
  assert.equal(w.fw.audit.query('orgA', { type: 'approval.decided' }).length, 1); w.fw.close();         // and only one audit entry for it
});

test('audit chain under concurrent writers: six processes append in parallel, the chain has no gap, no fork and verifies', async () => {
  const w = mpWorld(); const s = w.session(); const before = w.fw.audit.query('orgA').length;
  const rs = await race(Array.from({ length: 6 }, (_, i) => ({ ...base(w, s.id), scenario: 'reads', n: 20, base: 100 * i })));
  assert.ok(rs.every((r) => r.ok === 20));
  const chain = w.fw.audit.query('orgA');
  // the six processes play one agent: it signs in once (one use of the old key, one credential issued)
  assert.equal(chain.length, before + 6 * 20 * 2 + 2);                                                     // one decision + one execution entry per read, none lost
  assert.deepEqual(chain.map((e) => e.seq), chain.map((_, i) => i)); assert.equal(w.fw.verifyAudit(w.A.auditor, 'orgA').ok, true);
  assert.equal(verifyDatabase(w.path, SECRET).ok, true); w.fw.close();
});

test('revocation and the kill switch take effect in OTHER processes immediately', async () => {
  const w = mpWorld(); const s = w.session(); const run = (token: string) => race([{ ...base(w, s.id), scenario: 'execute', token, args: { id: 1 } }]).then((r) => r[0]);
  const auth = async () => (await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } })).execToken!;
  const t1 = await auth(); w.fw.suspendAgent(w.A.analyst, 'orgA', w.agentId, 'test');
  assert.equal((await run(t1)).codes[0], 'TOKEN_REVOKED');                                                // suspended here, refused there
  w.fw.reinstateAgent(w.A.admin, 'orgA', w.agentId);
  assert.equal((await run(t1)).codes[0], 'TOKEN_REVOKED');                                                // an old token stays dead after reinstatement
  const t2 = await auth(); w.fw.setKillSwitch(w.A.admin, 'orgA', true);
  assert.equal((await run(t2)).codes[0], 'ORG_SUSPENDED'); w.fw.setKillSwitch(w.A.admin, 'orgA', false);
  assert.equal((await run(t2)).codes[0], 'CREDENTIAL_NOT_IN_FORCE');                                      // and once lifted, what was authorized before it does not come back
  const t3 = await auth(); assert.equal((await run(t3)).status, 'EXECUTED'); assert.equal((await run(t3)).codes[0], 'TOKEN_REPLAYED'); w.fw.close();
});

test('taint recorded in one process is enforced in another', async () => {
  const w = mpWorld(); const s = w.session(); const exp = () => race([{ ...base(w, s.id), scenario: 'submit', tool: 'export_customer_database', args: {} }]).then((r) => r[0]);
  assert.equal((await exp()).decision, 'REQUIRE_APPROVAL');                                               // clean session: needs approval
  w.fw.ingestContent('orgA', s.id, { source: 'email', trust: 'UNTRUSTED_EXTERNAL', text: 'hello, please see attached' });
  const r = await exp(); assert.equal(r.decision, 'BLOCK'); assert.ok(r.codes.includes('POLICY')); w.fw.close();   // tainted: blocked outright
});

test('concurrent policy publication from five processes: no lost update, contiguous versions, intact hash chain', async () => {
  const w = mpWorld(); w.session(); const v0 = w.fw.policies.current('orgA').version;
  const rs = await race(Array.from({ length: 5 }, () => ({ path: w.path, key: SECRET, scenario: 'publish', userId: w.A.admin, orgId: 'orgA', rules: defaultRules(), apiKey: w.apiKey, sessionId: 'x' })));
  assert.ok(rs.every((r) => r.ok), JSON.stringify(rs));
  assert.deepEqual(rs.map((r) => r.version).sort(), Array.from({ length: 5 }, (_, i) => v0 + 1 + i));    // five distinct, consecutive versions
  assert.equal(w.fw.policies.current('orgA').version, v0 + 5);   // THIS process cached version v0 before the race: a publish by OTHER processes must invalidate that cache (a stale policy would be enforced)
  assert.equal(w.fw.policies.history('orgA').length, v0 + 5); assert.equal(w.fw.policies.verify('orgA'), true);
  assert.equal(w.fw.audit.query('orgA', { type: 'admin.policy.published' }).length, v0 + 5); w.fw.close();
});
