/**
 * One intention, one effect, on disk (migration 12): many processes, crashes between the steps, the move from a REAL database of the previous
 * version (test/fixtures/schema11-db, written by that version: repro/make-schema11-fixture.ts), and what the database itself refuses.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET } from '../helpers.ts';
import { base, mpWorld, race, raceHeld, startWorker, tmpDb } from './mp.ts';
import type { MW } from './mp.ts';
import { anchorDirTmp } from './rb.ts';

const N = 8, codes = (r: any) => r.findings.map((f: any) => f.code), ops = (w: MW) => w.backend.db.all<any>('SELECT * FROM operations ORDER BY rowid');
const agent = (w: MW, name: string) => { const a = w.fw.registerAgent(w.A.admin, 'orgA', { name, grants: { issue_refund: { maxAmount: 1000 } } }); return { path: w.path, key: SECRET, apiKey: a.apiKey, sessionId: w.fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: w.A.owner, instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id }; };
const refund = { scenario: 'submit', tool: 'issue_refund', args: { customer_id: 7, amount: 50 } };
const until = async (t: () => boolean, what: string) => { for (let i = 0; i < 400; i++) { if (t()) return; await new Promise((r) => setTimeout(r, 25)); } assert.fail(what); };

test(`${N} processes, ${N} different agents, one refund: one pays, whether the payment is slow or already over`, async () => {
  for (const held of [true, false]) {
    const w = mpWorld(); const cfgs = Array.from({ length: N }, (_, i) => ({ ...agent(w, `a${i}`), ...refund, idempotencyKey: `k${i}` }));
    const rs = held ? (await raceHeld(cfgs)).results : await race(cfgs); assert.equal(new Set(rs.map((r) => r.pid)).size, N); assert.equal(rs.reduce((n, r) => n + r.payCalls, 0), 1); assert.equal(rs.filter((r) => r.status === 'EXECUTED').length, 1);
    for (const r of rs) if (r.status !== 'EXECUTED') assert.ok(r.codes.some((c: string) => ['IN_FLIGHT_DUPLICATE', 'OPERATION_CHANGED', 'REPEAT_OF_COMPLETED'].includes(c)), r.codes.join());
    assert.equal(ops(w).filter((o) => o.state === 'DONE').length, 1); w.fw.close();
  }
});
test('the second line: with both checks of the engine gone, the index in the database still lets one through, and the others fail closed', async () => {
  const w = mpWorld(); const { paying, results: rs } = await raceHeld(Array.from({ length: N }, (_, i) => ({ ...agent(w, `a${i}`), ...refund, idempotencyKey: `k${i}`, broken: 'checks' })));
  assert.equal(paying, 1); assert.equal(rs.reduce((n, r) => n + r.payCalls, 0), 1); assert.equal(rs.filter((r) => r.status === 'FAILED_CLOSED').length, N - 1); assert.equal(ops(w).length, 1); w.fw.close();
});

test('killed between authorization and payment: others wait until the authorization ends, then one of them pays', async () => {
  const w = mpWorld(); const a = agent(w, 'one'), b = agent(w, 'two'); const [r] = await race([{ ...a, ...refund, scenario: 'authorize-only', idempotencyKey: 'k1', ttlMs: 1500 }]); assert.equal(r.payCalls, 0);
  const go = (k: string) => w.fw.submit({ apiKey: b.apiKey, sessionId: b.sessionId, tool: 'issue_refund', args: refund.args, idempotencyKey: k } as any);
  assert.equal(codes(await go('k2'))[0], 'IN_FLIGHT_DUPLICATE'); await new Promise((q) => setTimeout(q, 1600)); assert.equal((await go('k3')).status, 'EXECUTED'); assert.deepEqual(ops(w).map((o) => [o.state, o.attempt]), [['NOT_SENT', 1], ['DONE', 1]]); w.fw.close();
});
test('killed while paying: unknown for every agent after the restart; after "not paid" the next try carries the SAME provider key', async () => {
  const w = mpWorld(); const a = agent(w, 'one'), b = agent(w, 'two'); const goFile = path.join(path.dirname(w.path), 'go'); const p = startWorker({ ...a, ...refund, idempotencyKey: 'k1', payMode: 'hang', goFile }); await p.waitLine('READY'); fs.writeFileSync(goFile, 'go');
  await p.waitLine('EXECUTING'); p.child.kill('SIGKILL'); await p.exited; assert.equal(ops(w)[0].state, 'OPEN'); w.fw.close();
  const fw = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: w.path, key: SECRET }), staleExecutionMs: 1 } as any); const keys: string[] = []; const pay = new SimulatedAdapter('pay', { issue_refund: () => ({ ok: true }) }); const real = pay.execute.bind(pay);
  (pay as any).execute = (t: string, x: any, c: any) => { keys.push(c.stableIdempotencyKey); return real(t, x); }; fw.registerAdapter(pay);
  await until(() => { fw.recoverExecutions(); return fw.executions.list('orgA')[0].state === 'UNKNOWN'; }, 'never recovered'); const db = (fw.backend as any).db; const row = () => db.all('SELECT * FROM operations ORDER BY rowid'); assert.equal(row()[0].state, 'UNKNOWN');
  const go = (k: string) => fw.submit({ apiKey: b.apiKey, sessionId: b.sessionId, tool: 'issue_refund', args: refund.args, idempotencyKey: k } as any); assert.equal(codes(await go('k2'))[0], 'UNRESOLVED_EXECUTION');
  fw.resolveExecution(w.A.admin, 'orgA', row()[0].execution_id, 'FAILED', 'nothing in the dashboard'); assert.equal((await go('k3')).status, 'EXECUTED'); assert.deepEqual(keys, [row()[0].provider_key]); fw.close();
});
test('an execution and its operation move together or not at all', async () => {
  const w = mpWorld(); const s = w.session(); const L = w.fw.executions as any; const real = L.settle.bind(L); L.settle = (id: string, to: string, now: number) => { if (to === 'DONE') throw new Error('disk full'); real(id, to, now); };
  assert.equal((await w.refund(s.id, 50, 'k1')).status, 'FAILED_CLOSED'); assert.equal(w.pay.calls.length, 1); assert.deepEqual([w.fw.executions.list('orgA')[0].state, ops(w)[0].state], ['EXECUTING', 'OPEN'], 'neither says that it is over');
  L.settle = real; assert.equal(codes(await w.refund(s.id, 50, 'k2'))[0], 'IN_FLIGHT_DUPLICATE'); assert.equal(w.pay.calls.length, 1); w.fw.close();
});
test('the database refuses to forget or rewrite an operation', async () => {
  const w = mpWorld(); const s = w.session(); await w.refund(s.id, 50, 'k1');
  for (const sql of ["UPDATE operations SET state='OPEN'", "UPDATE operations SET state='NOT_SENT'", "UPDATE operations SET occurrence=9", "UPDATE operations SET provider_key=substr(provider_key,2)||'0'", "UPDATE operations SET agent_id='x'", 'DELETE FROM operations', "UPDATE operation_rules SET rule='x'", 'DELETE FROM operation_rules'])
    assert.throws(() => w.backend.db.run(sql), /immutable|never deleted|append-only/, sql);
  w.fw.close();
});

/* ---------------------------------------------------------------- the move from the previous version */
const FIX = path.resolve(import.meta.dirname, '../fixtures/schema11-db'), facts = JSON.parse(fs.readFileSync(path.join(FIX, 'fixture.json'), 'utf8'));
function moved() {
  const p = tmpDb(), dir = anchorDirTmp(), name = `${facts.lineage}.anchor.db`; fs.copyFileSync(path.join(FIX, 'aif.db'), p); fs.chmodSync(p, 0o600); fs.copyFileSync(path.join(FIX, 'anchors', name), path.join(dir, name)); fs.chmodSync(path.join(dir, name), 0o600);
  const backend = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); const fw = new Firewall({ signingKey: SECRET, now: () => facts.clock + 1000, backend }); fw.attestProviderClass('pay', 'P2', 'test');
  const known = new Map<string, unknown>(Object.entries(facts.known)), paid: any[] = []; fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any, c: any) => { if (!known.has(c.stableIdempotencyKey)) { known.set(c.stableIdempotencyKey, a); paid.push(a); } return { ok: true }; } } as any);
  const s = facts.agents.map((a: any) => fw.openSession({ orgId: 'orgA', agentId: a.id, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id);
  return { fw, paid, pay: (who: number, n: number, x: object = {}) => fw.submit({ apiKey: facts.agents[who].apiKey, sessionId: s[who], tool: 'issue_refund', args: { customer_id: n, amount: 50 }, requestId: `after-move-${who}-${n}`, idempotencyKey: `new${who}${n}`, ...x } as any) };
}
test('the move: what the previous version left behind keeps its meaning, for every agent', async () => {
  const m = moved(); const first = (who: number, n: number, x?: object) => m.pay(who, n, x).then((r) => [r.status, codes(r)[0]]);
  for (const who of [0, 1]) {
    assert.deepEqual(await first(who, 1), ['PENDING_APPROVAL', 'REPEAT_OF_COMPLETED'], 'paid in the last day'); assert.deepEqual(await first(who, 2), ['DENIED', 'UNRESOLVED_EXECUTION'], 'still open'); assert.deepEqual(await first(who, 5), ['PENDING_APPROVAL', 'REPEAT_OF_COMPLETED']); }
  assert.equal(m.paid.length, 0); assert.equal((await m.pay(1, 3)).status, 'EXECUTED', 'settled as "not paid"'); assert.equal(m.paid.length, 0, 'the old provider key is used, and the provider recognizes it');
  assert.equal((await m.pay(0, 4)).status, 'EXECUTED', 'certainly refused before'); assert.equal((await m.pay(0, 6)).status, 'EXECUTED'); assert.equal(m.paid.length, 2);
  assert.match((await m.pay(0, 1, { requestId: 'order-0001' })).reasons.join(), /REQUEST_REPLAYED/, 'an old request id still gives the old answer'); assert.deepEqual(codes(await m.pay(0, 9, { requestId: 'order-0001' }))[0], 'REQUEST_CONFLICT');
  assert.equal((await m.pay(1, 8, { requestId: 'order-0001' })).status, 'EXECUTED', '... and no longer stops another agent'); assert.equal(m.fw.audit.verify('orgA').ok, true); m.fw.close();
});
test('the move: an outcome that was open is settled afterwards, and the new version carries on from there', async () => {
  const m = moved(); const id = m.fw.executions.list('orgA').find((e) => e.state === 'UNKNOWN')!.id; m.fw.resolveExecution('adminA', 'orgA', id, 'FAILED', 'nothing in the dashboard'); assert.equal((await m.pay(1, 2)).status, 'EXECUTED'); assert.equal(m.paid.length, 0, 'recognized'); m.fw.close();
});
