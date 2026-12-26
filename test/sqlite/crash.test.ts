import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { Db, openSqliteBackend, verifyDatabase } from '../../src/sqlite/index.ts';
import { SECRET, LATER, proof } from '../helpers.ts';
import { base, mpWorld, startWorker } from './mp.ts';
import type { MW } from './mp.ts';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
/** start one worker and release it */
async function launch(cfg: Record<string, unknown>) {
  const goFile = path.join(path.dirname(String(cfg.path)), 'go-' + Math.random().toString(36).slice(2));
  const proc = startWorker({ ...cfg, goFile }); await proc.waitLine('READY'); fs.writeFileSync(goFile, 'go'); return proc;
}
const fresh = (w: MW, o: Record<string, unknown> = {}) => {
  const fw = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: w.path, key: SECRET, busyTimeoutMs: 20_000 }), ...o } as any);
  for (const n of ['pay', 'crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n, { issue_refund: (a) => ({ refunded: a.amount }) }));
  return fw;
};

test('kill -9 in the middle of a payment: the next process finds it UNKNOWN, keeps the spend, refuses every retry, and an administrator can settle it', async () => {
  const w = mpWorld({ limits: { dailySpend: 100 } }); const s = w.session();
  const proc = await launch({ ...base(w, s.id), scenario: 'submit', tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'k1', payMode: 'hang' });
  await proc.waitLine('EXECUTING'); proc.child.kill('SIGKILL'); await proc.exited;                                    // the adapter call is in flight; the process is gone
  const ex = w.fw.executions.list('orgA'); assert.equal(ex.length, 1); assert.equal(ex[0].state, 'EXECUTING');         // what the crash left behind
  assert.equal(w.fw.containment.spentToday(w.agentId, Date.now()), 60);
  await sleep(700);
  const fw2 = fresh(w, { staleExecutionMs: 300 });                                                                     // "restart": recovery runs in the constructor
  assert.equal(fw2.executions.list('orgA')[0].state, 'UNKNOWN');
  assert.equal(fw2.audit.query('orgA', { type: 'execution.recovered' }).length, 1); assert.ok(fw2.incidents(w.A.analyst, 'orgA').some((i) => i.category === 'Execution outcome unknown'));
  const retry = (key: string, cid = 7) => fw2.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: cid, amount: 60 }, idempotencyKey: key });
  assert.equal(codes(await retry('k1'))[0], 'DUPLICATE_OPERATION'); assert.equal(codes(await retry('k2'))[0], 'UNRESOLVED_EXECUTION'); assert.equal(codes(await retry('k3', 8))[0], 'DAILY_SPEND_LIMIT');
  const late = fresh(w, { now: () => Date.now() + LATER }); late.resolveExecution(w.A.admin, 'orgA', ex[0].id, 'FAILED', 'provider shows no charge', proof(Date.now() + LATER)); late.close();
  assert.equal(fw2.containment.spentToday(w.agentId, Date.now()), 0); assert.equal((await retry('k4')).status, 'EXECUTED');
  assert.equal(fw2.verifyAudit(w.A.auditor, 'orgA').ok, true); fw2.close(); w.fw.close();
});

test('kill -9 INSIDE an open transaction: nothing it wrote survives, the write lock is released, the database stays healthy', async () => {
  const w = mpWorld(); const s = w.session();
  const proc = await launch({ ...base(w, s.id), scenario: 'hold-tx' }); await proc.waitLine('HOLDING');
  const probe = new Db({ path: w.path, busyTimeoutMs: 100 });
  assert.throws(() => probe.exec('BEGIN IMMEDIATE'), /locked|busy/i);                                                   // the lock really is held by the other process
  proc.child.kill('SIGKILL'); await proc.exited;
  assert.doesNotThrow(() => { probe.exec('BEGIN IMMEDIATE'); probe.exec('ROLLBACK'); });                                // released by the death of its owner
  assert.equal(Number(probe.get<any>("SELECT COUNT(*) AS n FROM spend WHERE agent_id='ghost-agent'")!.n), 0);           // the uncommitted write is gone
  assert.equal(String(probe.get<any>('PRAGMA integrity_check')!.integrity_check), 'ok'); probe.close();
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).status, 'EXECUTED'); w.fw.close();
});

test('kill -9 right after commits: every committed audit entry is durable and the chain is intact', async () => {
  const w = mpWorld(); w.session();
  const proc = await launch({ ...base(w, 'x'), scenario: 'commit-then-die', n: 50, orgId: 'orgA' });
  await proc.waitLine('DONE'); await proc.exited; assert.equal(proc.child.signalCode, 'SIGKILL');
  assert.equal(w.fw.audit.query('orgA', { type: 'test.durable' }).length, 50);
  assert.equal(w.fw.verifyAudit(w.A.auditor, 'orgA').ok, true); assert.equal(verifyDatabase(w.path, SECRET).ok, true); w.fw.close();
});

test('kill -9 between authorize and execute: the authorization is still good exactly once; an unused one expires and releases its spend', async () => {
  const w = mpWorld({ limits: { dailySpend: 100 } }); const s = w.session();
  const used = await launch({ ...base(w, s.id), scenario: 'authorize-only', tool: 'issue_refund', args: { customer_id: 7, amount: 40 }, idempotencyKey: 'u1', die: true });
  const token = (await used.waitLine('TOKEN ')).slice(6); await used.exited;
  assert.equal(w.fw.containment.spentToday(w.agentId, Date.now()), 40);
  assert.equal((await w.fw.execute(token, { customer_id: 7, amount: 40 })).status, 'EXECUTED');                          // another process finishes the job
  assert.equal(codes(await w.fw.execute(token, { customer_id: 7, amount: 40 }))[0], 'TOKEN_REPLAYED');
  assert.equal(w.pay.calls.length, 1);
  const unused = await launch({ ...base(w, s.id), scenario: 'authorize-only', tool: 'issue_refund', args: { customer_id: 8, amount: 40 }, idempotencyKey: 'u2', die: true, ttlMs: 300 });
  await unused.waitLine('TOKEN '); await unused.exited;
  assert.equal(w.fw.containment.spentToday(w.agentId, Date.now()), 80);                                                  // reserved by the dead process
  await sleep(500);
  assert.equal((await w.call(s.id, 'issue_refund', { customer_id: 9, amount: 40 }, { idempotencyKey: 'u3' })).status, 'EXECUTED');   // housekeeping reaped it, so 40 fit again
  assert.equal(w.fw.containment.spentToday(w.agentId, Date.now()), 80);
  assert.equal(w.fw.audit.query('orgA', { type: 'execution.expired' }).length, 1); w.fw.close();
});

test('workers killed at random during a payment stream: the database stays consistent (every committed claim has its audit entry, ledger row and reservation)', async () => {
  const w = mpWorld(); const s = w.session();
  const procs = await Promise.all([0, 1, 2, 3].map((i) => launch({ ...base(w, s.id), scenario: 'refunds', n: 120, base: 1000 * (i + 1), payDelayMs: 15 })));
  // two die mid-stream: each has paid at least ten times and none has finished, however fast this computer is
  const paidBy = (p: { child: { pid?: number } }) => w.fw.executions.list('orgA').filter((e) => e.idemKey?.startsWith(`${p.child.pid}-`) && e.state === 'SUCCEEDED').length; for (const end = Date.now() + 60_000; procs.slice(0, 2).some((p) => paidBy(p) < 10);) { assert.ok(Date.now() < end, 'no payments'); await sleep(10); }
  procs[0].child.kill('SIGKILL'); procs[1].child.kill('SIGKILL');
  await Promise.all(procs.map((p) => p.exited));
  await sleep(300);
  const fw2 = fresh(w, { staleExecutionMs: 100 });                                                                         // recovery of whatever the dead ones left in flight
  const db = (fw2.backend as any).db as Db; const today = Date.now();
  assert.equal(String(db.get<any>('PRAGMA integrity_check')!.integrity_check), 'ok'); assert.equal(fw2.verifyAudit(w.A.auditor, 'orgA').ok, true);
  const exec = fw2.executions.list('orgA').filter((e) => e.tool === 'issue_refund');
  assert.ok(exec.length > 150 && exec.length < 4 * 120, `the two killed workers must have died mid-stream (survivors finish 240; got ${exec.length} of a possible 480)`);
  const authorized = fw2.audit.query('orgA', { type: 'decision', tool: 'issue_refund' }).filter((e) => e.data.status === 'AUTHORIZED');
  assert.equal(authorized.length, exec.length, 'a committed claim without its audit entry, or the reverse');               // decision audit + ledger row are ONE unit
  const finished = new Set(fw2.audit.query('orgA', { type: 'execution' }).map((e) => e.data.executionId));
  for (const e of exec) { if (e.state === 'SUCCEEDED' || e.state === 'FAILED') assert.ok(finished.has(e.id), `${e.id} finished without its audit entry`); else assert.ok(!finished.has(e.id), `${e.id} has an outcome audit entry but state ${e.state}`); }
  assert.ok(exec.every((e) => e.state !== 'EXECUTING'), `in-flight executions left unrecovered: ${exec.filter((e) => e.state === 'EXECUTING').length}`);
  const pending = exec.filter((e) => e.state === 'PENDING');                                                                // a worker killed between authorize and execute leaves a still-valid authorization
  assert.ok(pending.length <= 2, `at most one abandoned authorization per killed worker, got ${pending.length}`);
  assert.equal(fw2.containment.spentToday(w.agentId, today), exec.filter((e) => e.state !== 'FAILED').length);              // each refund is 1: reservations (incl. pending) match the ledger exactly
  assert.equal(new Set(exec.map((e) => e.idemKey)).size, exec.length);                                                     // no idempotency key used twice
  assert.ok(exec.filter((e) => e.state === 'UNKNOWN').length <= 2);                                                         // only what the two killed workers had in flight
  // ...and once their tokens expire, abandoned authorizations are reaped and their reservations released
  const later = fresh(w, { now: () => Date.now() + 31_000, staleExecutionMs: 100 }); later.recoverExecutions();
  const after = later.executions.list('orgA').filter((e) => e.tool === 'issue_refund');
  assert.ok(after.every((e) => e.state !== 'PENDING' && e.state !== 'EXECUTING'));
  assert.equal(later.audit.query('orgA', { type: 'execution.expired' }).length, pending.length);
  assert.equal(later.containment.spentToday(w.agentId, today), after.filter((e) => e.state !== 'FAILED').length);
  assert.equal(later.containment.spentToday(w.agentId, today), exec.length - pending.length);
  assert.equal(later.verifyAudit(w.A.auditor, 'orgA').ok, true); later.close();
  fw2.close(); w.fw.close();
});
