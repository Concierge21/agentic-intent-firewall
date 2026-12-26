/**
 * Batch 4 security validation: timeouts, failures and recovery, with deterministic failure injection and MOCK external
 * systems only. What AIF guarantees (its own ledger, reservations, refusals) is kept apart from what only the downstream
 * provider can guarantee (not charging twice). Regression test for a Batch 4 defect: [B4-F4].
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AdapterRejected } from '../../src/index.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world, LATER, proof } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';
import { anchorDirTmp } from '../sqlite/rb.ts';

const codes = (o: { findings: Array<{ code: string }> }) => o.findings.map((f) => f.code);
const sqliteWorld = (extra: Record<string, unknown> = {}) => { const backend = openSqliteBackend({ path: tmpDb(), key: SECRET, anchorDir: anchorDirTmp() }); return Object.assign(world({ ...extra, fw: { ...(extra.fw as object), backend } } as any), { backend }); };
const both = [['memory', (e: Record<string, unknown> = {}) => world(e as any)], ['sqlite', sqliteWorld]] as const;
/** The late answer has been dealt with: AIF wrote it into the audit, whatever it made of it. */
const lateRecorded = async (w: any) => { const n = () => w.fw.audit.query('orgA').filter((e: any) => String(e.type).startsWith('execution.late_result')).length; for (const end = Date.now() + 10_000; !n();) { if (Date.now() > end) throw new Error('the late answer was never recorded'); await new Promise((r) => setTimeout(r, 5)); } };

for (const [name, mk] of both) {
  test(`[B4-F4][${name}] a late provider success that contradicts an administrator's FAILED reconciliation is never discarded: audited, incident raised, the spend counted again`, async () => {
    const w = mk({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 40 } });
    let finish!: (v: unknown) => void; const late = new Promise((r) => (finish = r));
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => late } as any);
    const s = w.session();
    assert.equal((await w.refund(s.id, 80, 'late-1')).executionState, 'UNKNOWN');
    const id = w.fw.executions.list('orgA').find((e) => e.idemKey === 'late-1')!.id;
    w.clock.t += LATER; w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', 'operator believed nothing was charged', proof(w.clock.t));
    assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 0, 'the (wrong) FAILED verdict released the reservation');
    finish({ refunded: 80 }); await lateRecorded(w);
    const conflict = w.fw.audit.query('orgA', { type: 'execution.late_result_conflict' });
    assert.equal(conflict.length, 1, 'the positive evidence is recorded'); assert.equal(conflict[0].data.executionId, id);
    assert.ok(w.fw.backend.incidents.list('orgA').some((i) => i.summary.includes(id) && i.category === 'Execution outcome unknown' && /resolved as FAILED/.test(i.summary)));
    assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 80, 'the money moved: the daily total counts it again');
    w.fw.registerAdapter(w.pay);
    const r2 = await w.refund(s.id, 80, 'late-2');
    assert.ok(codes(r2).includes('DAILY_SPEND_LIMIT'), 'the daily limit reflects reality: a second 80 is refused');
    assert.equal(w.fw.executions.get(id)!.state, 'FAILED', 'the ledger record itself stays terminal; the conflict is in the audit chain and the incident');
    assert.equal(w.fw.audit.verify('orgA').ok, true);
  });

  test(`[${name}] a late success after a SUCCEEDED reconciliation is recorded as confirmation and changes no money`, async () => {
    const w = mk({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 40 } });
    let finish!: (v: unknown) => void; const late = new Promise((r) => (finish = r));
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => late } as any);
    const s = w.session(); await w.refund(s.id, 30, 'late-s');
    const id = w.fw.executions.list('orgA').find((e) => e.idemKey === 'late-s')!.id;
    w.fw.resolveExecution(w.A.admin, 'orgA', id, 'SUCCEEDED', 'provider dashboard shows the refund', proof(w.clock.t));
    finish({ refunded: 30 }); await lateRecorded(w);
    assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 30); assert.equal(w.fw.audit.query('orgA', { type: 'execution.late_result_conflict' }).length, 0);
    assert.equal(w.fw.audit.query('orgA', { type: 'execution.late_result' }).filter((e) => e.data.executionId === id).length, 1);
  });

  test(`[${name}] an uncontested late success settles UNKNOWN as SUCCEEDED (positive evidence), keeps the spend and is audited once`, async () => {
    const w = mk({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 40 } });
    let finish!: (v: unknown) => void; const late = new Promise((r) => (finish = r));
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => late } as any);
    const s = w.session(); assert.equal((await w.refund(s.id, 25, 'late-u')).executionState, 'UNKNOWN');
    const id = w.fw.executions.list('orgA').find((e) => e.idemKey === 'late-u')!.id;
    finish({ refunded: 25 }); await lateRecorded(w);
    assert.equal(w.fw.executions.get(id)!.state, 'SUCCEEDED', 'the late success is evidence the operation happened');
    assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 25);
    assert.equal(w.fw.audit.query('orgA', { type: 'execution.late_result' }).filter((e) => e.data.executionId === id).length, 1);
    assert.equal(w.fw.audit.query('orgA', { type: 'execution.late_result_conflict' }).length, 0);
  });

  test(`[${name}] failures BEFORE the external call: unconfigured integration and a proven rejection release the reservation; nothing is retried`, async () => {
    const w = mk({ limits: { dailySpend: 100 } }); const s = w.session();
    w.pay.handlers.issue_refund = () => { throw new AdapterRejected('validation error at the provider, nothing created'); };
    const r = await w.refund(s.id, 60, 'pre-1'); assert.equal(r.executionState, 'FAILED'); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 0);
    assert.equal(w.pay.calls.length, 1, 'called once, never retried');
    const w2 = mk({ limits: { dailySpend: 100 }, adapters: false }); const s2 = w2.session();
    const r2 = await w2.refund(s2.id, 60, 'pre-2'); assert.ok(codes(r2).includes('INTEGRATION_UNAVAILABLE')); assert.equal(w2.fw.containment.spentToday(w2.agentId, w2.clock.t), 0);
  });

  test(`[${name}] failures DURING the external call (timeout, connection reset, invalid reply) keep UNKNOWN, the reservation and the idempotency key, and block identical retries`, async () => {
    for (const [label, adapter] of [
      ['timeout', { name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => new Promise(() => {}) }],
      ['reset', { name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async () => { throw new Error('ECONNRESET'); } }],
      ['invalid', { name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => false, execute: async () => ({ weird: true }) }],
    ] as const) {
      const w = mk({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 40 } }); const s = w.session();
      w.fw.registerAdapter(adapter as any);
      const r = await w.refund(s.id, 70, 'dur-' + label);
      assert.equal(r.executionState, 'UNKNOWN', label); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 70, label);
      assert.ok(codes(await w.refund(s.id, 70, 'dur-' + label)).includes('DUPLICATE_OPERATION'), 'same key: refused');
      assert.ok(codes(await w.refund(s.id, 70, 'dur2-' + label)).includes('UNRESOLVED_EXECUTION'), 'new key, same operation: refused while unresolved');
      assert.ok(codes(await w.refund(s.id, 40, 'dur3-' + label)).includes('DAILY_SPEND_LIMIT'), 'the unresolved 70 still counts against the limit');
      w.clock.t += 3_600_000; w.fw.recoverExecutions();
      assert.equal(w.fw.executions.list('orgA').find((e) => e.idemKey === 'dur-' + label)!.state, 'UNKNOWN', 'time and recovery do not turn UNKNOWN into anything else');
    }
  });

  test(`[${name}] the reconciliation itself is atomic: if releasing the reservation fails, the verdict is not recorded either`, async () => {
    const w = mk({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 40 } });
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => new Promise(() => {}) } as any);
    const s = w.session(); await w.refund(s.id, 50, 'atom-1');
    const id = w.fw.executions.list('orgA').find((e) => e.idemKey === 'atom-1')!.id;
    const spend = w.fw.backend.spend as any; const orig = spend.release;
    spend.release = () => { throw new Error('injected: disk full while releasing'); };
    w.clock.t += LATER; assert.throws(() => w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', 'checked the provider', proof(w.clock.t)), /injected/);
    spend.release = orig;
    if (name === 'sqlite') {
      assert.equal(w.fw.executions.get(id)!.state, 'UNKNOWN', 'rolled back: still UNKNOWN');
      assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 50);
      assert.equal(w.fw.audit.query('orgA', { type: 'admin.execution.resolved' }).length, 0);
      w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', 'checked the provider', proof(w.clock.t)); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 0);
    } else {
      // LIMITATION (documented since Batch 2): the in-memory backend's tx() has no rollback; the state change happened before the failure
      assert.equal(w.fw.executions.get(id)!.state, 'FAILED', 'LIMITATION: memory backend has no transactional rollback');
    }
  });
}

test('[sqlite] a database lock held by another process makes enforcement fail closed (no adapter call, nothing half-written); after the lock the same request succeeds exactly once', async () => {
  const w = sqliteWorld({ fw: {} }); const s = w.session();
  const { DatabaseSync } = await import('node:sqlite');
  const other = new DatabaseSync(w.backend.db.path); other.exec('PRAGMA busy_timeout=0'); other.exec('BEGIN IMMEDIATE');
  (w.backend.db.raw as any).exec('PRAGMA busy_timeout=150');
  const r = await w.refund(s.id, 20, 'lock-1');
  assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(w.pay.calls.length, 0);
  other.exec('ROLLBACK'); other.close();
  assert.equal(w.fw.executions.list('orgA').length, 0, 'nothing half-written');
  const ok = await w.refund(s.id, 20, 'lock-1'); assert.equal(ok.status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1);
});

test('[sqlite] a write failure while recording the outcome AFTER the provider succeeded is recovered as UNKNOWN (never FAILED), the reservation stays, the retry is refused', async () => {
  const w = sqliteWorld({ limits: { dailySpend: 100 } }); const s = w.session();
  const ledger = w.fw.executions as any; const orig = ledger.transition.bind(ledger);
  ledger.transition = (id: string, to: string, from: string[], now: number, d?: string) => { if (to === 'SUCCEEDED') throw new Error('injected: database unavailable'); return orig(id, to, from, now, d); };
  const r = await w.refund(s.id, 45, 'rec-1');
  assert.equal(w.pay.calls.length, 1, 'the provider DID process it'); assert.notEqual(r.status, 'EXECUTED', 'the result is withheld');
  ledger.transition = orig; w.clock.t += 60_000; w.fw.recoverExecutions();
  const e = w.fw.executions.list('orgA').find((x) => x.idemKey === 'rec-1')!;
  assert.equal(e.state, 'UNKNOWN'); assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t - 60_000), 45);
  assert.ok(codes(await w.refund(s.id, 45, 'rec-2')).includes('UNRESOLVED_EXECUTION'));
  assert.equal(w.pay.calls.length, 1);
});

test('provider guarantees vs AIF guarantees (mock provider with a durable ledger): AIF never retries on its own; whether a second charge can happen after a WRONG reconciliation depends on the provider', async () => {
  // a mock provider that persists charges and, in mode A, deduplicates on a BUSINESS key it controls
  const ledgerA: Array<{ key: string; amount: number }> = []; const ledgerB: Array<{ amount: number }> = [];
  for (const mode of ['A-durable-idempotency', 'B-no-idempotency'] as const) {
    const w = world({ limits: { dailySpend: 1000 }, fw: { adapterTimeoutMs: 40 } }); const s = w.session();
    let respond = false;
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any) => {
      const businessKey = `refund:customer-${a.customer_id}:order-77`;
      if (mode === 'A-durable-idempotency') { if (!ledgerA.some((x) => x.key === businessKey)) ledgerA.push({ key: businessKey, amount: a.amount }); }
      else ledgerB.push({ amount: a.amount });
      if (!respond) await new Promise(() => {});                          // the provider succeeded, but the answer never arrives
      return { refunded: a.amount };
    } } as any);
    const r = await w.refund(s.id, 90, 'pv-1'); assert.equal(r.executionState, 'UNKNOWN');
    assert.ok(codes(await w.refund(s.id, 90, 'pv-2')).includes('UNRESOLVED_EXECUTION'), 'AIF itself never lets the retry through while unresolved');
    const id = w.fw.executions.list('orgA').find((e) => e.idemKey === 'pv-1')!.id;
    w.clock.t += LATER; w.fw.resolveExecution(w.A.admin, 'orgA', id, 'FAILED', 'WRONG: the operator did not check the provider', proof(w.clock.t));   // operator error
    respond = true;
    assert.equal((await w.refund(s.id, 90, 'pv-3')).status, 'EXECUTED', 'after a FAILED verdict AIF allows the operation again (by design)');
  }
  assert.equal(ledgerA.length, 1, 'mode A: the provider deduplicated on its own business key: one charge');
  assert.equal(ledgerB.length, 2, 'LIMITATION (D-2): mode B: the provider charged twice; AIF cannot prevent this once a human resolves wrongly');
});
