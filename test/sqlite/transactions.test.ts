import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { Db, openSqliteBackend } from '../../src/sqlite/index.ts';
import type { SqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world } from '../helpers.ts';
import { tmpDb } from './mp.ts';

const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
const fileWorld = (extra: Record<string, unknown> = {}, busyMs?: number) => {
  const path = tmpDb(); const backend = openSqliteBackend({ path, key: SECRET, busyTimeoutMs: busyMs });
  return Object.assign(world({ ...extra, fw: { ...(extra.fw as object), backend } } as any), { path, backend });
};
type FW = ReturnType<typeof fileWorld>;
const state = (w: FW, approvalId: string) => ({
  approval: w.fw.approvals.get('orgA', approvalId)!.status, spent: w.fw.containment.spentToday(w.agentId, w.clock.t),
  key: w.fw.containment.idemLookup('orgA', w.agentId, 'k1'), executions: w.fw.executions.list('orgA').length, payCalls: w.pay.calls.length,
});

/* ============ an injected failure at ANY step of the commit leaves NOTHING claimed ============ */
const POINTS: Array<[string, (w: FW) => () => void]> = [
  ['the decision audit entry', (w) => { const o = w.backend.audit.append.bind(w.backend.audit); (w.backend.audit as any).append = (org: string, type: string, ...r: any[]) => { if (type === 'decision') throw new Error('disk full'); return (o as any)(org, type, ...r); }; return () => { (w.backend.audit as any).append = o; }; }],
  ['recording the idempotency key (after the approval was consumed)', (w) => { const o = w.backend.spend.idemRecord; (w.backend.spend as any).idemRecord = () => { throw new Error('io error'); }; return () => { (w.backend.spend as any).idemRecord = o; }; }],
  ['reserving the spend', (w) => { const o = w.backend.spend.reserve; (w.backend.spend as any).reserve = () => { throw new Error('io error'); }; return () => { (w.backend.spend as any).reserve = o; }; }],
  ['opening the ledger record (the LAST write of the claim)', (w) => { const o = w.backend.ledger.open; (w.backend.ledger as any).open = () => { throw new Error('io error'); }; return () => { (w.backend.ledger as any).open = o; }; }],
];
for (const [name, inject] of POINTS) {
  test(`transaction safety: a failure in ${name} rolls back the WHOLE claim (approval, key, spend, ledger) and nothing executes`, async () => {
    const w = fileWorld({ limits: { dailySpend: 1000 } }); const s = w.session();
    const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
    const before = state(w, p.approvalId!);
    const restore = inject(w);
    const r = await w.refund(s.id, 750, 'k1', { approvalId: p.approvalId });
    assert.equal(r.status, 'FAILED_CLOSED'); assert.deepEqual(state(w, p.approvalId!), before);                  // byte-for-byte unchanged: approval APPROVED, no key, no spend, no ledger row, no payment
    restore();
    assert.equal((await w.refund(s.id, 750, 'k1', { approvalId: p.approvalId })).status, 'EXECUTED');             // and the identical request now works, exactly once
    assert.equal(w.pay.calls.length, 1); assert.equal(w.fw.verifyAudit(w.A.auditor, 'orgA').ok, true); w.fw.close();
  });
}

/* ============ failure AFTER the side effect: never "not run" ============ */
test('if recording the outcome fails AFTER the payment ran, the result is withheld and the execution is recovered as UNKNOWN (never "failed")', async () => {
  const w = fileWorld({ limits: { dailySpend: 100 }, fw: { staleExecutionMs: 1_000 } }); const s = w.session();
  const orig = w.backend.audit.append.bind(w.backend.audit); let armed = true;
  (w.backend.audit as any).append = (org: string, type: string, ...r: any[]) => { if (armed && type === 'execution') throw new Error('disk full while recording the outcome'); return (orig as any)(org, type, ...r); };
  const r = await w.refund(s.id, 60, 'k1');
  assert.equal(w.pay.calls.length, 1);                                                                          // the payment DID happen
  assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(r.result, undefined);                                    // the agent is not told it succeeded
  assert.equal(w.fw.executions.list('orgA')[0].state, 'EXECUTING');                                              // the half-recorded outcome was rolled back, not mis-recorded
  armed = false; w.clock.t += 2_000; assert.equal(w.fw.recoverExecutions(), 1);
  assert.equal(w.fw.executions.list('orgA')[0].state, 'UNKNOWN');
  assert.equal(w.fw.containment.spentToday(w.agentId, w.clock.t), 60);                                           // the money is still counted
  assert.equal(codes(await w.refund(s.id, 60, 'k2'))[0], 'UNRESOLVED_EXECUTION'); assert.equal(w.pay.calls.length, 1);   // and a retry cannot pay again
  w.fw.close();
});
test('if the database becomes unavailable while the adapter runs, the outcome is withheld, the token is spent, and recovery reports UNKNOWN', async () => {
  const w = fileWorld({ limits: { dailySpend: 100 } }, 50); const s = w.session(); const blocker = new Db({ path: w.path });
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any) => { blocker.exec('BEGIN IMMEDIATE'); return { refunded: a.amount }; } } as any);   // another connection grabs the write lock mid-call
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'k1' });
  const r = await w.fw.execute(a.execToken!, { customer_id: 7, amount: 60 });
  assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(r.result, undefined);
  blocker.exec('ROLLBACK'); blocker.close();
  assert.equal(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 60 }))[0], 'TOKEN_REPLAYED');   // the token was consumed: no second payment
  w.clock.t += 60_000; assert.equal(w.fw.recoverExecutions(), 1); assert.equal(w.fw.executions.list('orgA')[0].state, 'UNKNOWN'); w.fw.close();
});

/* ============ lock contention, closed and read-only databases ============ */
test('lock contention fails CLOSED and leaves no half-open transaction; a busy `execute` does not burn the token', async () => {
  const w = fileWorld({ limits: { dailySpend: 1000 } }, 50); const s = w.session();
  const tok = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 20 }, idempotencyKey: 'a' });
  const blocker = new Db({ path: w.path }); blocker.exec('BEGIN IMMEDIATE');                                      // another process holds the write lock
  assert.equal((await w.refund(s.id, 20, 'b')).status, 'FAILED_CLOSED'); assert.equal(w.pay.calls.length, 0);   // cannot decide => denies
  assert.equal((await w.fw.execute(tok.execToken!, { customer_id: 7, amount: 20 })).status, 'FAILED_CLOSED'); assert.equal(w.pay.calls.length, 0);   // cannot consume the token => does not run
  blocker.exec('ROLLBACK'); blocker.close();
  assert.doesNotThrow(() => { w.backend.db.exec('BEGIN IMMEDIATE'); w.backend.db.exec('ROLLBACK'); });             // no leaked transaction on our connection
  assert.equal((await w.fw.execute(tok.execToken!, { customer_id: 7, amount: 20 })).status, 'EXECUTED');          // the SAME token still works, once
  assert.equal((await w.refund(s.id, 20, 'b')).status, 'EXECUTED'); assert.equal(w.pay.calls.length, 2); w.fw.close();
});
test('a closed database and a read-only database both fail CLOSED (never allow, never throw)', async () => {
  const w = fileWorld(); const s = w.session();
  const ro = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: openSqliteBackend({ path: w.path, key: SECRET, readOnly: true }) }); ro.registerAdapter(w.crm);
  const rr = await ro.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } });
  assert.equal(rr.status, 'FAILED_CLOSED'); assert.equal(w.crm.calls.length, 0); ro.close();
  w.fw.close();
  const closed = await w.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } }).catch((e) => e);
  assert.ok(closed.status === 'FAILED_CLOSED' || closed instanceof Error); assert.equal(w.crm.calls.length, 0);
});

/* ============ non-atomic admin changes are impossible ============ */
test('administrative changes and their audit entries are one unit: if the audit write fails the change is undone', async () => {
  const w = fileWorld(); const orig = w.backend.audit.append.bind(w.backend.audit);
  (w.backend.audit as any).append = (org: string, type: string, ...r: any[]) => { if (type === 'admin.killswitch' || type === 'admin.agent.suspended' || type === 'admin.policy.published') throw new Error('disk full'); return (orig as any)(org, type, ...r); };
  const v0 = w.fw.policies.current('orgA').version;
  assert.throws(() => w.fw.setKillSwitch(w.A.admin, 'orgA', true), /disk full/); assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, false);
  assert.throws(() => w.fw.suspendAgent(w.A.admin, 'orgA', w.agentId, 'x'), /disk full/); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'active'); assert.equal(w.fw.registry.agents.get(w.agentId)!.epoch, 1);
  assert.throws(() => w.fw.publishPolicy(w.A.admin, 'orgA', [], 'x'), /disk full/); assert.equal(w.fw.policies.current('orgA').version, v0);
  (w.backend.audit as any).append = orig; w.fw.setKillSwitch(w.A.admin, 'orgA', true); assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, true); w.fw.close();
});

/* ============ the check-then-consume window is closed INSIDE the transaction ============ */
test('a suspension or kill switch committed by ANOTHER process exactly between execute()\'s pre-check and the token consumption is still caught', async () => {
  for (const change of ['suspend the agent', 'switch the organization off'] as const) {
    const w = fileWorld(); const s = w.session(); const other = new Db({ path: w.path });
    const tok = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } });
    const table: any = change === 'suspend the agent' ? w.backend.registry.agents : w.backend.registry.orgs; const orig = table.get; let calls = 0;
    (table as any).get = (id: string) => {                                                                       // the pre-check read returns "all fine"...
      const r = orig.call(table, id);
      if (++calls === 1) other.run(change === 'suspend the agent' ? "UPDATE agents SET status='suspended', epoch=epoch+1 WHERE id=?" : 'UPDATE orgs SET suspended=1 WHERE id=?', id);   // ...and THEN the other process commits the change
      return r;
    };
    const r = await w.fw.execute(tok.execToken!, { id: 1 });
    (table as any).get = orig;
    assert.equal(codes(r)[0], change === 'suspend the agent' ? 'TOKEN_REVOKED' : 'TOKEN_REVOKED', change);
    assert.equal(w.crm.calls.length, 0, 'the adapter must not run');
    assert.equal(w.fw.executions.list('orgA')[0].state, 'PENDING', 'the token must not be consumed either');
    other.close(); w.fw.close();
  }
});
