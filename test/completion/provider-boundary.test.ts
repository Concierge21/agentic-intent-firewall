/**
 * Session 2: provider adapter contract and capability verification (R17RD P1-P4). The providers here are SANDBOX STUBS with
 * deliberately different semantics; a stub's behaviour proves nothing about a real provider (no real provider is certified).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyProvider } from '../../src/provider/verify.ts';
import { world } from '../helpers.ts';

/** A configurable sandbox provider: dedup by key (with retention), body-conflict detection, generation fencing, query API. */
function stub(o: { dedup?: boolean; conflict?: boolean; retentionMs?: number; fencing?: boolean; query?: boolean; loseResponse?: boolean; declared?: 'P1' | 'P2' | 'P3' | 'P4' }) {
  let effects = 0; let maxGen = 0; const seen = new Map<string, { body: string; result: unknown; at: number }>();
  const ad: any = {
    name: 'pay', mode: 'live', providerClass: o.declared, validateResult: () => true,
    async execute(_t: string, args: Record<string, unknown>, ctx: any) {
      await new Promise((r) => setTimeout(r, 5));
      const k = ctx.stableIdempotencyKey as string | undefined; const body = JSON.stringify(args);
      if (o.fencing && typeof ctx.generation === 'number') { if (ctx.generation < maxGen) throw new Error('STALE_GENERATION'); maxGen = ctx.generation; }
      if (o.dedup && k) {
        const prev = seen.get(k);
        if (prev && (o.retentionMs === undefined || Date.now() - prev.at <= o.retentionMs)) { if (o.conflict && prev.body !== body) throw new Error('IDEMPOTENCY_CONFLICT'); return prev.result; }
      }
      effects++; const result = { applied: true, n: effects };
      if (k) seen.set(k, { body, result, at: Date.now() });
      if (o.loseResponse) throw new Error('connection reset after the provider accepted the request');
      return result;
    },
    ...(o.query ? { async queryOutcome(k: string) { return seen.has(k) ? 'APPLIED' : 'NOT_FOUND'; } } : {}),
  };
  return { ad, effects: () => effects };
}
const args = (i: number) => ({ customer_id: i, amount: 5 });

test('verification: an honest idempotent provider verifies as P2, a fencing one as P1, a query-only one as P3', async () => {
  const p2 = stub({ dedup: true, conflict: true }); assert.equal((await verifyProvider(p2.ad, 'issue_refund', args, { effects: p2.effects })).verifiedClass, 'P2');
  const p1 = stub({ dedup: true, conflict: true, fencing: true }); assert.equal((await verifyProvider(p1.ad, 'issue_refund', args, { effects: p1.effects })).verifiedClass, 'P1');
  const p3 = stub({ query: true }); assert.equal((await verifyProvider(p3.ad, 'issue_refund', args, { effects: p3.effects })).verifiedClass, 'P3');
});

test('FALSE P2 declaration: a provider that claims P2 but duplicates verifies as P4, and AIF holds its high-impact operations', async () => {
  const liar = stub({ declared: 'P2' });                                  // claims P2, deduplicates nothing
  const rep = await verifyProvider(liar.ad, 'issue_refund', args, { effects: liar.effects });
  assert.equal(rep.verifiedClass, 'P4'); assert.ok(rep.checks.find((c) => c.name === 'P2.same-key-same-body')!.passed === false);
  const w = world({ adapters: false }); w.fw.attestProviderClass('pay', 'P4', 'reset fixture'); w.fw.registerAdapter(liar.ad);
  w.fw.attestFromVerification(rep);
  const r = await w.refund(w.session().id, 5);
  assert.equal(r.status, 'PENDING_APPROVAL'); assert.ok(r.findings.some((f) => f.code === 'PROVIDER_CLASS_INSUFFICIENT'));
});

test('expired idempotency key: the retention probe records expiry and the provider is NOT verified P2 for that window', async () => {
  const short = stub({ dedup: true, conflict: true, retentionMs: 400 });
  const rep = await verifyProvider(short.ad, 'issue_refund', args, { effects: short.effects }, { retentionProbeMs: 900 });
  assert.equal(rep.verifiedClass, 'P4'); assert.match(rep.checks.find((c) => c.name === 'P2.retention-probe')!.detail, /EXPIRED/);
  const long = stub({ dedup: true, conflict: true, retentionMs: 10_000 });
  const rep2 = await verifyProvider(long.ad, 'issue_refund', args, { effects: long.effects }, { retentionProbeMs: 80 });
  assert.equal(rep2.verifiedClass, 'P2'); assert.equal(rep2.retentionVerifiedMs, 80);
});

test('provider accepted but the response was lost: UNKNOWN, never re-dispatched; reconciliation settles it only from a provider query', async () => {
  const lossy = stub({ dedup: true, conflict: true, query: true, loseResponse: true, declared: 'P3' });
  const w = world({ adapters: false }); w.fw.registerAdapter(lossy.ad); w.fw.attestProviderClass('pay', 'P3', 'stub: query verified');
  const s = w.session();
  const held = await w.refund(s.id, 5, 'lost-1', { requestId: 'req-lost-0001' });            // P3: financial needs a human first
  assert.equal(held.status, 'PENDING_APPROVAL'); w.fw.decideApproval(w.A.approver, 'orgA', held.approvalId!, 'APPROVED', 'ok');
  const r = await w.refund(s.id, 5, 'lost-1', { requestId: 'req-lost-0001', approvalId: held.approvalId });
  assert.equal(r.executionState, 'UNKNOWN'); assert.equal(lossy.effects(), 1);
  const retry = await w.refund(s.id, 5, 'lost-2', { requestId: 'req-lost-0001' });
  assert.ok(retry.findings.some((f) => f.code === 'REQUEST_OUTCOME_UNKNOWN')); assert.equal(lossy.effects(), 1, 'no second dispatch');
  const rec = await w.fw.reconcileUnknown(w.A.admin, 'orgA');
  assert.deepEqual(rec.map((x) => x.result), ['SETTLED_APPLIED']);
  assert.equal(w.fw.backend.intents.journal.get('orgA', 'req-lost-0001')!.state, 'COMPLETED');
});

test('P4 provider with an UNKNOWN outcome stays on manual HOLD; only an authorized human with a note can settle it', async () => {
  const blind = stub({ loseResponse: true });
  const w = world({ adapters: false }); w.fw.registerAdapter(blind.ad); w.fw.attestProviderClass('pay', 'P4', 'stub: nothing verified');
  const s = w.session();
  const held = await w.refund(s.id, 5, 'p4-1', { requestId: 'req-p4-00001' });
  assert.equal(held.status, 'PENDING_APPROVAL', 'P4 financial operations need a human before dispatch');
  w.fw.decideApproval(w.A.approver, 'orgA', held.approvalId!, 'APPROVED', 'ok');
  const r = await w.refund(s.id, 5, 'p4-1', { requestId: 'req-p4-00001', approvalId: held.approvalId });
  assert.equal(r.executionState, 'UNKNOWN');
  assert.deepEqual((await w.fw.reconcileUnknown(w.A.admin, 'orgA')).map((x) => x.result), ['HELD']);
  assert.throws(() => w.fw.resolveExecution(w.A.analyst, 'orgA', w.fw.backend.intents.journal.get('orgA', 'req-p4-00001')!.executionId, 'SUCCEEDED', 'x'), { code: 'FORBIDDEN' });
  assert.equal(w.fw.backend.intents.journal.get('orgA', 'req-p4-00001')!.state, 'UNKNOWN');
});

test('changed operation under the same logical request id is refused before any provider call (any class)', async () => {
  const p = stub({ dedup: true, conflict: true, declared: 'P2' });
  const w = world({ adapters: false }); w.fw.registerAdapter(p.ad);                                 // fixture attestation P2 + declared P2
  const s = w.session();
  assert.equal((await w.refund(s.id, 5, 'c-1', { requestId: 'req-change-01' })).status, 'EXECUTED');
  const changed = await w.refund(s.id, 6, 'c-2', { requestId: 'req-change-01' });
  assert.ok(changed.findings.some((f) => f.code === 'REQUEST_CONFLICT')); assert.equal(p.effects(), 1);
});

test('verification (S33): a provider that returns the SAME answer but applies twice is not P2 (effects are counted, not answers)', async () => {
  let effects = 0; const bodies = new Map<string, string>();
  // detects body conflicts and returns a stable answer, but APPLIES every repeat: only counting effects exposes it
  const sneaky: any = { name: 'pay', mode: 'live', validateResult: () => true, async execute(_t: string, a: any, ctx: any) {
    const k = ctx.stableIdempotencyKey, b = JSON.stringify(a); if (k && bodies.has(k) && bodies.get(k) !== b) throw new Error('IDEMPOTENCY_CONFLICT');
    if (k) bodies.set(k, b); effects++; return { applied: true }; } };
  const rep = await verifyProvider(sneaky, 'issue_refund', args, { effects: () => effects });
  assert.equal(rep.verifiedClass, 'P4'); assert.match(rep.checks[0].detail, /effects=2/); assert.equal(rep.checks[0].passed, false, 'the duplicate-application check itself must fail');
});

test('reconciliation (S34): an UNVERIFIED (P4) adapter is never queried to settle an outcome, even if it offers a query API', async () => {
  const p = stub({ dedup: true, conflict: true, query: true, loseResponse: true, declared: 'P2' });
  const w = world({ adapters: false }); w.fw.registerAdapter(p.ad); w.fw.attestProviderClass('pay', 'P4', 'nothing verified');
  const s = w.session();
  const held = await w.refund(s.id, 5, 'q-1', { requestId: 'req-p4query-1' });
  w.fw.decideApproval(w.A.approver, 'orgA', held.approvalId!, 'APPROVED', 'ok');
  assert.equal((await w.refund(s.id, 5, 'q-1', { requestId: 'req-p4query-1', approvalId: held.approvalId })).executionState, 'UNKNOWN');
  assert.deepEqual((await w.fw.reconcileUnknown(w.A.admin, 'orgA')).map((x) => x.result), ['HELD']);
});
