// Session 3, Part 14: declared capability vs observed capability for P1 and P3 claims (synthetic providers only; a passing
// stub proves the harness, never a real provider).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyProvider } from '../../src/provider/verify.ts';

const args = (i: number) => ({ customer_id: i, amount: 5 });
function provider(o: { declared?: string; dedup?: boolean; fencing?: boolean; query?: (key: string, applied: Set<string>) => string }) {
  let effects = 0; const seen = new Map<string, unknown>(); const bodies = new Map<string, string>(); const applied = new Set<string>(); let maxGen = 0;
  const ad: any = { name: 'pay', mode: 'live', providerClass: o.declared, validateResult: () => true,
    async execute(_t: string, a: any, ctx: any) {
      const k = ctx.stableIdempotencyKey;
      if (o.fencing && typeof ctx.generation === 'number') { if (ctx.generation < maxGen) throw new Error('STALE_GENERATION'); maxGen = ctx.generation; }
      if (o.dedup && k && seen.has(k)) { if (bodies.get(k) !== JSON.stringify(a)) throw new Error('IDEMPOTENCY_CONFLICT'); return seen.get(k); }
      effects++; const r = { applied: true, n: effects }; if (k) { seen.set(k, r); bodies.set(k, JSON.stringify(a)); applied.add(k); } return r; } };
  if (o.query) ad.queryOutcome = async (k: string) => o.query!(k, applied);
  return { ad, effects: () => effects };
}
const check = (rep: any, name: string) => rep.checks.find((c: any) => c.name === name);

test('FALSE P1 claim: an idempotent provider that declares P1 but does not fence older generations verifies as P2, not P1', async () => {
  const p = provider({ declared: 'P1', dedup: true });
  const rep = await verifyProvider(p.ad, 'issue_refund', args, { effects: p.effects });
  assert.equal(rep.verifiedClass, 'P2'); assert.equal(check(rep, 'P1.older-generation-refused').passed, false);
  assert.match(check(rep, 'P1.older-generation-refused').detail, /APPLIED \(no fencing\)/);
});

test('FALSE P3 claim: a query API that always answers APPLIED (or always NOT_FOUND) is not trusted; the provider stays P4', async () => {
  for (const [label, q] of [['always APPLIED', () => 'APPLIED'], ['always NOT_FOUND', () => 'NOT_FOUND']] as const) {
    const p = provider({ declared: 'P3', query: q });
    const rep = await verifyProvider(p.ad, 'issue_refund', args, { effects: p.effects });
    assert.equal(rep.verifiedClass, 'P4', label); assert.equal(check(rep, 'P3.query-outcome').passed, false, label);
  }
  const honest = provider({ declared: 'P3', query: (k, applied) => (applied.has(k) ? 'APPLIED' : 'NOT_FOUND') });
  assert.equal((await verifyProvider(honest.ad, 'issue_refund', args, { effects: honest.effects })).verifiedClass, 'P3', 'an honest query-only provider is P3');
});

test('P4 fallback: no declaration, no deduplication, no query API verifies as P4', async () => {
  const p = provider({});
  const rep = await verifyProvider(p.ad, 'issue_refund', args, { effects: p.effects });
  assert.equal(rep.verifiedClass, 'P4'); assert.ok(rep.checks.every((c: any) => c.passed === false || c.name.startsWith('P2.same-key-different')));
});
