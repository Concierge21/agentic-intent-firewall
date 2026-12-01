/**
 * Session 2 (R17RD provider boundary): capability VERIFICATION, never self-declaration.
 *
 * A provider class may only be attested from a VerificationReport produced by running these probes against the provider's
 * SANDBOX through its adapter (synthetic data). The probes observe behaviour, they do not read documentation:
 *   P2  same stable key + same body twice -> exactly one effect and the same result; same key + different body -> refused;
 *       N concurrent identical requests -> one effect.
 *   P1  P2 + a request carrying an OLDER generation after a newer one -> refused, with no effect.
 *   P3  queryOutcome(key) reports APPLIED for an applied request and NOT_FOUND for an unknown key.
 * Anything not demonstrated falls to P4. The report records what was observed, so a reviewer can re-check it.
 * Limitation: a sandbox can differ from production; retention longer than the probe window is NOT verified (recorded).
 */
import type { Adapter } from '../adapters.ts';
import type { ProviderClass } from '../eij.ts';

export interface SandboxObserver { effects(): number }
export interface VerificationReport { adapter: string; tool: string; verifiedClass: ProviderClass; checks: Array<{ name: string; passed: boolean; detail: string }>; retentionVerifiedMs?: number; at: number }
type Exec = (args: Record<string, unknown>, ctx: Record<string, unknown>) => Promise<unknown>;

export async function verifyProvider(adapter: Adapter & { queryOutcome?: (key: string) => Promise<'APPLIED' | 'NOT_FOUND' | 'UNKNOWN'> }, tool: string, mkArgs: (i: number) => Record<string, unknown>, obs: SandboxObserver, o: { concurrency?: number; retentionProbeMs?: number; now?: () => number } = {}): Promise<VerificationReport> {
  const checks: VerificationReport['checks'] = [];
  const run: Exec = (args, ctx) => Promise.resolve(adapter.execute(tool, args, ctx as any));
  const key = (s: string) => 'verify-' + s + '-' + Math.random().toString(36).slice(2, 10);
  const safe = async (p: Promise<unknown>) => { try { return { ok: true as const, v: await p }; } catch (e) { return { ok: false as const, e }; } };

  // P2.1 same key, same body
  const k1 = key('dup'); const e0 = obs.effects();
  const a = await safe(run(mkArgs(1), { stableIdempotencyKey: k1, idempotencyKey: k1 })); const b = await safe(run(mkArgs(1), { stableIdempotencyKey: k1, idempotencyKey: k1 }));
  const dupOk = a.ok && b.ok && obs.effects() - e0 === 1 && JSON.stringify(a.v) === JSON.stringify(b.v);
  checks.push({ name: 'P2.same-key-same-body', passed: dupOk, detail: `effects=${obs.effects() - e0}, results ${a.ok && b.ok && JSON.stringify(a.v) === JSON.stringify(b.v) ? 'equal' : 'differ or failed'}` });
  // P2.2 same key, different body
  const e1 = obs.effects(); const c = await safe(run(mkArgs(2), { stableIdempotencyKey: k1, idempotencyKey: k1 }));
  const conflictOk = !c.ok && obs.effects() === e1;
  checks.push({ name: 'P2.same-key-different-body', passed: conflictOk, detail: c.ok ? 'accepted (no conflict detection)' : `refused, effects added=${obs.effects() - e1}` });
  // P2.3 concurrent identical
  const n = o.concurrency ?? 5; const k2 = key('conc'); const e2 = obs.effects();
  await Promise.all(Array.from({ length: n }, () => safe(run(mkArgs(3), { stableIdempotencyKey: k2, idempotencyKey: k2 }))));
  const concOk = obs.effects() - e2 === 1;
  checks.push({ name: 'P2.concurrent-identical', passed: concOk, detail: `${n} concurrent -> effects=${obs.effects() - e2}` });
  // retention probe (bounded): replay after the probe window
  let retentionVerifiedMs: number | undefined;
  if (dupOk && o.retentionProbeMs) {
    await new Promise((r) => setTimeout(r, o.retentionProbeMs)); const e3 = obs.effects();
    await safe(run(mkArgs(1), { stableIdempotencyKey: k1, idempotencyKey: k1 }));
    const held = obs.effects() === e3; if (held) retentionVerifiedMs = o.retentionProbeMs;
    checks.push({ name: 'P2.retention-probe', passed: held, detail: held ? `deduplicated after ${o.retentionProbeMs} ms` : `key EXPIRED within ${o.retentionProbeMs} ms (duplicate effect)` });
  }
  const p2 = dupOk && conflictOk && concOk && (o.retentionProbeMs === undefined || retentionVerifiedMs !== undefined);
  // P1 generation fencing
  let p1 = false;
  if (p2) {
    const e4 = obs.effects();
    const hi = await safe(run(mkArgs(4), { stableIdempotencyKey: key('g2'), generation: 2 }));
    const lo = await safe(run(mkArgs(5), { stableIdempotencyKey: key('g1'), generation: 1 }));
    p1 = hi.ok && !lo.ok && obs.effects() - e4 === 1;
    checks.push({ name: 'P1.older-generation-refused', passed: p1, detail: `newer ${hi.ok ? 'applied' : 'failed'}, older ${lo.ok ? 'APPLIED (no fencing)' : 'refused'}` });
  }
  // P3 query
  let p3 = false;
  if (adapter.queryOutcome) {
    const qa = await adapter.queryOutcome(k1).catch(() => 'UNKNOWN' as const); const qn = await adapter.queryOutcome(key('never-sent')).catch(() => 'UNKNOWN' as const);
    p3 = qa === 'APPLIED' && qn === 'NOT_FOUND';
    checks.push({ name: 'P3.query-outcome', passed: p3, detail: `applied key -> ${qa}; unknown key -> ${qn}` });
  } else checks.push({ name: 'P3.query-outcome', passed: false, detail: 'adapter offers no queryOutcome' });
  const verifiedClass: ProviderClass = p1 ? 'P1' : p2 ? 'P2' : p3 ? 'P3' : 'P4';
  return { adapter: adapter.name, tool, verifiedClass, checks, retentionVerifiedMs, at: (o.now ?? Date.now)() };
}
