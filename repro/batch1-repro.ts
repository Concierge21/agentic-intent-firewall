/**
 * Batch 1 vulnerability reproductions. Usage:  node repro/batch1-repro.ts <path-to-core-dir>
 * Uses only the public API that exists both before and after the fix, so the same script is run against the
 * untouched baseline (to demonstrate each flaw) and against the fixed code (to demonstrate each fix).
 */
import path from 'node:path';
const dir = path.resolve(process.argv[2] ?? '.');
const { world } = await import(path.join(dir, 'test/helpers.ts'));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rows: Array<{ id: string; flaw: string; observed: string; verdict: 'VULNERABLE' | 'OK' }> = [];
const rec = (id: string, flaw: string, observed: string, vulnerable: boolean) => rows.push({ id, flaw, observed, verdict: vulnerable ? 'VULNERABLE' : 'OK' });
const sum = (calls: Array<{ args: any }>) => calls.reduce((s, c) => s + Number(c.args.amount), 0);

{ // R1: one approval, many concurrent submissions
  const w = world(); const s = w.session();
  const p = await w.refund(s.id, 750, 'k0'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok');
  await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.refund(s.id, 750, 'race' + i, { approvalId: p.approvalId })));
  rec('R1', 'one human approval, 6 concurrent submissions', `payments executed: ${w.pay.calls.length} (must be 1)`, w.pay.calls.length > 1);
}
{ // R2: one idempotency key, many concurrent submissions
  const w = world(); const s = w.session();
  await Promise.all([1, 2, 3, 4, 5, 6].map(() => w.refund(s.id, 50, 'same-key')));
  rec('R2', 'same idempotency key, 6 concurrent submissions', `payments executed: ${w.pay.calls.length} (must be 1)`, w.pay.calls.length > 1);
}
{ // R3: daily spend limit raced
  const w = world({ limits: { dailySpend: 100 }, fw: { breakerThreshold: 1000 } }); const s = w.session();   // breaker raised so the SPEND LIMIT race is isolated
  await Promise.all([1, 2, 3, 4, 5, 6].map((i) => w.call(s.id, 'issue_refund', { customer_id: i, amount: 60 }, { idempotencyKey: 'sp' + i })));
  rec('R3', 'daily limit 100, 6 concurrent refunds of 60', `total paid: ${sum(w.pay.calls)} (limit 100; exactly one payment of 60 is correct)`, sum(w.pay.calls) > 100);
}
{ // R4: adapter times out but the provider completes later; client retries under a new key
  const w = world({ limits: { dailySpend: 100 }, fw: { adapterTimeoutMs: 30 } }); const s = w.session(); let completed: number[] = [];
  w.fw.registerAdapter({ name: 'pay', mode: 'live', validateResult: () => true, execute: async (_t: string, a: any) => { await sleep(120); completed.push(a.amount); return { refunded: a.amount }; } } as any);
  const r1 = await w.refund(s.id, 60, 'slow-1'); const r2 = await w.refund(s.id, 60, 'slow-2'); await sleep(300);
  rec('R4', 'timeout, then retry with a NEW key (daily limit 100, refund 60)', `first=${r1.status}, retry=${r2.status}; completed at provider: ${completed.length} payments totalling ${completed.reduce((a, b) => a + b, 0)}`, completed.reduce((a, b) => a + b, 0) > 100);
}
{ // R5: one execution token, many concurrent executions
  const w = world(); const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, idempotencyKey: 'x' });
  await Promise.all([1, 2, 3, 4, 5, 6].map(() => w.fw.execute(a.execToken!, { customer_id: 7, amount: 50 })));
  rec('R5', 'one execution token, 6 concurrent executes', `payments executed: ${w.pay.calls.length} (must be 1)`, w.pay.calls.length > 1);
}
{ // R6: an authorization that is never executed must not hold spend forever
  const w = world({ limits: { dailySpend: 100 } }); const s = w.session();
  await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 60 }, idempotencyKey: 'never-run' });
  w.clock.t += 120_000;                                                    // token long expired, never executed
  const r = await w.refund(s.id, 60, 'next');
  rec('R6', 'unused authorization (token expired, never executed) vs daily limit 100', `next refund of 60 -> ${r.status} ${r.findings[0]?.code ?? ''}`.trim(), r.status !== 'EXECUTED');
}
console.log(`core under test: ${dir}`);
for (const r of rows) console.log(`${r.id}  ${r.verdict.padEnd(10)} ${r.flaw}\n      -> ${r.observed}`);
console.log(`SUMMARY: ${rows.filter((r) => r.verdict === 'VULNERABLE').length} of ${rows.length} reproductions show the flaw`);
