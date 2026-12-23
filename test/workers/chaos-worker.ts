/**
 * Batch 4 chaos worker: a random concurrent workload against the SHARED SQLite database, through the real engine.
 * Usage: node chaos-worker.ts '<json config>'. Prints READY, waits for cfg.goFile, runs cfg.iterations random operations, prints RESULT.
 * The mock provider (pay adapter) appends every call it receives to cfg.ledgerFile BEFORE answering (its own durable record).
 * Some calls hang past the adapter timeout (outcome UNKNOWN). The parent may kill this process at any moment (kill -9).
 */
import fs from 'node:fs';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';

const cfg = JSON.parse(process.argv[2]);
let seed = cfg.seed >>> 0; const rnd = (n: number) => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed % n; };
const backend = openSqliteBackend({ path: cfg.path, key: cfg.key, anchorDir: cfg.anchorDir, busyTimeoutMs: 20_000 });
const fw = new Firewall({ signingKey: cfg.key, backend, adapterTimeoutMs: 120, loopThreshold: 1_000_000, breakerThreshold: 1_000_000, autoSuspendSeverities: [], staleExecutionMs: 600_000 });
fw.attestProviderClass('pay', 'P2', 'test fixture: stub double, not a provider evaluation');
fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any, ctx: any) => {
  fs.appendFileSync(cfg.ledgerFile, JSON.stringify({ executionId: ctx.executionId, amount: a.amount, pid: process.pid }) + '\n');
  const r = rnd(100);
  if (r < 6) await new Promise((x) => setTimeout(x, 400));            // answers after the timeout: UNKNOWN (and a late success)
  else if (r < 30) await new Promise((x) => setTimeout(x, rnd(5)));
  return { refunded: a.amount };
} } as any);
for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n, { get_customer: (a) => ({ id: a.id }) }));
process.stdout.write('READY\n');
while (!fs.existsSync(cfg.goFile)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
const stats: Record<string, number> = {}; const bump = (k: string) => (stats[k] = (stats[k] ?? 0) + 1);
const tokens: Array<{ t: string; args: any }> = [];
const req = (args: any, extra: Record<string, unknown> = {}) => fw.authorize({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: 'issue_refund', args, ...extra } as any);
for (let i = 0; i < cfg.iterations; i++) {
  const op = rnd(100);
  try {
    if (op < 50) {                                                   // refund under a key from a SHARED pool; 1 in 10 reuses a key with other args
      const k = rnd(cfg.keyPool); const amount = 1 + (k % 9) + (rnd(10) === 0 ? 20 : 0);
      const a = await req({ customer_id: 100 + k, amount }, { idempotencyKey: 'ck-' + k });
      bump('authz:' + (a.status === 'AUTHORIZED' ? 'ok' : a.status === 'EXECUTED' && (a.reasons ?? []).some((x: string) => x.startsWith('REQUEST_REPLAYED')) ? 'REPLAYED' : a.findings[0]?.code ?? `${a.status}-nocode`));
      if (a.execToken) {
        const x = rnd(10);
        if (x < 8) bump('exec:' + (await fw.execute(a.execToken, { customer_id: 100 + k, amount })).status);
        else if (x < 9) { const [p, q] = await Promise.all([fw.execute(a.execToken, { customer_id: 100 + k, amount }), fw.execute(a.execToken, { customer_id: 100 + k, amount })]); bump('double:' + p.status + '/' + q.status); }
        else tokens.push({ t: a.execToken, args: { customer_id: 100 + k, amount } });   // keep it for a later replay (or abandon it)
      }
    } else if (op < 65) {                                            // use one of the pre-approved approvals (each must pay at most once, ever)
      const which = rnd(cfg.approvals.length), apr = cfg.approvals[which], amount = 150 + which;   // each approval has its own amount: an identical call would find the previous approval (AUD-8)
      const a = await req({ customer_id: 7, amount }, { idempotencyKey: `apr-use-${process.pid}-${i}`, approvalId: apr });
      bump('apr:' + (a.execToken ? 'authorized' : a.findings.map((f) => f.code).filter((c) => c !== 'POLICY')[0]));
      if (a.execToken) bump('aprexec:' + (await fw.execute(a.execToken, { customer_id: 7, amount })).status);
    } else if (op < 80 && tokens.length) {                           // replay a token this process already holds (maybe also used elsewhere)
      const tk = tokens[rnd(tokens.length)]; const rr = await fw.execute(tk.t, tk.args); bump('replay:' + (rr.findings[0]?.code ?? rr.status));
    } else {
      bump('read:' + (await fw.submit({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: 'get_customer', args: { id: rnd(1000) } } as any)).status);
    }
  } catch (e) { bump('error:' + String((e as Error).message).slice(0, 40)); }
}
await new Promise((x) => setTimeout(x, 450));                         // let late answers land
process.stdout.write('RESULT ' + JSON.stringify({ ok: true, stats }) + '\n');
fw.close(); process.exit(0);
