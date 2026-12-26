/** Benchmarks the in-memory and SQLite backends. Single process first, then 1/2/4 concurrent processes on one file. */
import { performance } from 'node:perf_hooks';
import { SimulatedAdapter, defaultRules } from '../src/index.ts'; import { Firewall } from '../test/support/agent-client.ts';      // enrolls and signs as a real agent; its signing time is part of the measurement
import { openSqliteBackend } from '../src/sqlite/index.ts';
import { mpWorld, race } from '../test/sqlite/mp.ts';
import { SECRET } from '../test/helpers.ts';
import { tmpDb } from '../test/sqlite/mp.ts';

type Kind = 'memory' | 'sqlite :memory:' | 'sqlite file, synchronous=NORMAL' | 'sqlite file, synchronous=FULL';
async function mk(kind: Kind) {
  const backend = kind === 'memory' ? undefined : openSqliteBackend({ path: kind === 'sqlite :memory:' ? ':memory:' : tmpDb(), key: SECRET, synchronous: kind.endsWith('NORMAL') ? 'NORMAL' : 'FULL' });
  const fw = new Firewall({ signingKey: SECRET, backend, rateLimitPerMinute: 1e9, loopThreshold: 1e9, breakerThreshold: 1e9 });
  fw.registry.createOrg('o', 'Bench', { trustedDomains: ['acme.com'] }); fw.registry.addUser('o', 'admin', 'ORG_ADMIN');
  fw.registerTool('admin', 'o', { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' } });
  fw.registerTool('admin', 'o', { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' } });
  fw.publishPolicy('admin', 'o', defaultRules(), 'bench');
  fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: () => ({ ok: true }) })); fw.registerAdapter(new SimulatedAdapter('pay'));
  const { agentId, apiKey } = fw.registerAgent('admin', 'o', { name: 'bench', grants: { get_customer: {}, issue_refund: { maxAmount: 1000 } } });
  const s = fw.openSession({ orgId: 'o', agentId, userId: 'u', instruction: 'bench' });
  return { fw, apiKey, sid: s.id };
}
const q = (a: number[], p: number) => a[Math.min(a.length - 1, Math.floor(p * a.length))];
async function run(kind: Kind, label: string, n: number, call: (c: Awaited<ReturnType<typeof mk>>, i: number) => Promise<any>) {
  const c = await mk(kind); for (let i = 0; i < Math.min(100, n); i++) await call(c, -i - 1);
  const lat: number[] = []; let blocked = 0; const t0 = performance.now();
  for (let i = 0; i < n; i++) { const a = performance.now(); const r = await call(c, i); lat.push(performance.now() - a); if (r.status === 'DENIED') blocked++; }
  const total = performance.now() - t0; lat.sort((x, y) => x - y); c.fw.close();
  console.log(`${kind.padEnd(32)} ${label.padEnd(34)} n=${String(n).padEnd(6)} p50=${q(lat, 0.5).toFixed(3)}ms p95=${q(lat, 0.95).toFixed(3)}ms p99=${q(lat, 0.99).toFixed(3)}ms  ${Math.round(n / (total / 1000))}/s  unexpected_denials=${blocked}`);
}
console.log(`node ${process.version} ${process.platform}/${process.arch}. node:sqlite is EXPERIMENTAL. Latencies in ms; single process; adapters are in-process simulations.\n`);
const plan: Array<[Kind, number]> = [['memory', 10000], ['sqlite :memory:', 5000], ['sqlite file, synchronous=NORMAL', 1500], ['sqlite file, synchronous=FULL', 400]];
for (const [kind, n] of plan) {
  await run(kind, 'authorize only (read)', n, (c, i) => c.fw.authorize({ apiKey: c.apiKey, sessionId: c.sid, tool: 'get_customer', args: { id: i } }));
  await run(kind, 'full path: read', n, (c, i) => c.fw.submit({ apiKey: c.apiKey, sessionId: c.sid, tool: 'get_customer', args: { id: i } }));
  await run(kind, 'full path: refund (reserve+ledger)', n, (c, i) => c.fw.submit({ apiKey: c.apiKey, sessionId: c.sid, tool: 'issue_refund', args: { customer_id: i, amount: 5 }, idempotencyKey: 'k' + i + '-' + Math.random() }));
  console.log();
}
console.log('Concurrent processes on ONE database file (each process: full-path reads, 100 calls). Throughput = total successful calls / slowest process.');
for (const sync of ['NORMAL', 'FULL']) for (const procs of [1, 2, 4]) {
  const w = mpWorld(); const s = w.session();
  const rs = await race(Array.from({ length: procs }, (_, i) => ({ path: w.path, key: SECRET, apiKey: w.apiKey, sessionId: s.id, scenario: 'reads', n: 100, base: 1000 * i, sync })));
  const ms = Math.max(...rs.map((r) => r.ms)); const ok = rs.reduce((a, r) => a + r.ok, 0);
  console.log(`  synchronous=${sync.padEnd(6)} processes=${procs}  ok=${ok}/${procs * 100}  wall=${ms.toFixed(0)}ms  throughput=${Math.round(ok / (ms / 1000))}/s`); w.fw.close();
}
