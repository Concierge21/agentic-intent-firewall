import { performance } from 'node:perf_hooks';
import { SimulatedAdapter, defaultRules } from '../src/index.ts'; import { Firewall } from '../test/support/agent-client.ts';      // enrolls and signs as a real agent; its signing time is part of the measurement

const N = Number(process.env.N ?? 20000);
const fw = new Firewall({ signingKey: 'bench-signing-key-0123456789abcdef', rateLimitPerMinute: 1e9, loopThreshold: 1e9, breakerThreshold: 1e9 });
fw.registry.createOrg('o', 'Bench', { trustedDomains: ['acme.com'] });
fw.registry.addUser('o', 'admin', 'ORG_ADMIN');
fw.registerTool('admin', 'o', { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' } });
fw.registerTool('admin', 'o', { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' } });
fw.publishPolicy('admin', 'o', defaultRules(), 'bench');
fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: () => ({ ok: true }) }));
fw.registerAdapter(new SimulatedAdapter('pay'));
const { agentId, apiKey } = fw.registerAgent('admin', 'o', { name: 'bench', grants: { get_customer: {}, issue_refund: { maxAmount: 1000 } } });
const s = fw.openSession({ orgId: 'o', agentId, userId: 'u', instruction: 'bench' });

async function run(label: string, mk: (i: number) => { tool: string; args: Record<string, unknown>; idempotencyKey?: string }, exec: boolean) {
  const lat: number[] = []; let errors = 0;
  for (let i = 0; i < 500; i++) await fw.authorize({ apiKey, sessionId: s.id, ...mk(-i - 1) });          // warm-up
  const t0 = performance.now();
  for (let i = 0; i < N; i++) {
    const a = performance.now();
    const r = exec ? await fw.submit({ apiKey, sessionId: s.id, ...mk(i) }) : await fw.authorize({ apiKey, sessionId: s.id, ...mk(i) });
    lat.push(performance.now() - a);
    if (r.decision === 'BLOCK') errors++;
  }
  const total = performance.now() - t0; lat.sort((x, y) => x - y);
  const q = (p: number) => lat[Math.min(lat.length - 1, Math.floor(p * lat.length))];
  console.log(`${label.padEnd(44)} n=${N}  p50=${q(0.5).toFixed(3)}ms  p95=${q(0.95).toFixed(3)}ms  p99=${q(0.99).toFixed(3)}ms  throughput=${Math.round(N / (total / 1000))}/s  unexpected_blocks=${errors}`);
}
console.log(`node ${process.version} | ${process.platform}/${process.arch} | single process, in-memory stores, HMAC-signed hash-chained audit on every call\n`);
await run('authorize only: read (policy+risk+audit)', (i) => ({ tool: 'get_customer', args: { id: i } }), false);
await run('authorize only: refund $50 (+idempotency)', (i) => ({ tool: 'issue_refund', args: { customer_id: i, amount: 50 }, idempotencyKey: 'k' + i + Math.random() }), false);
await run('full proxy path: authorize+token verify+adapter', (i) => ({ tool: 'get_customer', args: { id: i } }), true);
