/**
 * Criterion 13, engine-owner topology: ONE engine process (src/owner) and 4 separate client processes with 8 concurrent requests
 * each. Same request mix, limits, agents, warm-up and durability (synchronous=FULL, WAL, rollback anchor) as
 * bench/latency-s2.ts "sqlite-mp 8 1000"; adapters are simulated at zero latency. Latency is measured in the CLIENT process around
 * submit(), so the socket is included. It does NOT measure four engines on one database file: that is latency-s2.ts.
 *   node bench/latency-owner.ts [concurrency=8] [n per client=1000] [clients=4]
 */
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { performance } from 'node:perf_hooks'; import { spawn } from 'node:child_process';
import { SimulatedAdapter, defaultRules } from '../src/index.ts'; import { Firewall } from '../test/support/agent-client.ts';      // enrolls and signs as a real agent; its signing time is part of the measurement
import { openSqliteBackend } from '../src/sqlite/index.ts';
import { serveEngine } from '../src/owner/server.ts'; import { SocketAgent as EngineClient } from '../test/support/socket-agent.ts';

const WARM = 300; let seq = 0;
type A = { apiKey: string; sessionId: string };
function req(a: A, i: number, tag: string): any {
  const u = `${tag}-${process.pid}-${++seq}`; const m = i % 10; const b = { apiKey: a.apiKey, sessionId: a.sessionId };
  if (m < 6) return { ...b, tool: 'get_customer', args: { id: seq } };
  if (m < 8) return { ...b, tool: 'bulk_update', args: { ids: [seq] }, requestId: 'rq-' + u };
  if (m < 9) return { ...b, tool: 'issue_refund', args: { customer_id: seq, amount: 25 }, idempotencyKey: 'k-' + u };
  return { ...b, tool: 'send_email', args: { to: `ops${seq}@acme.com`, subject: 'Order status', body: `Your order ${seq} shipped.` }, requestId: 'rq-' + u };
}
async function measure(e: EngineClient, agents: A[], n: number, c: number, tag: string) {
  const lat: number[] = []; let unexpected = 0, next = 0; const t0 = performance.now();
  await Promise.all(Array.from({ length: c }, async () => { for (;;) { const i = next++; if (i >= n) return; const t = performance.now(); const r = await e.submit(req(agents[i % agents.length], i, tag)); lat.push(performance.now() - t); if (r.status !== 'EXECUTED') unexpected++; } }));
  const wall = performance.now() - t0; lat.sort((x, y) => x - y); const q = (p: number) => lat[Math.min(lat.length - 1, Math.floor(p * lat.length))];
  return { n: lat.length, p50: q(0.5), p95: q(0.95), p99: q(0.99), max: lat.at(-1)!, unexpected, throughputPerS: Math.round(lat.length / (wall / 1000)) };
}
if (process.argv[2] === '--client') {
  const [sock, file, c, n] = process.argv.slice(3); const agents = JSON.parse(fs.readFileSync(file, 'utf8')); const e = new EngineClient(sock);
  await measure(e, agents, WARM, Number(c), 'w'); process.stdout.write(JSON.stringify(await measure(e, agents, Number(n), Number(c), 'm')) + '\n'); await e.close();
} else {
  const C = Number(process.argv[2] ?? 8), N = Number(process.argv[3] ?? 1000), P = Number(process.argv[4] ?? 4);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-bench-owner-')); fs.mkdirSync(dir + '/anchors', { mode: 0o700 }); fs.mkdirSync(dir + '/run', { mode: 0o700 });
  const key = 'bench-signing-key-0123456789abcdef'; const here: string[] = []; const fw = new Firewall({ signingKey: key, agentIsolation: { exception: { agents: here, until: Date.now() + 3_600_000, reason: 'measurement with simulated systems only', readsNothingElse: true } }, backend: openSqliteBackend({ path: dir + '/aif.db', key, anchorDir: dir + '/anchors' }) });
  const own_ = fw.registerAgent.bind(fw); fw.registerAgent = ((...a: Parameters<typeof own_>) => { const r = own_(...a); here.push(r.agentId); return r; }) as typeof fw.registerAgent;
  fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada' }), bulk_update: (a: any) => ({ updated: a.ids?.length ?? 0 }) }));
  fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) })); fw.registerAdapter(new SimulatedAdapter('mail', { send_email: () => ({ sent: true }) }));
  fw.registry.createOrg('o', 'Bench', { trustedDomains: ['acme.com'] }); fw.registry.addUser('o', 'admin', 'ORG_ADMIN'); fw.registry.addUser('o', 'owner', 'SECURITY_ENGINEER');
  const T = { outputTrust: 'TRUSTED_SYSTEM' as const };
  for (const t of [{ name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, ...T }, { name: 'bulk_update', kind: 'write', adapter: 'crm', params: { ids: 'array' }, countField: 'ids', ...T },
    { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' }, ...T }, { name: 'send_email', kind: 'disclose', adapter: 'mail', params: { to: 'string', subject: 'string', body: 'string' }, destinationField: 'to', ...T }]) fw.registerTool('admin', 'o', t as any);
  fw.publishPolicy('admin', 'o', defaultRules(), 'bench');
  const per = Math.ceil((N + WARM) / 50) + 1; const sock = dir + '/run/engine.sock'; const own = await serveEngine(fw, { socketPath: sock });
  const files = Array.from({ length: P }, (_, k) => { const as: A[] = Array.from({ length: per }, (_, i) => { const { agentId, apiKey } = fw.registerAgent('admin', 'o', { name: `b-${k}-${i}`, grants: { get_customer: {}, bulk_update: {}, issue_refund: { maxAmount: 100 }, send_email: {} }, limits: { dailySpend: 1e9 } }); return { apiKey, sessionId: fw.openSession({ orgId: 'o', agentId, userId: 'owner', instruction: 'bench', intentContract: { objective: 'benchmark workload', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] } }).id }; }); const f = `${dir}/agents${k}.json`; fs.writeFileSync(f, JSON.stringify(as), { mode: 0o600 }); return f; });
  const cpu0 = process.cpuUsage(); const runs = await Promise.all(files.map((f) => new Promise<any>((ok) => { const p = spawn(process.execPath, ['--no-warnings', import.meta.filename, '--client', sock, f, String(C), String(N)], { stdio: ['ignore', 'pipe', 'inherit'] }); let out = ''; p.stdout.on('data', (d) => (out += d)); p.on('exit', () => ok(JSON.parse(out.trim().split('\n').pop()!))); })));
  const cpu = process.cpuUsage(cpu0); const v = fw.verifyAudit('admin', 'o'); await own.close(); fw.close();
  console.log(JSON.stringify({ topology: 'engine-owner', node: process.version, cpu: os.cpus()[0]?.model, cpus: os.cpus().length, clients: P, concurrencyPerClient: C, warmup: WARM, sqlite: 'file, WAL, synchronous=FULL, anchor on', adapters: 'simulated, zero latency', perClient: runs, maxP50: Math.max(...runs.map((r) => r.p50)), maxP95: Math.max(...runs.map((r) => r.p95)), maxP99: Math.max(...runs.map((r) => r.p99)), maxMax: Math.max(...runs.map((r) => r.max)), throughputPerS: runs.reduce((n, r) => n + r.throughputPerS, 0), unexpected: runs.reduce((n, r) => n + r.unexpected, 0), engineCpuMs: Math.round((cpu.user + cpu.system) / 1000), auditChainOk: (v as any).ok }));
}
