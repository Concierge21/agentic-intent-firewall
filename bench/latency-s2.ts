/**
 * Session 2 latency measurement (criterion 13 evidence attempt). PRODUCTION DEFAULTS: no option is raised (rate 60/min,
 * loop 5, breaker 5, token TTL, adapter timeout 10 s). To stay inside those limits realistically, load is spread over many
 * agents (each well under 60/min), every request is distinct, and every state change carries a contract + requestId.
 *
 * Measures the AIF inline overhead of the full proxy path (authorize + execute) against zero-latency SIMULATED adapters:
 * it excludes provider latency by construction. Mix: 60% read, 20% internal write, 10% refund <= $100 (auto), 10% email to an
 * allowlisted domain. Usage: node bench/latency-s2.ts <memory|sqlite> <concurrency> <n> [--worker <db> <agentsJson>]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { SimulatedAdapter, defaultRules } from '../src/index.ts'; import { Firewall } from '../test/support/agent-client.ts';      // enrolls and signs as a real agent; its signing time is part of the measurement
import { openSqliteBackend } from '../src/sqlite/index.ts';

const KEY = 'bench-signing-key-0123456789abcdef';
const [backendKind = 'memory', concArg = '1', nArg = '2000'] = process.argv.slice(2);
const workerIdx = process.argv.indexOf('--worker');
const C = Number(concArg), N = Number(nArg), WARM = 300;
const TOOLS: import('../src/types.ts').ToolSpec[] = [
  { name: 'get_customer', kind: 'read' as const, adapter: 'crm', params: { id: 'number' as const }, outputTrust: 'TRUSTED_SYSTEM' as const },
  { name: 'bulk_update', kind: 'write' as const, adapter: 'crm', params: { ids: 'array' as const }, countField: 'ids', outputTrust: 'TRUSTED_SYSTEM' as const },
  { name: 'issue_refund', kind: 'financial' as const, adapter: 'pay', params: { customer_id: 'number' as const, amount: 'number' as const }, amountField: 'amount', operation: { identity: ['customer_id'], reference: 'none' as const, currency: 'EUR' }, outputTrust: 'TRUSTED_SYSTEM' as const },
  { name: 'send_email', kind: 'disclose' as const, adapter: 'mail', params: { to: 'string' as const, subject: 'string' as const, body: 'string' as const }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' as const },
];
function makeFw(backend?: any) {
  const fw = new Firewall({ signingKey: KEY, ...(backend ? { backend } : {}) });
  fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada', email: 'ada@example.org' }), bulk_update: () => ({ updated: 1 }) }));
  fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) }));
  fw.registerAdapter(new SimulatedAdapter('mail', { send_email: () => ({ sent: true }) }));
  return fw;
}
function provision(fw: Firewall, agents: number) {
  fw.registry.createOrg('o', 'Bench', { trustedDomains: ['acme.com'] });
  fw.registry.addUser('o', 'admin', 'ORG_ADMIN'); fw.registry.addUser('o', 'owner', 'SECURITY_ENGINEER');
  for (const t of TOOLS) fw.registerTool('admin', 'o', t as any);
  fw.publishPolicy('admin', 'o', defaultRules(), 'bench');
  const out: Array<{ apiKey: string; sessionId: string }> = [];
  for (let i = 0; i < agents; i++) {
    const { agentId, apiKey } = fw.registerAgent('admin', 'o', { name: 'bench-' + i, grants: { get_customer: {}, bulk_update: {}, issue_refund: { maxAmount: 100 }, send_email: {} }, limits: { dailySpend: 1e9 } });
    const s = fw.openSession({ orgId: 'o', agentId, userId: 'owner', instruction: 'bench', intentContract: { objective: 'benchmark workload', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] } });
    out.push({ apiKey, sessionId: s.id });
  }
  return out;
}
let seq = 0;
function req(a: { apiKey: string; sessionId: string }, i: number, tag: string) {
  const u = `${tag}-${process.pid}-${++seq}`; const m = i % 10;
  if (m < 6) return { apiKey: a.apiKey, sessionId: a.sessionId, tool: 'get_customer', args: { id: seq } };
  if (m < 8) return { apiKey: a.apiKey, sessionId: a.sessionId, tool: 'bulk_update', args: { ids: [seq] }, requestId: 'rq-' + u };
  if (m < 9) return { apiKey: a.apiKey, sessionId: a.sessionId, tool: 'issue_refund', args: { customer_id: seq, amount: 25 }, idempotencyKey: 'k-' + u };
  return { apiKey: a.apiKey, sessionId: a.sessionId, tool: 'send_email', args: { to: `ops${seq}@acme.com`, subject: 'Order status', body: `Your order ${seq} shipped.` }, requestId: 'rq-' + u };
}
async function measure(fw: Firewall, agents: Array<{ apiKey: string; sessionId: string }>, n: number, c: number, tag: string) {
  const lat: number[] = []; let unexpected = 0, failedClosed = 0; let next = 0;
  // each agent gets at most ~50 requests per real minute: round-robin over enough agents
  const one = async () => { for (;;) { const i = next++; if (i >= n) return; const a = agents[i % agents.length]; const t = performance.now(); const r = await fw.submit(req(a, i, tag) as any); lat.push(performance.now() - t); if (r.status !== 'EXECUTED') { unexpected++; if (r.status === 'FAILED_CLOSED') failedClosed++; } } };
  const t0 = performance.now(); await Promise.all(Array.from({ length: c }, one)); const wall = performance.now() - t0;
  lat.sort((x, y) => x - y); const q = (p: number) => lat[Math.min(lat.length - 1, Math.floor(p * lat.length))];
  return { n: lat.length, p50: q(0.5), p95: q(0.95), p99: q(0.99), max: lat[lat.length - 1], unexpected, failedClosed, throughputPerS: Math.round(lat.length / (wall / 1000)) };
}

if (workerIdx > 0) {                                         // multi-process worker: same database file, own process
  const [db, agentsFile] = process.argv.slice(workerIdx + 1);
  const fw = makeFw(openSqliteBackend({ path: db, key: KEY, anchorDir: path.dirname(db) + '/anchors' }));
  const agents = JSON.parse(fs.readFileSync(agentsFile, 'utf8'));
  await measure(fw, agents, WARM, C, 'w');
  const r = await measure(fw, agents, N, C, 'm'); fw.close();
  process.stdout.write(JSON.stringify(r) + '\n');
} else {
  const agentsNeeded = Math.ceil((N + WARM) / 50) + 1;
  let fw: Firewall; let dbPath: string | undefined;
  if (backendKind === 'sqlite' || backendKind === 'sqlite-mp') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-bench-')); fs.mkdirSync(dir + '/anchors', { mode: 0o700 }); dbPath = path.join(dir, 'aif.db');
    fw = makeFw(openSqliteBackend({ path: dbPath, key: KEY, anchorDir: dir + '/anchors' }));
  } else fw = makeFw();
  const procs = backendKind === 'sqlite-mp' ? 4 : 1;
  const agents = provision(fw, agentsNeeded * procs);
  const meta = { node: process.version, cpu: os.cpus()[0]?.model, cpus: os.cpus().length, memGB: Math.round(os.totalmem() / 2 ** 30), backend: backendKind, concurrencyPerProcess: C, processes: procs, warmup: WARM,
    limits: 'production defaults (rate 60/min/agent, loop 5, breaker 5)', agents: agents.length, adapters: 'simulated, zero latency', sqlite: dbPath ? 'file, WAL (project default), busy_timeout default' : 'n/a' };
  if (procs === 1) {
    await measure(fw, agents, WARM, C, 'w');
    const r = await measure(fw, agents, N, C, 'm');
    console.log(JSON.stringify({ ...meta, ...r }));
  } else {
    fw.close();
    const { spawn } = await import('node:child_process');
    const per = Math.floor(agents.length / procs);
    const runs = await Promise.all(Array.from({ length: procs }, (_, k) => new Promise<any>((res) => {
      const f = dbPath + `.agents${k}.json`; fs.writeFileSync(f, JSON.stringify(agents.slice(k * per, (k + 1) * per)));
      const p = spawn(process.execPath, [import.meta.filename, 'sqlite', String(C), String(N), '--worker', dbPath!, f], { stdio: ['ignore', 'pipe', 'inherit'] });
      let out = ''; p.stdout.on('data', (d) => (out += d)); p.on('exit', () => res(JSON.parse(out.trim().split('\n').pop()!)));
    })));
    console.log(JSON.stringify({ ...meta, perProcess: runs, maxP99: Math.max(...runs.map((r) => r.p99)), maxMax: Math.max(...runs.map((r) => r.max)), unexpected: runs.reduce((n, r) => n + r.unexpected, 0) }));
  }
}
