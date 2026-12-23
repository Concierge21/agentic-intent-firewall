/**
 * HTTP path benchmark (Batch 3): memory and SQLite (synchronous=FULL), keep-alive client on loopback, one process.
 *   node --no-warnings bench/bench-http.ts
 * Measures the full HTTP path (parse, authenticate, validate, engine, audit, respond) for: health; an authenticated admin
 * read (token verification); agent authorize (read tool); agent submit (read tool, adapter call); agent submit of a
 * refund (financial: idempotency + spend reservation + ledger). Simulated adapters; a sandbox VM disk. NOT a production claim.
 */
import http from 'node:http';
import os from 'node:os';
import { apiWorld, enrollOverHttp, signed } from '../test/http/harness.ts';

const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
let held: import('../test/support/agent-client.ts').Held;
function req(base: string, method: string, path: string, token?: string, body?: unknown): Promise<number> {
  const u = new URL(base); const b = body === undefined ? undefined : JSON.stringify(body); if (path.startsWith('/v1/agent/')) token = signed(held, method, path, b ?? '');
  return new Promise((res, rej) => {
    const r = http.request({ host: u.hostname, port: u.port, method, path, agent, headers: { ...(token ? { authorization: 'Bearer ' + token } : {}), ...(b ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(b)) } : {}) } }, (s) => { s.resume(); s.on('end', () => res(s.statusCode ?? 0)); });
    r.on('error', rej); if (b) r.write(b); r.end();
  });
}
const pct = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };
console.log(`environment: node ${process.version}, ${os.cpus().length} vCPU (${os.cpus()[0]?.model.trim()}), ${os.platform()}/${os.arch()}; database files in ${os.tmpdir()}`);
for (const backend of ['memory', 'sqlite'] as const) {
  const w = await apiWorld({ backend, limits: { perMinute: 1e9 } });
  const tok = await w.login('auditorA'); await w.login('adminA'); const sid = await w.openSession(); held = (await enrollOverHttp(w.base, w.fw.issueAgentTicket('ownerA', 'orgA', sid).ticket)).h!; held.skew = held.c.issuedAt - Date.now();
  const n = backend === 'memory' ? 1000 : 300;
  const cases: Array<[string, (i: number) => Promise<number>, number]> = [
    ['GET /v1/health', () => req(w.base, 'GET', '/v1/health'), 200],
    ['GET /v1/auth/session (admin token)', () => req(w.base, 'GET', '/v1/auth/session', tok), 200],
    ['POST /v1/agent/authorize (read)', (i) => req(w.base, 'POST', '/v1/agent/authorize', w.apiKey, { sessionId: sid, tool: 'get_customer', args: { id: i } }), 200],
    ['POST /v1/agent/submit (read)', (i) => req(w.base, 'POST', '/v1/agent/submit', w.apiKey, { sessionId: sid, tool: 'get_customer', args: { id: 100_000 + i } }), 200],
    ['POST /v1/agent/submit (refund)', (i) => req(w.base, 'POST', '/v1/agent/submit', w.apiKey, { sessionId: sid, tool: 'issue_refund', args: { customer_id: i, amount: 1 }, idempotencyKey: `b-${backend}-${i}` }), 200],
  ];
  for (const [name, f, want] of cases) {
    for (let i = 0; i < 20; i++) await f(1_000_000 + i);                       // warm-up
    const lat: number[] = []; let bad = 0; const t0 = performance.now();
    for (let i = 0; i < n; i++) { const t = performance.now(); const s = await f(i); lat.push(performance.now() - t); if (s !== want) bad++; }
    const secs = (performance.now() - t0) / 1000;
    console.log(`${backend.padEnd(6)} ${name.padEnd(38)} n=${n} p50 ${pct(lat, 50).toFixed(2)} / p95 ${pct(lat, 95).toFixed(2)} / p99 ${pct(lat, 99).toFixed(2)} ms  ${(n / secs).toFixed(0)}/s  errors ${bad}`);
  }
  await w.close();
}
agent.destroy();
