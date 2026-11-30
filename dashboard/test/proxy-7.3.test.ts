/**
 * Batch 7.3 dashboard server (serve.mjs) tests for the /v1/monitor/* allowlist entries, against the REAL AIF API
 * (release test harness, synthetic accounts, in-memory backend): the seven GET views are forwarded with their query
 * strings and the AIF permissions apply; every other method or monitor path is refused by the dashboard (405).
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { apiWorld } from '../../test/http/harness.ts';

const SERVE = fileURLToPath(new URL('../serve.mjs', import.meta.url));
const kids: ChildProcess[] = []; const closers: Array<() => Promise<void>> = [];
after(async () => { kids.forEach((k) => k.kill('SIGKILL')); for (const c of closers) await c(); });
async function startDashboard(api: string) {
  const k = spawn(process.execPath, [SERVE, '0'], { env: { ...process.env, AIF_API_URL: api }, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k); let out = '';
  k.stdout!.on('data', (d) => (out += d)); k.stderr!.on('data', (d) => (out += d));
  const port = await new Promise<number>((res, rej) => { const t = setTimeout(() => rej(new Error('serve.mjs did not start: ' + out)), 8000); k.stdout!.on('data', () => { const m = /127\.0\.0\.1:(\d+)/.exec(out); if (m) { clearTimeout(t); res(Number(m[1])); } }); });
  return { base: `http://127.0.0.1:${port}`, log: () => out };
}
function req(base: string, method: string, p: string, o: { token?: string; body?: unknown } = {}): Promise<{ status: number; json: any }> {
  const body = o.body !== undefined ? JSON.stringify(o.body) : undefined;
  return new Promise((resolve, reject) => {
    const u = new URL(base);
    const r = http.request({ hostname: u.hostname, port: u.port, path: p, method, headers: { connection: 'close', ...(body ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : {}), ...(o.token ? { authorization: `Bearer ${o.token}` } : {}) } }, (res) => {
      let t = ''; res.on('data', (d) => (t += d)); res.on('end', () => { let j: any; try { j = JSON.parse(t); } catch {} resolve({ status: res.statusCode!, json: j }); });
    });
    r.on('error', reject); if (body) r.write(body); r.end();
  });
}
const VIEWS = ['agents', 'decisions', 'finance', 'approvals', 'executions', 'incidents', 'audit'];

test('monitor views through the proxy: forwarded with query strings; AIF RBAC and tenant isolation apply; writes and other paths refused by the dashboard', async () => {
  const w = await apiWorld({ backend: 'memory' }); closers.push(() => w.close());
  const sid = w.session().id; for (let i = 0; i < 5; i++) await w.call(sid, 'get_customer', { id: i });
  const d = await startDashboard(w.base);
  const login = async (u: string, org = u.endsWith('B') ? 'orgB' : 'orgA') => (await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: org, userId: u, password: (await import('../../test/http/harness.ts')).PW[u] } })).json.data.token as string;
  const admin = await login('adminA');
  for (const v of VIEWS) { const r = await req(d.base, 'GET', `/v1/monitor/${v}`, { token: admin }); assert.equal(r.status, 200, `${v}: ${JSON.stringify(r.json)}`); }
  // query strings reach AIF unchanged (pagination works end to end)
  const p1 = await req(d.base, 'GET', '/v1/monitor/audit?type=decision&limit=2', { token: admin });
  assert.equal(p1.json.data.items.length, 2); assert.ok(p1.json.data.nextCursor);
  const p2 = await req(d.base, 'GET', `/v1/monitor/audit?type=decision&limit=2&cursor=${p1.json.data.nextCursor}`, { token: admin });
  assert.ok(p2.json.data.items[0].seq < p1.json.data.items[1].seq, 'the next page continues strictly after the cursor');
  assert.equal((await req(d.base, 'GET', '/v1/monitor/audit?limit=0', { token: admin })).status, 400, 'AIF validation still applies');
  // RBAC and tenancy are AIF's: the proxy adds nothing
  const auditor = await login('auditorA'); const approver = await login('approverA'); const adminB = await login('adminB');
  assert.equal((await req(d.base, 'GET', '/v1/monitor/agents', { token: auditor })).status, 403);
  assert.equal((await req(d.base, 'GET', '/v1/monitor/decisions', { token: approver })).status, 403);
  assert.equal((await req(d.base, 'GET', '/v1/monitor/approvals', { token: approver })).status, 200);
  assert.equal((await req(d.base, 'GET', '/v1/monitor/decisions', { token: adminB })).json.data.decisions.total, 0, 'another tenant sees none of orgA');
  assert.equal((await req(d.base, 'GET', '/v1/monitor/agents')).status, 401);
  // the dashboard refuses everything else under /v1/monitor, and every non-GET (405, never forwarded)
  for (const [m, p] of [['POST', '/v1/monitor/agents'], ['PUT', '/v1/monitor/finance'], ['DELETE', '/v1/monitor/audit'], ['PATCH', '/v1/monitor/approvals'], ['GET', '/v1/monitor'], ['GET', '/v1/monitor/'], ['GET', '/v1/monitor/secrets'], ['GET', '/v1/monitor/agents/extra'], ['GET', '/v1/monitor/audit/export']] as const) {
    const r = await req(d.base, m, p, { token: admin, body: m === 'GET' ? undefined : {} });
    assert.equal(r.status, 405, `${m} ${p}`); assert.equal(r.json.error.code, 'NOT_ALLOWED_BY_DASHBOARD');
  }
  assert.ok(!d.log().includes(admin) && !d.log().includes('cursor='), 'the proxy log has no token and no query string');
});
