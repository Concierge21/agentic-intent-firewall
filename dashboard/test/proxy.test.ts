/**
 * Batch 7.2 dashboard server (serve.mjs) integration tests against the REAL AIF API (release test harness, synthetic
 * accounts, in-memory backend) and small fake upstreams for failure cases. Checks: read-only allowlist, auth / RBAC /
 * tenant isolation pass-through, header hygiene, failure handling, no secrets in logs.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { apiWorld, PW } from '../../test/http/harness.ts';

const SERVE = fileURLToPath(new URL('../serve.mjs', import.meta.url));
const kids: ChildProcess[] = []; const closers: Array<() => Promise<void>> = [];
after(async () => { kids.forEach((k) => k.kill('SIGKILL')); for (const c of closers) await c(); });

async function startDashboard(api: string | undefined, env: Record<string, string> = {}) {
  const k = spawn(process.execPath, [SERVE, '0'], { env: { ...process.env, ...(api ? { AIF_API_URL: api } : { AIF_API_URL: '' }), ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  kids.push(k); let out = '';
  k.stdout!.on('data', (d) => (out += d)); k.stderr!.on('data', (d) => (out += d));
  const port = await new Promise<number>((res, rej) => { const t = setTimeout(() => rej(new Error('serve.mjs did not start: ' + out)), 8000); k.stdout!.on('data', () => { const m = /127\.0\.0\.1:(\d+)/.exec(out); if (m) { clearTimeout(t); res(Number(m[1])); } }); });
  return { base: `http://127.0.0.1:${port}`, log: () => out, kill: () => k.kill('SIGKILL') };
}
function req(base: string, method: string, p: string, o: { token?: string; body?: unknown; headers?: Record<string, string>; raw?: string } = {}): Promise<{ status: number; json: any; text: string; headers: http.IncomingHttpHeaders }> {
  const body = o.raw ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined);
  return new Promise((resolve, reject) => {
    const u = new URL(base);
    const r = http.request({ hostname: u.hostname, port: u.port, path: p, method, headers: { connection: 'close', ...(body !== undefined ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : {}), ...(o.token ? { authorization: `Bearer ${o.token}` } : {}), ...o.headers } }, (res) => {
      let t = ''; res.on('data', (d) => (t += d)); res.on('end', () => { let j: any; try { j = JSON.parse(t); } catch {} resolve({ status: res.statusCode!, json: j, text: t, headers: res.headers }); });
    });
    r.on('error', reject); if (body !== undefined) r.write(body); r.end();
  });
}
function fakeUpstream(handler: http.RequestListener) {
  const s = http.createServer(handler); return new Promise<{ url: string; close: () => Promise<void> }>((res) => s.listen(0, '127.0.0.1', () => { const a = s.address() as any; res({ url: `http://127.0.0.1:${a.port}`, close: () => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r()); }) }); }));
}

test('no backend configured: config says demo only, /v1 answers 503 NO_BACKEND, static files and headers intact', async () => {
  const d = await startDashboard(undefined);
  const cfg = await req(d.base, 'GET', '/dashboard-config.json'); assert.equal(cfg.status, 200); assert.deepEqual(cfg.json, { liveBackend: false });
  const v1 = await req(d.base, 'GET', '/v1/health'); assert.equal(v1.status, 503); assert.equal(v1.json.error.code, 'NO_BACKEND');
  const idx = await req(d.base, 'GET', '/'); assert.equal(idx.status, 200);
  assert.match(String(idx.headers['content-security-policy']), /script-src 'self'/); assert.equal(idx.headers['x-frame-options'], 'DENY'); assert.equal(idx.headers['cache-control'], 'no-store');
  d.kill();
});

test('path traversal and malformed encodings are refused and the server keeps running', async () => {
  const d = await startDashboard(undefined);
  assert.equal((await req(d.base, 'GET', '/../serve.mjs')).status, 403);
  assert.equal((await req(d.base, 'GET', '/%2e%2e/serve.mjs')).status, 403);
  assert.equal((await req(d.base, 'GET', '/%E0%A4%A')).status, 400, 'malformed percent-encoding: 400, not a crash');
  assert.equal((await req(d.base, 'GET', '/index.html')).status, 200, 'still alive');
  d.kill();
});

test('live backend: login, session, RBAC and tenant isolation pass through unchanged; writes are refused before reaching AIF', async () => {
  const w = await apiWorld({ backend: 'memory' }); closers.push(() => w.close());
  const d = await startDashboard(w.base);
  const cfg = await req(d.base, 'GET', '/dashboard-config.json'); assert.deepEqual(cfg.json, { liveBackend: true }, 'no backend URL or secret in the config');
  // login through the proxy (existing admin login)
  const bad = await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: 'wrong-password-1234' } });
  assert.equal(bad.status, 401); assert.equal(bad.json.error.code, 'INVALID_CREDENTIALS');
  const lg = await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'superA', password: PW.superA } }); assert.equal(lg.status, 200);
  const tok = lg.json.data.token as string;
  assert.equal((await req(d.base, 'GET', '/v1/auth/session', { token: tok })).json.data.role, 'SUPER_ADMIN');
  assert.equal((await req(d.base, 'GET', '/v1/status')).status, 401, 'no token: 401 from AIF');
  assert.equal((await req(d.base, 'GET', '/v1/status', { token: 'aift.tok_000000000000000000.forged' })).status, 401);
  // RBAC: the auditor cannot list approvals; the approver cannot read the audit log
  const aud = (await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } })).json.data.token;
  assert.equal((await req(d.base, 'GET', '/v1/approvals', { token: aud })).status, 403);
  assert.equal((await req(d.base, 'GET', '/v1/audit', { token: aud })).status, 200);
  const apr = (await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: PW.approverA } })).json.data.token;
  assert.equal((await req(d.base, 'GET', '/v1/audit', { token: apr })).status, 403);
  // tenant isolation: orgB's admin sees only orgB records and gets 404 for an orgA agent
  const tb = (await req(d.base, 'POST', '/v1/auth/login', { body: { orgId: 'orgB', userId: 'adminB', password: PW.adminB } })).json.data.token;
  const auditB = await req(d.base, 'GET', '/v1/audit?limit=5000', { token: tb }); assert.equal(auditB.status, 200);
  assert.ok(auditB.json.data.entries.length > 0 && auditB.json.data.entries.every((e: any) => e.orgId === 'orgB'), 'only orgB entries');
  assert.equal((await req(d.base, 'GET', `/v1/agents/${w.agentId}`, { token: tb })).status, 404, 'orgA agent is not visible to orgB');
  assert.equal((await req(d.base, 'GET', `/v1/agents/${w.agentId}`, { token: tok })).status, 200);
  // write operations: refused by the proxy (405), and the backend state is unchanged
  const policyBefore = (await req(w.base, 'GET', '/v1/policies/current', { token: tok })).json.data.version;
  const writes: Array<[string, string, unknown]> = [
    ['PUT', '/v1/killswitch', { on: true }], ['POST', '/v1/policies', { rules: [], note: 'x' }], ['POST', '/v1/approvals/apr_000000000000/decision', { decision: 'APPROVED' }],
    ['POST', '/v1/approvals/apr_000000000000/revoke', {}], ['POST', '/v1/executions/exe_000000000000/resolve', { outcome: 'FAILED', note: 'xxx' }], ['POST', '/v1/agents', { name: 'x', grants: {} }],
    ['POST', `/v1/agents/${w.agentId}/suspend`, { reason: 'x' }], ['POST', `/v1/agents/${w.agentId}/rotate-key`, {}], ['POST', '/v1/admin/users', { userId: 'x', role: 'AUDITOR', password: 'y'.repeat(14) }],
    ['POST', '/v1/tools', {}], ['POST', '/v1/sessions', { agentId: w.agentId, instruction: 'x' }], ['POST', '/v1/agent/submit', {}], ['POST', '/v1/auth/password', {}],
    ['GET', '/v1/audit/export', undefined], ['GET', '/v1/agent/executions', undefined], ['DELETE', '/v1/agents/x', undefined], ['PATCH', '/v1/status', {}],
  ];
  for (const [m, p, b] of writes) { const r = await req(d.base, m, p, { token: tok, body: b }); assert.equal(r.status, 405, `${m} ${p} must be refused`); assert.equal(r.json.error.code, 'NOT_ALLOWED_BY_DASHBOARD'); }
  const ks = (await req(w.base, 'GET', '/v1/status', { token: tok })).json.data;
  assert.equal((await req(w.base, 'GET', '/v1/policies/current', { token: tok })).json.data.version, policyBefore, 'policy unchanged');
  assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'active', 'agent not suspended');
  assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, false, 'kill switch not engaged'); void ks;
  // logout through the proxy revokes the token on the backend
  assert.equal((await req(d.base, 'POST', '/v1/auth/logout', { token: tok })).status, 200);
  assert.equal((await req(d.base, 'GET', '/v1/auth/session', { token: tok })).status, 401, 'revoked token no longer works');
  // the proxy log contains no password and no token
  const log = d.log();
  for (const s of [PW.superA, PW.auditorA, PW.adminB, 'wrong-password-1234', tok, aud, tb, tok.split('.')[2]]) assert.ok(!log.includes(s), 'secret material must not be logged');
  assert.ok(!/\?/.test(log.split('\n').filter((l) => l.includes('"ev":"proxy"')).join('')), 'query strings are not logged');
  d.kill();
});

test('header hygiene: client X-Forwarded-For and cookies are not forwarded; only allowlisted headers reach the backend', async () => {
  let seen: http.IncomingHttpHeaders = {};
  const up = await fakeUpstream((rq, rs) => { seen = rq.headers; rs.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'evil=1' }).end('{"ok":true,"data":{"status":"ok"}}'); }); closers.push(up.close);
  const d = await startDashboard(up.url);
  const r = await req(d.base, 'GET', '/v1/health', { headers: { 'x-forwarded-for': '6.6.6.6', cookie: 'session=abc', 'x-custom': 'y', authorization: 'Bearer aift.tok_x.y' } });
  assert.equal(r.status, 200); assert.equal(seen['x-forwarded-for'], '127.0.0.1', 'the real peer address replaces any client-supplied value');
  assert.equal(seen.cookie, undefined); assert.equal(seen['x-custom'], undefined); assert.equal(seen.authorization, 'Bearer aift.tok_x.y');
  assert.equal(r.headers['set-cookie'], undefined, 'upstream cookies are not passed to the browser');
  d.kill();
});

test('failures: backend down -> 502, backend hanging -> 504 after the proxy timeout, malformed body passed through for the client to reject', async () => {
  const dead = await fakeUpstream(() => {}); const deadUrl = dead.url; await dead.close();
  const d1 = await startDashboard(deadUrl);
  const r1 = await req(d1.base, 'GET', '/v1/health'); assert.equal(r1.status, 502); assert.equal(r1.json.error.code, 'BACKEND_UNREACHABLE'); d1.kill();
  const hang = await fakeUpstream(() => { /* never answers */ }); closers.push(hang.close);
  const d2 = await startDashboard(hang.url, { AIF_PROXY_TIMEOUT_MS: '400' });
  const t0 = Date.now(); const r2 = await req(d2.base, 'GET', '/v1/health'); assert.equal(r2.status, 504); assert.equal(r2.json.error.code, 'BACKEND_TIMEOUT'); assert.ok(Date.now() - t0 < 3000); d2.kill();
  const bad = await fakeUpstream((_q, s) => { s.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true,"data":{"total":"lots"'); }); closers.push(bad.close);
  const d3 = await startDashboard(bad.url);
  const r3 = await req(d3.base, 'GET', '/v1/audit'); assert.equal(r3.status, 200); assert.equal(r3.json, undefined, 'the proxy does not rewrite bodies; validation happens in the client'); d3.kill();
  const big = await startDashboard(deadUrl);
  assert.equal((await req(big.base, 'POST', '/v1/auth/login', { raw: 'x'.repeat(20_000) })).status, 413, 'oversized body refused before forwarding'); big.kill();
});
