/**
 * Batch 7.4 dashboard server tests for the single write route, POST /v1/approvals/apr_<16 hex>/decision, against the REAL
 * AIF API (release harness, synthetic accounts, in-memory backend): exact path, JSON content type, 2 KiB cap, exact body
 * shape with a REQUIRED expectedBindingHash, canonical re-serialisation, same-origin requirement, bearer required,
 * every other approval path / method refused (405), AIF's own checks still apply, timeouts surface as 504, no body in logs.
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
async function startDashboard(api: string, env: Record<string, string> = {}) {
  const k = spawn(process.execPath, [SERVE, '0'], { env: { ...process.env, AIF_API_URL: api, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); kids.push(k); let out = '';
  k.stdout!.on('data', (d) => (out += d)); k.stderr!.on('data', (d) => (out += d));
  const port = await new Promise<number>((res, rej) => { const t = setTimeout(() => rej(new Error('serve.mjs did not start: ' + out)), 8000); k.stdout!.on('data', () => { const m = /127\.0\.0\.1:(\d+)/.exec(out); if (m) { clearTimeout(t); res(Number(m[1])); } }); });
  return { base: `http://127.0.0.1:${port}`, port, log: () => out };
}
function req(base: string, method: string, p: string, o: { headers?: Record<string, string>; raw?: string; json?: unknown } = {}): Promise<{ status: number; json: any }> {
  const body = o.raw ?? (o.json !== undefined ? JSON.stringify(o.json) : undefined);
  return new Promise((resolve, reject) => {
    const u = new URL(base);
    const r = http.request({ hostname: u.hostname, port: u.port, path: p, method, headers: { connection: 'close', ...(body !== undefined ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : {}), ...o.headers } }, (res) => {
      let t = ''; res.on('data', (d) => (t += d)); res.on('end', () => { let j: any; try { j = JSON.parse(t); } catch {} resolve({ status: res.statusCode!, json: j }); });
    });
    r.on('error', reject); if (body !== undefined) r.write(body); r.end();
  });
}

test('the decision route through the dashboard server: valid bound decisions are forwarded; malformed, cross-origin and unlisted requests never reach AIF', async () => {
  const w = await apiWorld({ backend: 'memory' }); closers.push(() => w.close());
  const d = await startDashboard(w.base);
  const login = async (u: string, org = u.endsWith('B') ? 'orgB' : 'orgA') => (await req(d.base, 'POST', '/v1/auth/login', { json: { orgId: org, userId: u, password: PW[u] } })).json.data.token as string;
  const hold = async (amount: number) => { const r = await w.refund(w.session().id, amount, 'p-' + amount); return r.approvalId!; };
  const ap = await login('approverA'); const auth = { authorization: `Bearer ${ap}` };
  const id = await hold(450); const h = w.fw.approvals.get('orgA', id)!.bindingHash; const P = `/v1/approvals/${id}/decision`;
  const refusedBefore = () => w.fw.audit.query('orgA', { type: 'approval.decision_refused' }).length;

  // refused AT THE DASHBOARD SERVER (never forwarded: AIF records no refusal for them)
  const base0 = refusedBefore();
  const cases: Array<[string, { headers?: Record<string, string>; raw?: string; json?: unknown }, number, string]> = [
    ['missing hash', { headers: auth, json: { decision: 'APPROVED' } }, 400, 'INVALID_DECISION_BODY'],
    ['extra field', { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h, orgId: 'orgB' } }, 400, 'INVALID_DECISION_BODY'],
    ['lower-case decision', { headers: auth, json: { decision: 'approved', expectedBindingHash: h } }, 400, 'INVALID_DECISION_BODY'],
    ['upper-case hash', { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h.toUpperCase() } }, 400, 'INVALID_DECISION_BODY'],
    ['reason too long', { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h, reason: 'x'.repeat(1001) } }, 400, 'INVALID_DECISION_BODY'],
    ['reason not a string', { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h, reason: { a: 1 } } }, 400, 'INVALID_DECISION_BODY'],
    ['password not a string', { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h, password: 5 } }, 400, 'INVALID_DECISION_BODY'],
    ['array body', { headers: auth, json: [{ decision: 'APPROVED' }] }, 400, 'INVALID_DECISION_BODY'],
    ['invalid JSON', { headers: auth, raw: '{"decision":"APPROVED",' }, 400, 'INVALID_DECISION_BODY'],
    ['wrong content type', { headers: { ...auth, 'content-type': 'text/plain' }, raw: JSON.stringify({ decision: 'APPROVED', expectedBindingHash: h }) }, 415, 'UNSUPPORTED_MEDIA_TYPE'],
    ['no bearer', { json: { decision: 'APPROVED', expectedBindingHash: h } }, 401, 'UNAUTHENTICATED'],
    ['oversized body', { headers: auth, raw: JSON.stringify({ decision: 'APPROVED', expectedBindingHash: h, reason: 'x'.repeat(3000) }) }, 413, 'PAYLOAD_TOO_LARGE'],
    ['cross-origin Origin', { headers: { ...auth, origin: 'http://evil.example' }, json: { decision: 'APPROVED', expectedBindingHash: h } }, 403, 'CROSS_ORIGIN_REFUSED'],
    ['look-alike Origin', { headers: { ...auth, origin: `http://127.0.0.1:${d.port}.evil.example` }, json: { decision: 'APPROVED', expectedBindingHash: h } }, 403, 'CROSS_ORIGIN_REFUSED'],
    ['Sec-Fetch-Site cross-site', { headers: { ...auth, 'sec-fetch-site': 'cross-site' }, json: { decision: 'APPROVED', expectedBindingHash: h } }, 403, 'CROSS_ORIGIN_REFUSED'],
    ['Sec-Fetch-Site same-site', { headers: { ...auth, 'sec-fetch-site': 'same-site' }, json: { decision: 'APPROVED', expectedBindingHash: h } }, 403, 'CROSS_ORIGIN_REFUSED'],
  ];
  for (const [name, o, st, code] of cases) { const r = await req(d.base, 'POST', P, o); assert.equal(r.status, st, name); assert.equal(r.json?.error?.code, code, name); }
  assert.equal(refusedBefore(), base0, 'none of those reached AIF'); assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING');

  // every other approval path or method: 405 at the dashboard
  for (const [m, p] of [['POST', `/v1/approvals/${id}/revoke`], ['PUT', P], ['DELETE', P], ['PATCH', P], ['GET', P], ['POST', `${P}/extra`], ['POST', `/v1/approvals/${id.toUpperCase()}/decision`],
    ['POST', '/v1/approvals/apr_000000000000/decision'], ['POST', `/v1/approvals/${id}%2f..%2f..%2fpolicies/decision`], ['POST', `/v1/approvals//decision`], ['POST', '/v1/approvals'], ['POST', '/v1/approvals/decision']] as const) {
    const r = await req(d.base, m, p, { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h } });
    assert.equal(r.status, 405, `${m} ${p}`); assert.equal(r.json.error.code, 'NOT_ALLOWED_BY_DASHBOARD');
  }
  assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING');

  // AIF's own checks still apply through the proxy
  const au = await login('auditorA'); assert.equal((await req(d.base, 'POST', P, { headers: { authorization: `Bearer ${au}` }, json: { decision: 'APPROVED', password: PW.auditorA, expectedBindingHash: h } })).status, 403);
  const b = await login('adminB'); assert.equal((await req(d.base, 'POST', P, { headers: { authorization: `Bearer ${b}` }, json: { decision: 'APPROVED', password: PW.adminB, expectedBindingHash: h } })).status, 404);
  const other = await hold(640);
  assert.equal((await req(d.base, 'POST', `/v1/approvals/${other}/decision`, { headers: auth, json: { decision: 'APPROVED', password: PW.approverA, expectedBindingHash: h } })).json.error.code, 'APPROVAL_MISMATCH', 'a modified id is refused by AIF');
  assert.equal((await req(d.base, 'POST', P, { headers: { authorization: 'Bearer aift.tok_000000000000000000.' + 'A'.repeat(43) }, json: { decision: 'APPROVED', expectedBindingHash: h } })).status, 401);

  // C11: the dashboard forwards the password, and AIF (not the dashboard) refuses an approval without it or with a wrong one
  for (const [pw, code] of [[undefined, 'STEP_UP_REQUIRED'], ['not-the-' + 'password', 'STEP_UP_FAILED']] as const) {
    const r = await req(d.base, 'POST', P, { headers: auth, json: { decision: 'APPROVED', expectedBindingHash: h, ...(pw ? { password: pw } : {}) } });
    assert.equal(r.status, 403); assert.equal(r.json.error.code, code);
  }
  assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING');

  // a valid same-origin decision (whitespace and key order are canonicalised): forwarded once, recorded; a replay is refused
  const ok = await req(d.base, 'POST', P, { headers: { ...auth, origin: `http://127.0.0.1:${d.port}`, 'sec-fetch-site': 'same-origin' }, raw: `  { "reason" : "checked", "expectedBindingHash" : "${h}", "decision" : "APPROVED", "password" : "${PW.approverA}" }  ` });
  assert.equal(ok.status, 200, JSON.stringify(ok.json)); assert.equal(ok.json.data.status, 'APPROVED'); assert.equal(ok.json.data.decidedBy, 'approverA');
  assert.equal(w.fw.audit.query('orgA', { type: 'approval.decided' }).at(-1)!.data.reason, 'checked');
  assert.equal((await req(d.base, 'POST', P, { headers: auth, json: { decision: 'APPROVED', password: PW.approverA, expectedBindingHash: h } })).status, 409, 'replay');
  assert.ok(!ok.json.data.sig && !JSON.stringify(ok.json).includes('dedupeKey'));
  // log hygiene: no token, no body, no reason
  const log = d.log(); assert.ok(!log.includes(ap) && !log.includes('checked') && !log.includes(h) && !log.includes('expectedBindingHash'), 'no token, body, reason or hash in the dashboard server log');
});

test('decision through the dashboard server when AIF does not answer: 504 BACKEND_TIMEOUT (outcome uncertain), unreachable: 502', async () => {
  const hang = http.createServer(() => { /* never answers */ }); await new Promise<void>((r) => hang.listen(0, '127.0.0.1', () => r()));
  closers.push(() => new Promise<void>((r) => { hang.closeAllConnections?.(); hang.close(() => r()); }));
  const port = (hang.address() as any).port;
  const d = await startDashboard(`http://127.0.0.1:${port}`, { AIF_PROXY_TIMEOUT_MS: '1200' });
  const body = { decision: 'APPROVED', expectedBindingHash: 'a'.repeat(64) };
  const t0 = Date.now(); const r = await req(d.base, 'POST', '/v1/approvals/apr_0123456789abcdef/decision', { headers: { authorization: 'Bearer x' }, json: body });
  assert.equal(r.status, 504); assert.equal(r.json.error.code, 'BACKEND_TIMEOUT'); assert.ok(Date.now() - t0 < 5000);
  const d2 = await startDashboard('http://127.0.0.1:9');                                  // nothing listens on the discard port
  const r2 = await req(d2.base, 'POST', '/v1/approvals/apr_0123456789abcdef/decision', { headers: { authorization: 'Bearer x' }, json: body });
  assert.equal(r2.status, 502); assert.equal(r2.json.error.code, 'BACKEND_UNREACHABLE');
});
