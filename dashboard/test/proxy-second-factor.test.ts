/**
 * Second factor through the dashboard server, against the REAL AIF API: only the three routes for one's OWN second factor, exact bodies,
 * same origin, a token; nothing else of the administration becomes reachable; no password, code or key in this server's log.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { apiWorld, PW } from '../../test/http/harness.ts';
import { STEP_MS, stepAt, totp } from '../../src/auth/second-factor.ts';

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

test('second factor through the dashboard server: the whole flow works; malformed, cross-origin and unlisted requests never reach AIF', async () => {
  const w = await apiWorld({ backend: 'memory' }); closers.push(() => w.close()); const d = await startDashboard(w.base); const S = '/v1/auth/second-factor/';
  const login = (code?: string) => req(d.base, 'POST', '/v1/auth/login', { json: { orgId: 'orgA', userId: 'approverA', password: PW.approverA, ...(code ? { code } : {}) } });
  const auth = { authorization: `Bearer ${(await login()).json.data.token}` }; const own = { confirmPassword: PW.approverA }; const seen = () => w.logs.filter((l: any) => String(l.route ?? l.path ?? '').includes('second-factor')).length;
  const cases: Array<[string, string, object, number]> = [
    ['no password', 'start', { headers: auth, json: {} }, 400], ['another field', 'start', { headers: auth, json: { ...own, userId: 'adminA' } }, 400], ['password not a string', 'remove', { headers: auth, json: { confirmPassword: 5 } }, 400],
    ['code of a wrong form', 'remove', { headers: auth, json: { ...own, confirmCode: '1' } }, 400], ['no code', 'confirm', { headers: auth, json: {} }, 400], ['a list', 'confirm', { headers: auth, raw: '["123456"]' }, 400],
    ['another origin', 'start', { headers: { ...auth, origin: 'https://evil.example' }, json: own }, 403], ['no token', 'start', { json: own }, 401], ['not JSON', 'start', { headers: { ...auth, 'content-type': 'text/plain' }, raw: JSON.stringify(own) }, 415]];
  const before = seen(); for (const [name, p, o, status] of cases) assert.equal((await req(d.base, 'POST', S + p, o)).status, status, name); assert.equal(seen(), before, 'none of them reached AIF');
  for (const [m, p] of [['POST', '/v1/admin/users/approverA/second-factor/reset'], ['GET', S + 'start'], ['POST', S + 'other'], ['POST', S + 'start/x']]) assert.ok([404, 405].includes((await req(d.base, m, p, { headers: auth, ...(m === 'POST' ? { json: own } : {}) })).status), `${m} ${p}`);
  const s = await req(d.base, 'POST', S + 'start', { headers: auth, json: own }); assert.equal(s.status, 200); const code = () => totp(s.json.data.secret, stepAt(w.clock.t));
  const c = await req(d.base, 'POST', S + 'confirm', { headers: auth, json: { code: code() } }); assert.equal(c.status, 200); assert.equal(c.json.data.recoveryCodes.length, 10);
  w.clock.t += STEP_MS; assert.equal((await login()).status, 401); const r = await w.refund(w.session().id, 460, 'p-460'); const h = w.fw.approvals.get('orgA', r.approvalId!)!.bindingHash;
  const decide = (extra: object) => req(d.base, 'POST', `/v1/approvals/${r.approvalId}/decision`, { headers: auth, json: { decision: 'APPROVED', password: PW.approverA, expectedBindingHash: h, ...extra } });
  assert.equal((await decide({ code: '1' })).json.error.code, 'INVALID_DECISION_BODY'); assert.equal((await decide({})).json.error.code, 'STEP_UP_REQUIRED'); const used = code(); assert.equal((await decide({ code: used })).status, 200);
  w.clock.t += STEP_MS; assert.equal((await login(code())).status, 200); w.clock.t += STEP_MS; assert.equal((await req(d.base, 'POST', S + 'remove', { headers: auth, json: { ...own, confirmCode: code() } })).status, 200); assert.equal((await login()).status, 200);
  for (const x of [PW.approverA, s.json.data.secret, used, c.json.data.recoveryCodes[0]]) assert.ok(!d.log().includes(x), 'nothing secret in the log');
});
