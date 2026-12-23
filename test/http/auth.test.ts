/**
 * Batch 3: administrator authentication over HTTP, on BOTH backends. Login, uniform failures (no account enumeration,
 * equal work), missing/malformed/expired/idle/revoked credentials, token replay after logout, brute-force throttling
 * (persistent, tenant-scoped), password change, user administration, what is stored (hashes only) and what is logged.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';
import { SECRET } from '../helpers.ts';
import { PW, WEAK, apiWorld, call } from './harness.ts';

const strip = (r: { status: number; json: any; headers: any }) => ({ status: r.status, body: { ...r.json, correlationId: undefined }, wwwAuth: r.headers['www-authenticate'], ct: r.headers['content-type'] });

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] login: a valid login returns a one-time bearer token; the session endpoint reports identity and the engine's permissions`, async () => {
    const w = await apiWorld({ backend });
    try {
      const r = await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } });
      assert.equal(r.status, 200); const d = r.json.data;
      assert.match(d.token, /^aift\.tok_[0-9a-f]{18}\.[A-Za-z0-9_-]{43}$/); assert.equal(d.userId, 'auditorA'); assert.equal(d.role, 'AUDITOR');
      assert.ok(!JSON.stringify(r.json).includes(PW.auditorA), 'the password is never echoed');
      const s = await w.req('GET', '/v1/auth/session', { token: d.token });
      assert.equal(s.status, 200); assert.equal(s.json.data.orgId, 'orgA'); assert.equal(s.json.data.tokenKind, 'session');
      assert.deepEqual(s.json.data.permissions, ['audit:read', 'execution:read', 'incident:read', 'policy:read']);
      assert.equal(w.fw.audit.query('orgA', { type: 'auth.login.succeeded' }).length, 1);
    } finally { await w.close(); }
  });

  test(`[${backend}] login failures are indistinguishable: wrong password, unknown user, another tenant's user, unknown org, disabled user, user without password (same status, body, headers AND the same Argon2 work)`, async () => {
    const w = await apiWorld({ backend });
    try {
      w.fw.registry.addUser('orgA', 'nopassA', 'AUDITOR');
      await w.login('adminA'); assert.equal((await w.as('adminA').post('/v1/admin/users/approver2A/disable')).status, 200);
      await w.hasher.warm();
      const attempts = [
        { orgId: 'orgA', userId: 'auditorA', password: 'definitely-wrong-password' },
        { orgId: 'orgA', userId: 'ghostA', password: 'definitely-wrong-password' },
        { orgId: 'orgA', userId: 'adminB', password: PW.adminB },              // a real user and password, but of orgB
        { orgId: 'orgZ', userId: 'auditorA', password: PW.auditorA },          // correct password, wrong org
        { orgId: 'orgA', userId: 'approver2A', password: PW.approver2A },      // disabled
        { orgId: 'orgA', userId: 'nopassA', password: 'anything-at-all-1' },   // no credential
      ];
      const seen: string[] = [];
      for (const b of attempts) {
        const d0 = w.hasher.stats.derived;
        const r = await w.req('POST', '/v1/auth/login', { body: b });
        assert.equal(w.hasher.stats.derived - d0, 1, `exactly one Argon2id derivation for ${JSON.stringify(b.userId)}@${b.orgId}`);
        seen.push(JSON.stringify(strip(r)));
      }
      assert.equal(new Set(seen).size, 1, seen.join('\n'));
      const one = JSON.parse(seen[0]); assert.equal(one.status, 401); assert.deepEqual(one.body.error, { code: 'INVALID_CREDENTIALS', message: 'invalid credentials' }); assert.equal(one.wwwAuth, 'Bearer');
    } finally { await w.close(); }
  });

  test(`[${backend}] protected routes refuse missing, malformed, forged and wrong-class credentials with one uniform 401`, async () => {
    const w = await apiWorld({ backend });
    try {
      const good = await w.login('auditorA');
      const forged = good.slice(0, -4) + (good.endsWith('AAAA') ? 'BBBB' : 'AAAA');
      const bad: Array<Record<string, string>> = [{}, { authorization: '' }, { authorization: 'Bearer' }, { authorization: `Basic ${Buffer.from('auditorA:' + PW.auditorA).toString('base64')}` },
        { authorization: `Bearer ${forged}` }, { authorization: `bearer ${good}` }, { authorization: `Bearer ${good} extra` }, { authorization: 'Bearer aift.tok_000000000000000000.' + 'A'.repeat(43) },
        { authorization: `Bearer ${w.apiKey}` }, { authorization: 'Bearer ' + 'x'.repeat(600) }, { authorization: `Bearer ${good.replace('aift.', 'aifk.')}` }];
      const seen = new Set<string>();
      for (const h of bad) { const r = await w.req('GET', '/v1/audit/verify', { headers: h }); assert.equal(r.status, 401, JSON.stringify(h).slice(0, 80)); seen.add(JSON.stringify(strip(r))); }
      assert.equal(seen.size, 1);
      const agentRoute = await w.req('GET', '/v1/agent/approvals/apr_0000000000000000', { token: good }); assert.equal(agentRoute.status, 401, 'an admin token is not an agent credential');
      assert.equal((await w.req('GET', '/v1/audit/verify', { token: good })).status, 200);
    } finally { await w.close(); }
  });

  test(`[${backend}] sessions expire (absolute TTL), go idle, and a used session stays alive; a CLI API token has no idle timeout but expires`, async () => {
    const w = await apiWorld({ backend, auth: { sessionTtlMs: 3_600_000, idleTimeoutMs: 600_000, touchIntervalMs: 60_000 } });
    try {
      const t = await w.login('auditorA');
      w.clock.t += 500_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: t })).status, 200, 'used at +500 s');
      w.clock.t += 500_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: t })).status, 200, 'still within 600 s of the last use');
      w.clock.t += 601_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: t })).status, 401, 'idle for longer than 600 s');
      const t2 = await w.login('auditorA'); const api = w.auth.issueApiToken('orgA', 'auditorA', 'ci', 7_200_000);
      for (let i = 0; i < 6; i++) { w.clock.t += 590_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: t2 })).status, i < 6 ? 200 : 401); }
      w.clock.t += 400_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: t2 })).status, 401, 'absolute session lifetime (1 h) exceeded even though it was used');
      assert.equal((await w.req('GET', '/v1/auth/session', { token: api.token })).status, 200, 'API token: no idle timeout');
      w.clock.t += 3_600_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: api.token })).status, 401, 'API token expired');
    } finally { await w.close(); }
  });

  test(`[${backend}] logout revokes the token: replaying it fails, it cannot be revived, other sessions are unaffected; revoking someone else's token needs org:manage`, async () => {
    const w = await apiWorld({ backend });
    try {
      const a1 = await w.login('auditorA'); const a2 = (await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } })).json.data.token;
      assert.equal((await w.req('POST', '/v1/auth/logout', { token: a1 })).status, 200);
      for (let i = 0; i < 3; i++) assert.equal((await w.req('GET', '/v1/auth/session', { token: a1 })).status, 401, 'replay after logout');
      assert.equal((await w.req('POST', '/v1/auth/logout', { token: a1 })).status, 401);
      assert.equal((await w.req('GET', '/v1/auth/session', { token: a2 })).status, 200);
      const id2 = a2.split('.')[1];
      await w.login('analystA'); assert.equal((await w.as('analystA').post(`/v1/auth/tokens/${id2}/revoke`)).status, 403, 'not their token, no org:manage');
      await w.login('adminB'); assert.equal((await w.as('adminB').post(`/v1/auth/tokens/${id2}/revoke`)).status, 404, 'another tenant: not found');
      await w.login('adminA'); assert.equal((await w.as('adminA').post(`/v1/auth/tokens/${id2}/revoke`)).status, 200);
      assert.equal((await w.req('GET', '/v1/auth/session', { token: a2 })).status, 401);
      const listed = (await w.as('adminA').get('/v1/admin/users/auditorA/tokens')).json.data;
      assert.ok(listed.length >= 2 && listed.every((t: any) => t.revokedAt !== undefined && !('tokenHash' in t)), 'listing shows revocations, never hashes');
    } finally { await w.close(); }
  });

  test(`[${backend}] a revoked CLI API token (no idle timeout) is refused at once and stays refused`, async () => {
    const w = await apiWorld({ backend });
    try {
      const api = w.auth.issueApiToken('orgA', 'auditorA', 'siem', 86_400_000);
      assert.equal((await w.req('GET', '/v1/auth/session', { token: api.token })).status, 200);
      assert.equal((await w.req('POST', `/v1/auth/tokens/${api.tokenId}/revoke`, { token: api.token })).status, 200, 'a token may revoke itself');
      for (let i = 0; i < 3; i++) assert.equal((await w.req('GET', '/v1/auth/session', { token: api.token })).status, 401);
      w.clock.t += 3_600_000; assert.equal((await w.req('GET', '/v1/auth/session', { token: api.token })).status, 401);
    } finally { await w.close(); }
  });

  test(`[${backend}] brute force: the account locks after 5 failures (even the right password then gets 429), per tenant; a successful login resets it; the source limit is separate`, async () => {
    const w = await apiWorld({ backend, auth: { throttle: { perAccount: 5, perSource: 12, windowMs: 60_000 } } });
    try {
      const L = (orgId: string, userId: string, password: string) => w.req('POST', '/v1/auth/login', { body: { orgId, userId, password } });
      for (let i = 0; i < 5; i++) assert.equal((await L('orgA', 'auditorA', 'wrong-password-' + i)).status, 401);
      const locked = await L('orgA', 'auditorA', PW.auditorA);
      assert.equal(locked.status, 429); assert.ok(Number(locked.headers['retry-after']) > 0); assert.equal(locked.json.error.code, 'THROTTLED');
      const d0 = w.hasher.stats.derived; await L('orgA', 'auditorA', PW.auditorA); assert.equal(w.hasher.stats.derived, d0, 'a throttled attempt costs no Argon2 work');
      for (let i = 0; i < 4; i++) assert.equal((await L('orgB', 'auditorA', 'wrong-' + i)).status, 401);        // the same name in ANOTHER tenant has its own counter
      assert.equal((await L('orgA', 'adminA', PW.adminA)).status, 200, 'another account in the same tenant is unaffected');
      assert.equal((await L('orgA', 'adminA', 'wrong-once')).status, 401);
      // source limit: 12 per window, minus the successful login's refund
      let r; let n = 0; do { r = await L('orgA', 'user' + n, 'x-password-' + n); n++; } while (r.status === 401 && n < 30);
      assert.equal(r.status, 429, 'the source address is throttled too'); assert.ok(n <= 12, `after ${n}`);
      w.clock.t += 61_000;
      assert.equal((await L('orgA', 'auditorA', PW.auditorA)).status, 200, 'the window passed');
      assert.ok(w.fw.audit.query('orgA', { type: 'auth.login.throttled' }).length >= 2);
    } finally { await w.close(); }
  });

  test(`[${backend}] login input validation: missing, extra, wrongly typed or oversized fields are 400 and cost no Argon2 work`, async () => {
    const w = await apiWorld({ backend });
    try {
      const d0 = w.hasher.stats.derived;
      for (const b of [{}, { orgId: 'orgA', userId: 'auditorA' }, { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA, role: 'SUPER_ADMIN' },
        { orgId: 'orgA', userId: ['auditorA'], password: 'x' }, { orgId: 'orgA', userId: 'auditorA', password: 'x'.repeat(1025) }, { orgId: 1, userId: 'a', password: 'b' }])
        assert.equal((await w.req('POST', '/v1/auth/login', { body: b })).status, 400, JSON.stringify(b).slice(0, 60));
      assert.equal(w.hasher.stats.derived, d0);
    } finally { await w.close(); }
  });

  test(`[${backend}] password change needs the current password, revokes every token of the user; admin user management: create, escalation refused, disable (permanent), reset`, async () => {
    const w = await apiWorld({ backend });
    try {
      const t1 = await w.login('analystA'); const t2 = (await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: PW.analystA } })).json.data.token;
      assert.equal((await w.req('POST', '/v1/auth/password', { token: t1, body: { currentPassword: 'not-the-password', newPassword: 'a brand new passphrase' } })).status, 401);
      assert.equal((await w.req('POST', '/v1/auth/password', { token: t1, body: { currentPassword: PW.analystA, newPassword: 'short' } })).status, 400);
      assert.equal((await w.req('POST', '/v1/auth/password', { token: t1, body: { currentPassword: PW.analystA, newPassword: 'a brand new passphrase' } })).status, 200);
      assert.equal((await w.req('GET', '/v1/auth/session', { token: t1 })).status, 401); assert.equal((await w.req('GET', '/v1/auth/session', { token: t2 })).status, 401);
      assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: PW.analystA } })).status, 401, 'old password');
      PW.analystA = 'a brand new passphrase'; await w.login('analystA');

      await w.login('adminA');
      assert.equal((await w.as('adminA').post('/v1/admin/users', { userId: 'newbieA', role: 'APPROVER', password: 'newbie long password' })).status, 201);
      assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'newbieA', password: 'newbie long password' } })).status, 200);
      assert.equal((await w.as('adminA').post('/v1/admin/users', { userId: 'rootA', role: 'SUPER_ADMIN', password: 'root long password' })).status, 403, 'vertical escalation refused');
      assert.equal((await w.as('adminA').post('/v1/admin/users', { userId: 'x2A', role: 'APPROVER', password: 'root long password', orgId: 'orgB' })).status, 400, 'a client-supplied org is refused outright');
      assert.equal((await w.as('adminA').post('/v1/admin/users', { userId: 'newbieA', role: 'APPROVER', password: 'newbie long password' })).status, 409);
      assert.equal((await w.as('analystA').post('/v1/admin/users', { userId: 'x3A', role: 'APPROVER', password: 'x3 long password!' })).status, 403);
      const nb = (await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'newbieA', password: 'newbie long password' } })).json.data.token;
      assert.equal((await w.as('adminA').post('/v1/admin/users/newbieA/disable')).status, 200);
      assert.ok((await w.as('adminA').get('/v1/admin/users/newbieA/tokens')).json.data.every((t: any) => t.revokedAt !== undefined && t.revokedBy === 'adminA'), 'disabling REVOKES every token row (not only refuses them)');
      assert.equal((await w.req('GET', '/v1/auth/session', { token: nb })).status, 401, 'disabling revokes at once');
      assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'newbieA', password: 'newbie long password' } })).status, 401);
      assert.equal((await w.as('adminA').post('/v1/admin/users/newbieA/password', { password: 'another long password' })).status, 409, 'a disabled credential cannot be re-enabled by a reset');
      assert.equal((await w.as('adminA').post('/v1/admin/users/adminA/disable')).status, 409, 'cannot disable oneself');
      assert.equal((await w.as('adminA').post('/v1/admin/users/superA/disable')).status, 403, 'an ORG_ADMIN cannot disable a SUPER_ADMIN');
      await w.login('adminB'); assert.equal((await w.as('adminB').post('/v1/admin/users/auditorA/disable')).status, 404, 'cross-tenant: not found');
      const ta = await w.login('auditorA');
      assert.equal((await w.as('adminA').post('/v1/admin/users/auditorA/password', { password: 'reset long password' })).status, 200);
      assert.equal((await w.req('GET', '/v1/auth/session', { token: ta })).status, 401, 'a reset revokes the user\'s tokens');
      PW.auditorA = 'reset long password';
    } finally { await w.close(); }
  });
}

test('[sqlite] only hashes are stored and nothing secret is logged: raw tokens and passwords appear nowhere in the database files, the audit export or the access log', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    const t = await w.login('adminA'); const t2 = await w.login('auditorA'); await w.as('auditorA').get('/v1/audit/verify');
    await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: 'a-wrong-guess-123' } });
    const db = w.backend!.db;
    const toks = db.all<any>('SELECT token_hash FROM admin_tokens'); const creds = db.all<any>('SELECT password_hash FROM admin_credentials');
    assert.ok(toks.length >= 2 && toks.every((r) => /^[0-9a-f]{64}$/.test(r.token_hash)));
    assert.ok(creds.length >= 9 && creds.every((r) => r.password_hash.startsWith('$argon2id$v=19$')));
    const files = [w.dbPath, w.dbPath + '-wal'].filter((f) => fs.existsSync(f)).map((f) => fs.readFileSync(f));
    const exported = (await w.as('auditorA').get('/v1/audit/export')).text; const logs = JSON.stringify(w.logs);
    for (const secret of [t, t2, t.split('.')[2], t2.split('.')[2], PW.adminA, PW.auditorA, 'a-wrong-guess-123']) {
      for (const f of files) assert.equal(f.includes(Buffer.from(secret)), false, 'database file');
      assert.ok(!exported.includes(secret), 'audit export'); assert.ok(!logs.includes(secret), 'access log');
    }
    assert.ok(w.logs.every((l) => !('authorization' in l) && !('body' in l) && !('headers' in l)));
  } finally { await w.close(); }
});

test('[sqlite] authentication state survives a restart: valid tokens keep working, revoked ones stay revoked, a lockout persists', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  const keep = await w.login('auditorA'); const gone = await w.login('analystA');
  await w.req('POST', '/v1/auth/logout', { token: gone });
  for (let i = 0; i < 5; i++) await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: 'wrong-' + i + '-password' } });
  const clock = w.clock.t; await w.close();
  const backend = openSqliteBackend({ path: w.dbPath, key: SECRET, anchorDir: w.anchorDir });
  const fw = new Firewall({ signingKey: SECRET, backend, now: () => clock + 1000 });
  const auth = new AdminAuth(fw, SECRET, { hasher: new PasswordHasher(WEAK) }); const api = createApi({ fw, auth }); const a = await api.listen(0);
  const base = `http://127.0.0.1:${a.port}`;
  try {
    assert.equal((await call(base, 'GET', '/v1/auth/session', { token: keep })).status, 200);
    assert.equal((await call(base, 'GET', '/v1/auth/session', { token: gone })).status, 401);
    assert.equal((await call(base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: PW.approverA } })).status, 429, 'still locked after the restart');
  } finally { await api.close(); }
});

test('production Argon2id parameters end to end: login with the default hasher (m=19456, t=2, p=1) stores and verifies a production-cost hash', async () => {
  const w = await apiWorld({ backend: 'sqlite', hasher: {} });
  try {
    const t0 = performance.now(); const r = await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } }); const ms = performance.now() - t0;
    assert.equal(r.status, 200);
    assert.match(w.backend!.db.get<any>("SELECT password_hash FROM admin_credentials WHERE user_id='auditorA'")!.password_hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    assert.ok(ms > 20, `a production-cost verification is not free (${ms.toFixed(0)} ms)`);
  } finally { await w.close(); }
});
