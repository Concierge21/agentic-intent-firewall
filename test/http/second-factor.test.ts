/**
 * Criterion 11, second factor: a stolen token AND the password together must not be enough to sign in, approve or widen authority.
 * Authenticator codes (RFC 6238) and one-time recovery codes. Memory and SQLite, synthetic accounts only; secrets are made at run time.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STEP_MS, base32, matchStep, recoveryHash, seal, stepAt, totp, unbase32, unseal } from '../../src/auth/second-factor.ts';
import { AdminAuth } from '../../src/auth/admin-auth.ts';
import { PW, apiWorld } from './harness.ts';
import type { ApiWorldOpts, AW } from './harness.ts';

const START = '/v1/auth/second-factor/start', CONFIRM = '/v1/auth/second-factor/confirm', REMOVE = '/v1/auth/second-factor/remove'; let n = 0;
const next = (w: AW) => { w.clock.t += STEP_MS; };
const now = (w: AW, secret: string) => totp(secret, stepAt(w.clock.t));
async function enrol(w: AW, user = 'approverA', confirmCode?: string) {
  if (!w.tokens[user]) await w.login(user); const s = await w.req('POST', START, { token: w.tokens[user], body: { confirmPassword: PW[user], ...(confirmCode ? { confirmCode } : {}) } }); assert.equal(s.status, 200, s.text);
  const c = await w.as(user).post(CONFIRM, { code: now(w, s.json.data.secret) }); assert.equal(c.status, 200, c.text); return { secret: s.json.data.secret as string, uri: s.json.data.uri as string, recovery: c.json.data.recoveryCodes as string[], texts: [s.text, c.text] };
}
const signIn = (w: AW, user: string, code?: string, password = PW[user]) => w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: user, password, ...(code !== undefined ? { code } : {}) } });
const held = async (w: AW) => { const r = await w.refund(w.session().id, 450 + ++n, 'sf-' + n); assert.equal(r.status, 'PENDING_APPROVAL', JSON.stringify(r)); return r.approvalId!; };
const approve = (w: AW, id: string, code?: string, token = w.tokens.approverA, password = PW.approverA) => w.req('POST', `/v1/approvals/${id}/decision`, { token, body: { decision: 'APPROVED', password, ...(code !== undefined ? { code } : {}) } });
const events = (w: AW, type: string) => w.fw.audit.query('orgA', { type });
const each = (name: string, f: (w: AW) => Promise<void>, o: ApiWorldOpts = {}) => { for (const backend of ['memory', 'sqlite'] as const) test(`[${backend}] second factor: ${name}`, async () => { const w = await apiWorld({ backend, ...o }); try { await f(w); assert.equal(w.fw.audit.verify('orgA').ok, true); } finally { await w.close(); } }); };

test('second factor: codes follow RFC 6238, base32 round-trips, and only the neighbouring time steps match', () => {
  const s = base32(Buffer.from('12345678901234567890')); assert.equal(s, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  for (const [sec, code] of [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']] as const) assert.equal(totp(s, stepAt(sec * 1000)), code, String(sec));
  for (const len of [1, 2, 3, 4, 5, 10, 20]) { const b = Buffer.alloc(len, 0xa7); assert.deepEqual(unbase32(base32(b)), b); }
  const t = 1_111_111_111_000; for (const [d, ok] of [[-2, false], [-1, true], [0, true], [1, true], [2, false]] as const) assert.equal(matchStep(s, totp(s, stepAt(t) + d), t), ok ? stepAt(t) + d : undefined, String(d));
  const box = seal('k'.repeat(32), 'orgA', 'u1', s); assert.equal(unseal('k'.repeat(32), 'orgA', 'u1', box), s); assert.ok(!box.includes(s));
  for (const [k, o, u] of [['x'.repeat(32), 'orgA', 'u1'], ['k'.repeat(32), 'orgB', 'u1'], ['k'.repeat(32), 'orgA', 'u2']]) assert.throws(() => unseal(k, o, u, box));
  assert.notEqual(recoveryHash('k', 'u1', 'AAAA'), recoveryHash('k', 'u2', 'AAAA'), 'a stored hash copied to another account is worthless there');
});

each('token and password together no longer approve; a current code does, once', async (w) => {
  const f = await enrol(w); const id = await held(w); next(w); const api = w.auth.issueApiToken('orgA', 'approverA', 'automation', 3_600_000).token;
  for (const token of [w.tokens.approverA, api]) {
    let r = await approve(w, id, undefined, token); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_REQUIRED');
    r = await approve(w, id, now(w, f.secret) === '000000' ? '000001' : '000000', token); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'STEP_UP_FAILED');
  }
  const code = now(w, f.secret); assert.equal((await approve(w, id, code, w.tokens.approverA, 'not-the-' + 'password')).json.error.code, 'STEP_UP_FAILED', 'a code alone is not enough either'); assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING');
  const ok = await approve(w, id, `${code.slice(0, 3)} ${code.slice(3)}`); assert.equal(ok.status, 200, ok.text);
  const two = await held(w); assert.equal((await approve(w, two, code)).json.error.code, 'STEP_UP_FAILED', 'the same code never works twice'); assert.equal((await approve(w, two, totp(f.secret, stepAt(w.clock.t) - 1))).status, 403, 'nor an older one');
  next(w); assert.equal((await approve(w, two, now(w, f.secret))).status, 200); assert.equal((await w.as('approverA').post(`/v1/approvals/${await held(w)}/decision`, { decision: 'REJECTED' })).status, 200, 'refusing stays fast');
});

each('sign-in needs the code, and the answer never tells that the password was right', async (w) => {
  const f = await enrol(w); next(w); const wrong = await signIn(w, 'approverA', undefined, 'not-the-' + 'password');
  for (const r of [await signIn(w, 'approverA'), await signIn(w, 'approverA', '000000' === now(w, f.secret) ? '000001' : '000000')]) { assert.equal(r.status, 401); assert.deepEqual({ ...r.json.error, correlationId: 0 }, { ...wrong.json.error, correlationId: 0 }); }
  assert.deepEqual(events(w, 'auth.login.failed').slice(-2).map((e) => [e.data.reason, e.data.note]), [['second_factor_missing', 'the password was correct'], ['second_factor_wrong', 'the password was correct']], 'the administrator does see it');
  const ok = await signIn(w, 'approverA', now(w, f.secret)); assert.equal(ok.status, 200, ok.text); assert.deepEqual((await w.req('GET', '/v1/auth/session', { token: ok.json.data.token })).json.data.secondFactor, { active: true, required: false, recoveryCodesLeft: 10 });
  assert.equal((await signIn(w, 'approver2A')).status, 200, 'an account without one is unchanged');
});

each('guessing codes uses up the same few attempts as guessing passwords', async (w) => {
  const f = await enrol(w); next(w); const good = now(w, f.secret); const bad = (i: number) => (String(i).padStart(6, '0') === good ? '999999' : String(i).padStart(6, '0'));
  for (let i = 0; i < 5; i++) assert.equal((await signIn(w, 'approverA', bad(i))).status, 401); assert.equal((await signIn(w, 'approverA', good)).status, 429, 'the right code is not even looked at');
  assert.equal((await approve(w, await held(w), good)).status, 429); assert.equal((await w.as('approverA').post(CONFIRM, { code: good })).status, 429, 'nor through the setup route');
});

each('of several simultaneous uses of one code, or one recovery code, exactly one wins', async (w) => {
  const f = await enrol(w); next(w); const code = now(w, f.secret);
  for (const c of [code, f.recovery[0]]) { const rs = await Promise.all([1, 2, 3, 4].map(() => signIn(w, 'approverA', c))); assert.deepEqual(rs.map((r) => r.status).sort(), [200, 401, 401, 401]); }
}, { auth: { throttle: { perAccount: 100 } } as any });

each('a recovery code works once in place of a code, and not for somebody else', async (w) => {
  const f = await enrol(w); const g = await enrol(w, 'approver2A'); assert.equal(new Set(f.recovery).size, 10); assert.equal((await signIn(w, 'approver2A', f.recovery[1])).status, 401);
  const r = await signIn(w, 'approverA', f.recovery[0].toLowerCase()); assert.equal(r.status, 200); assert.equal(events(w, 'auth.login.succeeded').at(-1)!.data.secondFactor, 'recovery'); assert.equal((await signIn(w, 'approverA', f.recovery[0])).status, 401, 'used up');
  assert.equal((await approve(w, await held(w), f.recovery[1])).status, 200); assert.equal(w.auth.secondFactorStatus(w.auth.authenticate(w.tokens.approverA)!).recoveryCodesLeft, 8); void g;
});

each('setting up: needs the password, changes nothing until confirmed, expires, ends other sign-ins', async (w) => {
  const old = await w.login('approverA'); const cur = await w.login('approverA'); const post = (p: string, body: unknown) => w.req('POST', p, { token: cur, body, unconfirmed: true });
  assert.equal((await post(START, {})).json.error.code, 'STEP_UP_REQUIRED'); assert.equal((await post(CONFIRM, { code: '123456' })).status, 409, 'nothing was started');
  let s = await w.as('approverA').post(START); assert.equal((await signIn(w, 'approverA')).status, 200, 'not active yet'); assert.equal((await post(CONFIRM, { code: totp(s.json.data.secret, stepAt(w.clock.t) + 9) })).status, 409);
  w.clock.t += 10 * 60_000; assert.equal((await post(CONFIRM, { code: now(w, s.json.data.secret) })).status, 409, 'older than ten minutes'); assert.equal(events(w, 'auth.second_factor.enabled').length, 0);
  s = await w.as('approverA').post(START); const code = now(w, s.json.data.secret); assert.equal((await post(CONFIRM, { code })).status, 200); assert.equal((await w.req('GET', '/v1/auth/session', { token: old })).status, 401); assert.equal((await w.req('GET', '/v1/auth/session', { token: cur })).status, 200);
  assert.equal((await signIn(w, 'approverA', code)).status, 401, 'the first code is used up as well');
});

each('replacing, turning off and changing the password need a code; a stolen token and password cannot get rid of it', async (w) => {
  const f = await enrol(w); next(w); const t = w.tokens.approverA; const own = { confirmPassword: PW.approverA };
  for (const p of [START, REMOVE]) assert.equal((await w.req('POST', p, { token: t, body: own })).json.error.code, 'STEP_UP_REQUIRED', p);
  assert.equal((await w.req('POST', '/v1/auth/password', { token: t, body: { currentPassword: PW.approverA, newPassword: 'thief-picked-' + 'password-7' } })).status, 401); assert.equal(events(w, 'auth.password.changed').length, 0);
  const g = await enrol(w, 'approverA', now(w, f.secret)); next(w); assert.equal((await signIn(w, 'approverA', now(w, f.secret))).status, 401, 'the old phone is out'); assert.equal((await signIn(w, 'approverA', f.recovery[3])).status, 401, 'and the old recovery codes');
  const off = await w.req('POST', REMOVE, { token: t, body: { ...own, confirmCode: now(w, g.secret) } }); assert.equal(off.status, 200, off.text); assert.equal((await signIn(w, 'approverA')).status, 200); assert.equal(events(w, 'auth.second_factor.removed').length, 1);
  assert.equal((await w.req('POST', '/v1/auth/password', { token: t, body: { currentPassword: PW.approverA, newPassword: 'my-own-picked-' + 'password-8' } })).status, 200);
});

each('a lost phone: another administrator resets it (with their own password and code); the password survives, the sign-ins do not', async (w) => {
  await enrol(w); const t = w.tokens.approverA; await w.login('adminA'); const url = (u: string) => `/v1/admin/users/${u}/second-factor/reset`; const a = await enrol(w, 'adminA'); next(w);
  assert.equal((await w.as('adminA').post(url('approverA'))).json.error.code, 'STEP_UP_REQUIRED', "the administrator's own code is needed"); const go = (u: string) => { next(w); return w.req('POST', url(u), { token: w.tokens.adminA, body: { confirmPassword: PW.adminA, confirmCode: now(w, a.secret) } }); };
  assert.equal((await go('adminA')).status, 409, 'not a way around the own code'); assert.equal((await go('superA')).status, 403); assert.equal((await go('adminB')).status, 404); assert.equal((await go('approver2A')).status, 409, 'has none');
  assert.equal((await go('approverA')).status, 200); assert.equal((await w.req('GET', '/v1/auth/session', { token: t })).status, 401); assert.equal((await signIn(w, 'approverA')).status, 200); assert.equal(events(w, 'admin.user.second_factor_reset').at(-1)!.data.by, 'adminA');
  await w.login('superA'); await enrol(w, 'superA'); assert.equal(w.auth.resetSecondFactorCli('orgA', 'superA'), true); assert.equal((await signIn(w, 'superA')).status, 200); assert.throws(() => w.auth.resetSecondFactorCli('orgB', 'superA'), /user/);
});

each('when AIF requires it: without one an account can look and set one up, but not approve; it cannot be turned off', async (w) => {
  await w.login('approverA'); const id = await held(w); const r = await approve(w, id); assert.equal(r.status, 403); assert.equal(r.json.error.code, 'SECOND_FACTOR_NOT_SET_UP'); assert.equal((await w.as('approverA').get(`/v1/approvals/${id}`)).status, 200);
  const f = await enrol(w); next(w); assert.equal((await approve(w, id, now(w, f.secret))).status, 200); next(w); assert.equal((await w.req('POST', REMOVE, { token: w.tokens.approverA, body: { confirmPassword: PW.approverA, confirmCode: now(w, f.secret) } })).status, 409);
}, { auth: { requireSecondFactor: true } as any });

each('a change of the second factor during the check wins', async (w) => {
  const f = await enrol(w); const id = await held(w); next(w); const verify = w.hasher.verify.bind(w.hasher); const during = (act: () => void) => { (w.hasher as any).verify = async (a: string, b: string) => { const ok = await verify(a, b); (w.hasher as any).verify = verify; act(); return ok; }; };
  during(() => { w.fw.backend.auth!.putSecondFactor('orgA', 'approverA', { lastStep: 0, recovery: [] }, w.clock.t); }); assert.equal((await approve(w, id, now(w, f.secret))).json.error.code, 'STEP_UP_FAILED');
  const g = seal('test-signing-key-0123456789abcdef', 'orgA', 'approver2A', base32(Buffer.alloc(20, 7))); await w.login('approver2A'); during(() => { w.fw.backend.auth!.putSecondFactor('orgA', 'approver2A', { secret: g, lastStep: 0, recovery: [] }, w.clock.t); });
  assert.equal((await approve(w, id, undefined, w.tokens.approver2A, PW.approver2A)).json.error.code, 'STEP_UP_FAILED', 'turned on in between: the password alone is too little'); assert.equal(w.fw.approvals.get('orgA', id)!.status, 'PENDING');
});

each('the key and the recovery codes are nowhere but in the one answer; a changed signing key refuses instead of opening', async (w) => {
  const f = await enrol(w); next(w); const code = now(w, f.secret); assert.equal((await approve(w, await held(w), code)).status, 200);
  const stored = JSON.stringify(w.fw.backend.auth!.secondFactor('approverA')); const all = [stored, JSON.stringify(w.logs), w.fw.audit.exportJsonl('orgA')]; for (const x of [f.secret, ...f.recovery, f.recovery[0].replaceAll('-', '')]) for (const t of all) assert.ok(!t.includes(x));
  assert.ok(f.uri.startsWith('otpauth://totp/AIF%20orgA:approverA?secret=' + f.secret)); next(w); const other = new AdminAuth(w.fw, 'another-signing-key-0123456789abc', { hasher: w.hasher });
  for (const c of [now(w, f.secret), f.recovery[0], undefined]) assert.equal((await other.login({ orgId: 'orgA', userId: 'approverA', password: PW.approverA, code: c, source: 't' })).ok, false);
  const put = (r: object) => w.fw.backend.auth!.putSecondFactor('orgA', 'approverA', { lastStep: 1, recovery: [], ...r } as any, w.clock.t); assert.throws(() => put({ secret: f.secret }), /encrypted/); assert.throws(() => put({ recovery: [f.recovery[0]] })); assert.throws(() => w.fw.backend.auth!.putSecondFactor('orgB', 'approverA', { lastStep: 0, recovery: [] }, 1), /user/);
});

test('second factor: a program that embeds AIF and says nothing gets the duty', async () => {
  const w = await apiWorld({ backend: 'memory' }); try { await w.login('approverA'); const id = w.auth.authenticate(w.tokens.approverA)!; assert.equal(w.auth.secondFactorStatus(id).required, false, 'the test harness opts out by name'); assert.equal(new AdminAuth(w.fw, 'test-signing-key-0123456789abcdef', { hasher: w.hasher }).secondFactorStatus(id).required, true); } finally { await w.close(); }
});

test('second factor: the database itself refuses a readable secret, a reused time step and a deletion', async () => {
  const w = await apiWorld({ backend: 'sqlite' }); try {
    await enrol(w); const db = (w.fw.backend as any).db; const run = (sql: string) => () => db.run(sql);
    assert.throws(run("UPDATE admin_second_factors SET secret='GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'"), /CHECK/); assert.throws(run('UPDATE admin_second_factors SET last_step=last_step-1'), /stays used/); assert.throws(run("UPDATE admin_second_factors SET org_id='orgB'"), /immutable|FOREIGN/); assert.throws(run('DELETE FROM admin_second_factors'), /never deleted/);
  } finally { await w.close(); }
});
