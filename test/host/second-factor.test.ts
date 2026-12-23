/** The second factor with a real Host Manager and engine: the setting, the sign-in, and the command for a lost phone. */
import { test, after } from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { randomBytes } from 'node:crypto'; import { spawn, spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { World, until } from './world.ts'; import { parseConfig } from '../../src/host/config.ts'; import { stepAt, totp } from '../../src/auth/second-factor.ts';
const SERVER = fileURLToPath(new URL('../../src/server-main.ts', import.meta.url)); const MAIN = fileURLToPath(new URL('../../src/host/main.ts', import.meta.url)); const w = new World(), opt = new World({ requireSecondFactor: false }); after(async () => { await w.end(); await opt.end(); });
const APPROVE = '/v1/approvals/apr_0123456789abcdef/decision'; const approve = (password: string) => ({ decision: 'APPROVED', password, expectedBindingHash: 'a'.repeat(64) });

test('second factor on the host: required without any setting, a sign-in needs the code, and reset-second-factor helps after a lost phone', async () => {
  await w.setup(); const l = await w.login(); assert.equal(l.status, 200); const auth = { authorization: 'Bearer ' + l.json.data.token }; const own = { confirmPassword: w.password };
  assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).json.data.secondFactor.required, true); 
  const no = await w.local('POST', APPROVE, approve(w.password), auth); assert.equal(no.status, 403, no.body); assert.equal(no.json.error.code, 'SECOND_FACTOR_NOT_SET_UP');
  const s = await w.local('POST', '/v1/auth/second-factor/start', own, auth); assert.equal(s.status, 200, s.body);
  const c = await w.local('POST', '/v1/auth/second-factor/confirm', { code: totp(s.json.data.secret, stepAt(Date.now())) }, auth); assert.equal(c.status, 200, c.body); assert.equal((await w.login()).status, 401, 'the password alone no longer signs in');
  await w.h.shutdown('test'); const r = spawnSync(process.execPath, ['--no-warnings', MAIN, 'reset-second-factor', '--home', w.home], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr + r.stdout); assert.match(r.stdout, /second factor of owner is off/);
  await w.start(); await w.ready(); assert.equal((await w.login()).status, 200); assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).status, 401, 'earlier sign-ins ended');
});

test('second factor on the host: the owner can make it optional in config.json, and nothing but false does that', async () => {
  await opt.setup(); const l = await opt.login(); const auth = { authorization: 'Bearer ' + l.json.data.token }; assert.equal((await opt.local('GET', '/v1/auth/session', undefined, auth)).json.data.secondFactor.required, false);
  const r = await opt.local('POST', APPROVE, approve(opt.password), auth); assert.equal(r.status, 404, 'the password was enough; there is only no such approval: ' + r.body);
  assert.equal(parseConfig({}).requireSecondFactor, true); for (const v of ['false', 0, null, '']) assert.throws(() => parseConfig({ requireSecondFactor: v }), /true or false/);
});

test('second factor on the server: only an exact 0 makes it optional, and the start says so', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-2f-')); try {
    for (const [v, off] of [[undefined, false], ['1', false], ['false', false], ['', false], ['0', true]] as const) {
      const d = fs.mkdtempSync(path.join(dir, 'x')); fs.mkdirSync(path.join(d, 'anchors'), { mode: 0o700 }); const env: any = { ...process.env, AIF_DB_PATH: path.join(d, 'a.db'), AIF_ANCHOR_DIR: path.join(d, 'anchors'), AIF_SIGNING_KEY: randomBytes(32).toString('hex'), AIF_HTTP_PORT: '0', AIF_REQUIRE_SECOND_FACTOR: v }; if (v === undefined) delete env.AIF_REQUIRE_SECOND_FACTOR;
      const k = spawn(process.execPath, ['--no-warnings', SERVER], { env, stdio: ['ignore', 'ignore', 'pipe'] }); let out = ''; k.stderr.on('data', (x) => (out += x)); await until(() => out.includes('"listening"'), 20_000); k.kill('SIGTERM'); await new Promise((r) => k.on('exit', r));
      assert.equal(out.includes('SECOND_FACTOR_OPTIONAL'), off, `${v}`);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
