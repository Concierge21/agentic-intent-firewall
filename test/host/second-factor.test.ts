/** The second factor with a real Host Manager and engine: the setting, the sign-in, and the command for a lost phone. */
import { test, after } from 'node:test'; import assert from 'node:assert/strict'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { World } from './world.ts'; import { stepAt, totp } from '../../src/auth/second-factor.ts';
const MAIN = fileURLToPath(new URL('../../src/host/main.ts', import.meta.url)); const w = new World({ requireSecondFactor: true }); after(() => w.end());

test('second factor on the host: the setting reaches the engine, a sign-in needs the code, and reset-second-factor helps after a lost phone', async () => {
  await w.setup(); const l = await w.login(); assert.equal(l.status, 200); const auth = { authorization: 'Bearer ' + l.json.data.token }; const own = { confirmPassword: w.password };
  assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).json.data.secondFactor.required, true); const s = await w.local('POST', '/v1/auth/second-factor/start', own, auth); assert.equal(s.status, 200, s.body);
  const c = await w.local('POST', '/v1/auth/second-factor/confirm', { code: totp(s.json.data.secret, stepAt(Date.now())) }, auth); assert.equal(c.status, 200, c.body); assert.equal((await w.login()).status, 401, 'the password alone no longer signs in');
  await w.h.shutdown('test'); const r = spawnSync(process.execPath, ['--no-warnings', MAIN, 'reset-second-factor', '--home', w.home], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr + r.stdout); assert.match(r.stdout, /second factor of owner is off/);
  await w.start(); await w.ready(); assert.equal((await w.login()).status, 200); assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).status, 401, 'earlier sign-ins ended');
});
