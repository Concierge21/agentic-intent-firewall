/** Case B2: does AIF have a user account of its own? An observation; the protection is the account itself, which the last test shows with real files. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { accountPosture, requireOwnAccount } from '../../src/account.ts';

const fake = (ps: Record<number, [number, number, string]>, shell = '/usr/sbin/nologin') => ({ platform: 'linux' as const, uid: 900, pid: 50, list: () => [...Object.keys(ps), 'self', 'net'], read: (f: string) => { if (f === '/etc/passwd') return `root:x:0:0::/root:/bin/bash\naif:x:900:900::/var/lib/aif:${shell}\n`; const p = ps[Number(f.split('/')[2])]; if (!p) throw new Error('gone'); return `Name:\t${p[2]}\nState:\tS (sleeping)\nPPid:\t${p[0]}\nUid:\t${p[1]}\t${p[1]}\t${p[1]}\t${p[1]}\n`; } });
const base = { 1: [0, 0, 'systemd'], 50: [1, 900, 'node'], 60: [50, 900, 'connector'], 61: [60, 900, 'child'], 70: [1, 1000, 'shell'] } as Record<number, [number, number, string]>;
test('own account: AIF, what it started and what started it count as AIF; anything else under the account does not', () => {
  assert.equal(accountPosture(fake(base)).state, 'own'); const x = accountPosture(fake({ ...base, 80: [70, 900, 'agent'] })); assert.equal(x.state, 'shared'); assert.equal(x.others, 1); assert.deepEqual(x.examples, ['agent']); assert.match(x.note, /can read AIF's keys/);
  assert.equal(accountPosture(fake({ ...base, 40: [1, 900, 'sh'], 50: [40, 900, 'node'], 41: [40, 900, 'sibling'] })).others, 1, 'a sibling started by the same shell is not AIF'); assert.equal(accountPosture(fake(base, '/bin/bash')).state, 'shared', 'an account people sign in to');
  assert.equal(accountPosture({ ...fake(base), uid: 0 }).state, 'administrator'); assert.equal(accountPosture({ platform: 'win32' }).state, 'unknown');
});
test('own account: required and not there, AIF does not start; not required, it says so', () => {
  const at = (state: 'own' | 'shared' | 'administrator' | 'unknown') => () => ({ state, others: 0, examples: [], note: 'x' }); for (const s of ['shared', 'administrator', 'unknown'] as const) { assert.throws(() => requireOwnAccount({ AIF_REQUIRE_OWN_ACCOUNT: '1' }, at(s)), /ACCOUNT_SHARED|AIF_REQUIRE_OWN_ACCOUNT/); assert.equal(requireOwnAccount({}, at(s)).state, s); }
  requireOwnAccount({ AIF_REQUIRE_OWN_ACCOUNT: '1' }, at('own')); assert.throws(() => requireOwnAccount({ AIF_REQUIRE_OWN_ACCOUNT: 'yes' }, at('own')), /0 or 1/);
});
test('own account, for real: the shipped server refuses when it must have one and does not; a program of another account cannot read a provider password', { skip: process.platform === 'linux' && process.getuid?.() === 0 ? false : 'needs two accounts' }, async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-acc-')); fs.chmodSync(d, 0o755); const priv = path.join(d, 'aif'); fs.mkdirSync(priv, { mode: 0o700 }); const f = path.join(priv, 'pay.token'); fs.writeFileSync(f, 'provider-password', { mode: 0o600 }); for (const x of [priv, f]) fs.chownSync(x, 60_601, 60_601);
  const as = (uid: number, ...cmd: string[]) => spawnSync('setpriv', [`--reuid=${uid}`, `--regid=${uid}`, '--clear-groups', ...cmd], { encoding: 'utf8' });
  assert.equal(as(60_601, 'cat', f).stdout, 'provider-password', 'B2: under the same account nothing stops it'); const no = as(60_602, 'cat', f); assert.equal(no.stdout, ''); assert.match(no.stderr, /Permission denied/);
  const src = path.join(import.meta.dirname, '../../src/account.ts'); const say = `import { accountPosture } from ${JSON.stringify(src)}; console.log(JSON.stringify(accountPosture()));`; const look = () => JSON.parse(as(60_601, process.execPath, '--no-warnings', '--input-type=module', '-e', say).stdout);
  const readable = spawnSync('setpriv', ['--reuid=60601', '--regid=60601', '--clear-groups', 'test', '-r', src]).status === 0; if (readable) { assert.equal(look().others, 0); const k = spawn('setpriv', ['--reuid=60601', '--regid=60601', '--clear-groups', 'sleep', '30']); try { const until = Date.now() + 10_000; let seen = look().examples; while (seen[0] !== 'sleep' && Date.now() < until) seen = look().examples; assert.deepEqual(seen, ['sleep']); } finally { k.kill('SIGKILL'); } }
  const st = path.join(d, 'state'); assert.equal(spawnSync(process.execPath, ['--no-warnings', path.join(import.meta.dirname, '../../sandbox/provision.ts'), 'init', st]).status, 0); const r = spawnSync(process.execPath, ['--no-warnings', path.join(import.meta.dirname, '../../src/server-main.ts')], { encoding: 'utf8', timeout: 20_000, env: { PATH: process.env.PATH!, AIF_REQUIRE_OWN_ACCOUNT: '1', AIF_DB_PATH: path.join(st, 'aif.db'), AIF_ANCHOR_DIR: path.join(st, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(st, 'signing.key'), AIF_KEYRING_DIR: path.join(st, 'keyring'), AIF_HTTP_PORT: '0' } }); assert.notEqual(r.status, 0); assert.match(r.stderr, /refusing to start.*AIF_REQUIRE_OWN_ACCOUNT/s);
});
