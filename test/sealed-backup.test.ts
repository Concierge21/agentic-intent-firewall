/** Encrypted backups (H-4): the file format, the operator tool, and the automatic backup of the Host Manager. Synthetic data only. */
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { randomBytes } from 'node:crypto'; import { spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { createBackupKey, isSealed, openSealed, readBackupKey, sealFile } from '../src/sealed-backup.ts';
import { openSqliteBackend } from '../src/sqlite/index.ts';
import { World, until } from './host/world.ts';
import { SECRET, world } from './helpers.ts';

const MB = 1 << 20, HEAD = 47, STEP = MB + 16; const made: string[] = []; const worlds: World[] = [];
const dir = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-seal-')); made.push(d); return d; };
after(async () => { for (const w of worlds) await w.end(); for (const d of made) fs.rmSync(d, { recursive: true, force: true }); });

test('sealed file: every size comes back exactly; nothing readable is in it; two seals of the same file differ', () => {
  const d = dir(), f = (n: string) => path.join(d, n), key = randomBytes(32);
  for (const n of [0, 1, MB - 1, MB, MB + 1, 2 * MB, 3 * MB + 17]) { const x = Buffer.alloc(n, 'customer-ada '); fs.writeFileSync(f('p' + n), x); sealFile(f('p' + n), f('s' + n), key); assert.ok(isSealed(f('s' + n))); assert.ok(!fs.readFileSync(f('s' + n)).includes('customer-ada')); openSealed(f('s' + n), f('o' + n), key); assert.ok(fs.readFileSync(f('o' + n)).equals(x), String(n)); }
  sealFile(f('p1'), f('again'), key); assert.ok(!fs.readFileSync(f('again')).equals(fs.readFileSync(f('s1')))); if (process.platform !== 'win32') assert.equal(fs.statSync(f('again')).mode & 0o077, 0);
  assert.throws(() => sealFile(f('p1'), f('again'), key), { code: 'EEXIST' }); assert.throws(() => openSealed(f('s1'), f('o1'), key), { code: 'EEXIST' }); assert.equal(isSealed(f('p0')), false);
});
test('sealed file: a changed, cut, extended or reordered file and a wrong key are refused, and no partial output stays', () => {
  const d = dir(), f = (n: string) => path.join(d, n), key = randomBytes(32); fs.writeFileSync(f('p'), randomBytes(2 * MB + 500)); sealFile(f('p'), f('s'), key); const s = fs.readFileSync(f('s'));
  const flip = (i: number) => { const b = Buffer.from(s); b[i] ^= 1; return b; }; const part = (i: number) => s.subarray(HEAD + i * STEP, HEAD + (i + 1) * STEP); const head = s.subarray(0, HEAD);
  const bad: Record<string, Buffer> = { magic: flip(0), salt: flip(10), prefix: flip(HEAD - 1), 'first chunk': flip(HEAD + 5), tag: flip(HEAD + STEP - 1), 'last byte': flip(s.length - 1), 'cut at a chunk boundary': s.subarray(0, HEAD + 2 * STEP), 'cut inside': s.subarray(0, s.length - 100), 'only the header': head, empty: Buffer.alloc(0), extended: Buffer.concat([s, Buffer.alloc(1)]), 'chunks swapped': Buffer.concat([head, part(1), part(0), part(2)]), 'chunk repeated': Buffer.concat([head, part(0), part(0), part(2)]), 'chunk missing': Buffer.concat([head, part(0), part(2)]) };
  for (const [name, b] of Object.entries(bad)) { fs.writeFileSync(f('b'), b); assert.throws(() => openSealed(f('b'), f('o'), key), /backup/, name); assert.equal(fs.existsSync(f('o')), false, name); }
  assert.throws(() => openSealed(f('s'), f('o'), randomBytes(32)), /wrong backup key/); assert.equal(fs.existsSync(f('o')), false);
  createBackupKey(f('k')); assert.equal(readBackupKey(f('k')).length, 32); assert.throws(() => createBackupKey(f('k')), { code: 'EEXIST' }); fs.writeFileSync(f('weak'), 'c2hvcnQ=', { mode: 0o600 }); assert.throws(() => readBackupKey(f('weak')), /does not hold/);
  if (process.platform !== 'win32') { fs.chmodSync(f('k'), 0o644); assert.throws(() => readBackupKey(f('k')), /accessible by group/); }
});
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
test('operator tool: an encrypted backup restores with its key and not without it; the live database is untouched by a refusal; no readable copy is left', async () => {
  const d = dir(), data = path.join(d, 'data'), db = path.join(data, 'aif.db'), bak = path.join(d, 'b.aifbak'), kf = path.join(d, 'backup.key'), other = path.join(d, 'other.key'); fs.mkdirSync(data); fs.mkdirSync(path.join(d, 'anchors'), { mode: 0o700 }); createBackupKey(kf); createBackupKey(other);
  const w = world({ fw: { backend: openSqliteBackend({ path: db, key: SECRET, anchorDir: path.join(d, 'anchors') }) } }); w.fw.close();
  const run = (a: string[], e: Record<string, string> = {}) => spawnSync(process.execPath, ['--no-warnings', CLI, ...a], { encoding: 'utf8', env: { PATH: process.env.PATH, AIF_DB_PATH: db, AIF_ANCHOR_DIR: path.join(d, 'anchors'), AIF_SIGNING_KEY: String(SECRET), ...e } as any }); const files = () => fs.readdirSync(data).filter((x) => !/^aif\.db(-wal|-shm)?$/.test(x));
  const b = run(['backup', '--to', bak], { AIF_BACKUP_KEY_FILE: kf }); assert.equal(b.status, 0, b.stderr); assert.equal(JSON.parse(b.stdout).encrypted, true); assert.ok(isSealed(bak)); assert.deepEqual(files(), []); assert.notEqual(run(['backup', '--to', bak, '--backup-key-file', kf]).status, 0, 'never overwrites');
  const before = fs.readFileSync(db); for (const [a, e, why] of [[[], {}, /is encrypted/], [['--backup-key-file', other], {}, /wrong backup key/]] as Array<[string[], any, RegExp]>) { const r = run(['restore', '--from', bak, ...a], e); assert.notEqual(r.status, 0); assert.match(r.stderr, why); assert.ok(fs.readFileSync(db).equals(before)); assert.deepEqual(files(), []); }
  const r = run(['restore', '--from', bak, '--backup-key-file', kf]); assert.equal(r.status, 0, r.stderr); assert.ok(JSON.parse(r.stdout).lockdown.orgs > 0, 'the lockdown ran'); assert.deepEqual(files(), []);
});
test('host: AIF makes an encrypted, verified backup by itself, not twice after a restart, and reports a failure without losing the last good one', async () => {
  const w = new World(); worlds.push(w); await w.setup(); await until(() => w.h.backup.state === 'ok', 40_000, 'first automatic backup'); const list = () => fs.readdirSync(w.p.backups); assert.equal(list().length, 1); const first = path.join(w.p.backups, list()[0]); assert.ok(isSealed(first)); assert.ok(!fs.readdirSync(path.dirname(w.p.db)).some((x) => x.startsWith('backup-work-')));
  const st = (await w.local('GET', '/host/api/status')).json.data.backup; assert.equal(st.state, 'ok'); assert.equal(st.encrypted, true); await w.h.shutdown('test');
  await w.start(); await w.ready(); await new Promise((r) => setTimeout(r, 2500)); assert.equal(list().length, 1, 'not due yet'); assert.equal(w.h.backup.state, 'ok');
  fs.rmSync(w.p.backupKey); fs.writeFileSync(w.p.backupKey, 'broken', { mode: 0o600 }); await w.h.backupNow(); assert.equal(w.h.backup.state, 'failed'); assert.equal(w.h.backup.file, first); assert.match(w.recovery(), /automatic backup failed/); assert.equal(list().length, 1); assert.equal(w.h.ready(), true, 'AIF itself keeps running');
  await w.h.shutdown('test'); const off = JSON.parse(fs.readFileSync(w.p.config, 'utf8')); w.config({ ...off, backup: { everyHours: 0, folder: '' } }); fs.rmSync(w.p.at('last-backup.json')); await w.start(); await w.ready(); await new Promise((r) => setTimeout(r, 1500)); assert.equal(list().length, 1, 'switched off');
});
