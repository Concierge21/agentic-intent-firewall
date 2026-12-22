/** The supply-chain checker must notice what it claims to notice. Works in throwaway Git repositories; no network. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '../..');
function repo(edit: (dir: string, commit: (m: string) => void) => void) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-supply-')); fs.mkdirSync(path.join(d, 'verification'));
  for (const f of ['package-lock.json', 'package.json', 'verification/supply-chain.mjs']) fs.copyFileSync(path.join(ROOT, f), path.join(d, f));
  fs.writeFileSync(path.join(d, 'verification/secret-scan-reviewed.json'), '{}');
  const git = (...a: string[]) => { const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...a], { cwd: d, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); };
  git('init', '-q'); const commit = (m: string) => { git('add', '-A'); git('commit', '-qm', m); }; commit('start'); edit(d, commit);
  const r = spawnSync(process.execPath, ['verification/supply-chain.mjs', '--offline'], { cwd: d, encoding: 'utf8' });
  fs.rmSync(d, { recursive: true }); return r;
}

test('supply chain: a clean project has no failure, and a check that could not run is never reported as fine', () => {
  const r = repo(() => {}); assert.ok(!/FAIL/.test(r.stdout), r.stdout + r.stderr); assert.match(r.stdout, /OK\s+secrets in history: 4 file versions/);
  assert.match(r.stdout, /UNCHECKED\s+vulnerabilities/); assert.equal(r.status, 1, 'offline is not a pass');
});
test('supply chain: a secret that was committed and then deleted is found, and its value is not printed', () => {
  const secret = 'sk_' + 'live_' + randomBytes(16).toString('hex'); const admin = 'aift.tok_' + randomBytes(9).toString('hex') + '.' + randomBytes(32).toString('base64url');
  const r = repo((d, commit) => { fs.writeFileSync(path.join(d, 'oops.txt'), `a=${secret}\nb=${admin}\n`); commit('oops'); fs.rmSync(path.join(d, 'oops.txt')); commit('remove it'); });
  assert.match(r.stdout, /FAIL\s+secrets in history/); assert.match(r.stdout, /stripe [0-9a-f]{12} oops\.txt/); assert.match(r.stdout, /aifAdminToken [0-9a-f]{12} oops\.txt/);
  assert.ok(!r.stdout.includes(secret) && !r.stdout.includes(admin));
});
test('supply chain: a package without a hash, from another source, or with an install script is reported', () => {
  const change = (f: (p: any) => void) => repo((d) => { const p = path.join(d, 'package-lock.json'); const j = JSON.parse(fs.readFileSync(p, 'utf8')); f(j.packages['node_modules/@noble/hashes']); fs.writeFileSync(p, JSON.stringify(j)); }).stdout;
  assert.match(change((p) => { delete p.integrity; }), /FAIL\s+lockfile.*@noble\/hashes/);
  assert.match(change((p) => { p.resolved = 'https://packages.example.invalid/x.tgz'; }), /FAIL\s+lockfile.*@noble\/hashes/);
  assert.match(change((p) => { p.hasInstallScript = true; }), /REVIEW\s+install scripts.*@noble\/hashes/);
});
