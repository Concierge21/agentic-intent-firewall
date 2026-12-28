/**
 * Migration 5 (admin_credentials + auth_throttle), owner-authorized 2026-11-06: fresh installs, schema constraints, upgrade of
 * a REAL Batch 2.1-closed database (schema 1-4, fixture written by that code: repro/make-batch2.1-closed-fixture.ts),
 * concurrent upgrades, tampering, pre-upgrade backups, restore lockdown, and the shared login throttle (persistent,
 * tenant-scoped, all-or-nothing, not bypassable by concurrent requests in several processes).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SimulatedAdapter, createMemoryBackend } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { Db, MIGRATIONS, backupDatabase, migrate, openSqliteBackend, postRestoreLockdown, readLineage, verifyDatabase } from '../../src/sqlite/index.ts';
import type { SqliteBackend } from '../../src/sqlite/index.ts';
import type { AuthPort } from '../../src/ports.ts';
import { checksum } from '../../src/sqlite/migrations.ts';
import { SECRET, TOOLS } from '../helpers.ts';
import { tmpDb } from './mp.ts';
import { anchorDirTmp, anchorFiles, codes } from './rb.ts';
import { barrier } from './barrier.ts';

const FIX = path.resolve(import.meta.dirname, '../fixtures/batch2.1-closed-db');
const facts = JSON.parse(fs.readFileSync(path.join(FIX, 'fixture.json'), 'utf8'));
const AUTH_WORKER = path.resolve(import.meta.dirname, '../workers/auth-worker.ts');
/** A private copy of the Batch 2.1-closed database and its anchor (the fixture itself is never opened). */
const loadFixture = () => {
  const p = tmpDb(); const dir = anchorDirTmp(); fs.copyFileSync(path.join(FIX, 'aif.db'), p); fs.chmodSync(p, 0o600);
  const a = path.join(dir, `${facts.lineage}.anchor.db`); fs.copyFileSync(path.join(FIX, 'anchors', `${facts.lineage}.anchor.db`), a); fs.chmodSync(a, 0o600);
  return { p, dir };
};
const tables = (p: string) => { const d = new Db({ path: p, readOnly: true }); const t = d.all<any>("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").map((r) => r.name); d.close(); return t; };
const dump = (p: string, only?: string[]) => {
  const d = new Db({ path: p, readOnly: true }); const o: Record<string, unknown[]> = {};
  for (const t of only ?? tables(p)) if (t !== 'schema_migrations' && t !== 'aif_lineage') o[t] = d.all(`SELECT * FROM "${t}" ORDER BY rowid`);
  const sm = d.all<any>('SELECT * FROM schema_migrations ORDER BY id'); d.close(); return { rows: o, migrations: sm };
};
const gen = (p: string) => { const d = new Db({ path: p, readOnly: true }); const g = readLineage(d)!.gen; d.close(); return g; };
const anchorRow = (dir: string) => { const a = new DatabaseSync(path.join(dir, anchorFiles(dir)[0]), { readOnly: true }); const r: any = a.prepare('SELECT * FROM anchor').get(); a.close(); return r; };
const fwOnFixture = (backend: any) => {
  const fw = new Firewall({ signingKey: facts.key, now: () => facts.clock + 1000, backend }); const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) });
  fw.registerAdapter(pay); for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n)); return { fw, pay };
};
const refund = (fw: Firewall, amount: number, idem: string, approvalId?: string, sessionId = facts.sessionId) => fw.submit({ apiKey: facts.apiKey, sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey: idem, approvalId } as any);
// a real Argon2id PHC string (of an unrelated password) and things that must NEVER be storable as a password hash
const PHC = '$argon2id$v=19$m=19456,t=2,p=1$mn7Ps+4k5MUza8geDwzpCQ$b0Wen0WHENhy9p9XEp/nxcf17sec05RgdRWslhvwafI';
const NOT_ARGON2ID = ['correct horse battery staple', 'x'.repeat(80), '$2b$12$' + 'a'.repeat(53), '$argon2i$v=19$m=19456,t=2,p=1$mn7Ps+4k5MUza8geDwzpCQ$b0Wen0WHENhy9p9XEp/nxcf17sec05RgdRWslhvwafI',
  '$argon2id$v=16$m=19456,t=2,p=1$mn7Ps+4k5MUza8geDwzpCQ$b0Wen0WHENhy9p9XEp/nxcf17sec05RgdRWslhvwafI', '$scrypt$ln=17,r=8,p=1$' + 'a'.repeat(60)];

test('the fixture really is a Batch 2.1-closed database (migrations 1-4, anchored, admin_tokens rows, security and financial state)', () => {
  const { p, dir } = loadFixture();
  assert.deepEqual(facts.migrations, [1, 2, 3, 4]); const t = tables(p);
  assert.ok(t.includes('admin_tokens') && !t.includes('admin_credentials') && !t.includes('auth_throttle'));
  assert.equal(facts.adminTokens.length, 2); assert.equal(facts.spentToday, 800); assert.ok(facts.executions.some((e: any) => e.state === 'UNKNOWN'));
  assert.equal(gen(p), facts.generation); assert.equal(Number(anchorRow(dir).gen), facts.generation);
});

test('fresh install: five migrations; admin_credentials accepts ONLY argon2id v=19 PHC strings, is org-scoped, immutable in identity, permanently disabled, never deleted; writes are guarded', () => {
  const p = tmpDb(); const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: anchorDirTmp() });
  assert.deepEqual(b.db.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]);
  assert.equal(b.db.get<any>('SELECT checksum FROM schema_migrations WHERE id=5')!.checksum, checksum(MIGRATIONS[4]));
  b.registry.createOrg('orgA', 'A'); b.registry.createOrg('orgB', 'B'); b.registry.addUser('orgA', 'adminA', 'ORG_ADMIN'); b.registry.addUser('orgB', 'adminB', 'ORG_ADMIN');
  const ins = (user: string, org: string, hash: string) => b.db.run('INSERT INTO admin_credentials (user_id, org_id, password_hash, created_at, updated_at) VALUES (?,?,?,?,?)', user, org, hash, 100, 100);
  for (const bad of NOT_ARGON2ID) assert.throws(() => ins('adminA', 'orgA', bad), /CHECK constraint/, `the database must refuse ${bad.slice(0, 20)}`);
  for (const bad of NOT_ARGON2ID) assert.throws(() => b.auth!.setPassword('orgA', 'adminA', bad, 100), /argon2id/);           // the store refuses before SQL
  assert.equal(b.db.get<any>('SELECT COUNT(*) AS n FROM admin_credentials')!.n, 0, 'nothing that is not an argon2id hash was stored');
  const g0 = readLineage(b.db)!.gen;
  ins('adminA', 'orgA', PHC); assert.ok(readLineage(b.db)!.gen > g0, 'a credential write is a guarded write (rollback generation advances)');
  assert.throws(() => ins('adminB', 'orgA', PHC), /FOREIGN KEY/);                                                             // a user of org B cannot get an org A credential
  assert.throws(() => b.auth!.setPassword('orgA', 'adminB', PHC, 100), (e: any) => e.code === 'NOT_FOUND');
  assert.throws(() => ins('adminA', 'orgA', PHC), /UNIQUE|PRIMARY KEY/);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET org_id='orgB' WHERE user_id='adminA'"), /immutable/);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET created_at=1 WHERE user_id='adminA'"), /immutable/);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET password_hash='plaintext-password-of-sixty-characters-or-more-xxxxxxxxxxxxxxx' WHERE user_id='adminA'"), /CHECK constraint/);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET updated_at=50 WHERE user_id='adminA'"), /CHECK constraint/);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET disabled_at=200 WHERE user_id='adminA'"), /CHECK constraint/);      // disabling records who did it
  assert.equal(b.auth!.disableCredential('orgB', 'adminA', 'x', 200), false, 'another org cannot disable it');
  assert.equal(b.auth!.disableCredential('orgA', 'adminA', 'adminA', 200), true); assert.equal(b.auth!.disableCredential('orgA', 'adminA', 'adminA', 201), false);
  assert.throws(() => b.db.run("UPDATE admin_credentials SET disabled_at=NULL, disabled_by=NULL WHERE user_id='adminA'"), /stays disabled/);
  assert.throws(() => b.db.run('UPDATE admin_credentials SET password_hash=? WHERE user_id=?', PHC.replace('mn7P', 'AAAA'), 'adminA'), /stays disabled/);
  assert.throws(() => b.auth!.setPassword('orgA', 'adminA', PHC, 300), (e: any) => e.code === 'CONFLICT');
  assert.throws(() => b.db.run("DELETE FROM admin_credentials WHERE user_id='adminA'"), /never deleted/);
  assert.throws(() => b.db.run("INSERT INTO auth_throttle (scope, window_start, attempts, updated_at) VALUES ('x', 1, 0, 1)"), /CHECK constraint/);
  assert.throws(() => b.db.run("INSERT INTO auth_throttle (scope, window_start, attempts, updated_at) VALUES ('ip:1', 1, -1, 1)"), /CHECK constraint/);
  b.close();
});

test('upgrading a REAL Batch 2.1-closed database (schema 1-4): every existing row incl. admin_tokens is byte-identical, migrations 1-4 untouched, migration 5 is ONE guarded write, and security and financial state still enforce', async () => {
  const { p, dir } = loadFixture(); const before = dump(p); const g0 = gen(p);
  const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir });
  assert.equal(b.restoreState().status, 'FRESH');
  const after = dump(p, Object.keys(before.rows));
  assert.deepEqual(after.rows, before.rows, 'no existing record changed (admin_tokens included)');
  assert.deepEqual(after.migrations.slice(0, 4), before.migrations, 'migrations 1-4 untouched (same checksums, same applied_at)');
  assert.deepEqual(after.migrations.map((m: any) => Number(m.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]);
  assert.equal(gen(p), g0 + 8, 'exactly one guarded write per pending migration (5, completion 6, 7, second factor 9, index 10, credentials 11, operations 12 and notices 13)'); const a = anchorRow(dir); assert.equal(Number(a.gen), g0 + 8); assert.equal(a.pending_tx, null);
  assert.ok(b.auth!.activeToken('tok_fixture_active', facts.clock + 1000), 'a token stored by the previous release is still usable');
  assert.equal(b.auth!.activeToken('tok_fixture_revoked', facts.clock + 1000), undefined, 'a token revoked by the previous release stays revoked');
  const { fw, pay } = fwOnFixture(b);
  // Session 2: state changes need an intent contract; an administrator attaches one to the pre-upgrade session first
  if (!fw.backend.intents.getContract(facts.sessionId)) fw.amendIntentContract('adminA', 'orgA', facts.sessionId, { objective: 'post-upgrade contract for the pre-existing session', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] }, 0);
  assert.equal(fw.audit.verify('orgA').ok, true); assert.equal(fw.policies.verify('orgA'), true);
  assert.equal(fw.containment.spentToday(facts.agentId, facts.clock + 1000), 800);
  assert.equal(fw.approvals.get('orgA', facts.consumedApprovalId)!.status, 'CONSUMED');
  assert.equal(codes(await refund(fw, 20, 'k-20'))[0], 'PRINCIPAL_INVALID', 'a session from then names a person who is not a user: it gets no credential');
  const s2 = fw.openSession({ orgId: 'orgA', agentId: facts.agentId, userId: 'adminA', instruction: 'x', intentContract: { objective: 'after the upgrade', allowedKinds: ['read', 'write', 'financial'] } }).id;
  assert.equal(codes(await refund(fw, 31, 'k-31', undefined, s2))[0], 'PAYMENT_IDENTITY_MISSING', 'its payment tool does not say what identifies a payment: it pays nothing until it does'); fw.registerTool('adminA', 'orgA', { ...fw.registry.tool('orgA', 'issue_refund')!, operation: TOOLS.find((t) => t.name === 'issue_refund')!.operation });
  const reuse = await refund(fw, 750, 'k-reuse', facts.consumedApprovalId, s2); assert.ok(codes(reuse).includes('APPROVAL_REUSED'), JSON.stringify(codes(reuse)));
  assert.equal(codes(await refund(fw, 20, 'k-20', undefined, s2))[0], 'DUPLICATE_OPERATION');
  assert.ok(codes(await refund(fw, 30, 'k-new', undefined, s2)).includes('UNRESOLVED_EXECUTION'));
  assert.equal(fw.registry.sessions.get(facts.taintedSessionId)!.tainted, true);
  assert.equal(pay.calls.length, 0, 'nothing was paid twice'); fw.close();
  const again = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); const g1 = gen(p);
  assert.equal(again.restoreState().status, 'FRESH'); assert.equal(gen(p), g1, 'a restart applies nothing'); again.close();
});

test('SIX processes upgrading the same Batch 2.1-closed database at the same instant: all succeed, migration 5 is recorded once, records intact, anchor consistent (3 rounds)', async () => {
  for (let round = 0; round < 3; round++) {
    const { p, dir } = loadFixture(); const before = dump(p);
    const { stampede } = await import('./stampede.ts');
    const rs = await stampede(6, { mode: 'backend', path: p, key: SECRET, anchorDir: dir });
    assert.ok(rs.every((r) => r.ok && r.freshness === 'FRESH' && JSON.stringify(r.migrations) === '[1,2,3,4,5,6,7,9,10,11,12,13]'), `round ${round}: ${JSON.stringify(rs)}`);
    const after = dump(p, Object.keys(before.rows)); assert.deepEqual(after.rows, before.rows);
    assert.equal(after.migrations.filter((m: any) => Number(m.id) === 5).length, 1);
    const a = anchorRow(dir); assert.equal(Number(a.gen), gen(p)); assert.equal(Number(a.gen), facts.generation + 8, 'exactly one guarded write per pending migration (5, completion 6, 7, second factor 9, index 10, credentials 11, operations 12 and notices 13) across six processes'); assert.equal(a.pending_tx, null);
    assert.equal(verifyDatabase(p, SECRET, { anchorDir: dir }).ok, true);
  }
});

test('migration 5 tampering stops startup; an edited migration 5 is never "pending"; an older build (migrations 1-4) refuses an upgraded database and changes nothing', () => {
  const { p, dir } = loadFixture(); openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }).close();
  const t = p + '.tampered'; fs.copyFileSync(p, t); const d = new Db({ path: t }); d.exec("UPDATE schema_migrations SET checksum='edited' WHERE id=5"); d.close();
  assert.throws(() => migrate(new Db({ path: t }), MIGRATIONS), /migration 5 .* was modified after being applied/);
  const v = verifyDatabase(t, SECRET, { anchorDir: dir, allowStale: true }); assert.equal(v.ok, false); assert.deepEqual(v.schema.pending, []);
  const db = new Db({ path: p }); const n0 = db.all('SELECT * FROM schema_migrations').length;
  assert.throws(() => migrate(db, MIGRATIONS.slice(0, 4)), /newer than the software/);
  assert.equal(db.all('SELECT * FROM schema_migrations').length, n0); db.close();
});

test('a backup taken BEFORE the upgrade (schema 1-4): verifies only with allowStale (pending [5]), is refused as current, and the CLI restore migrates it, locks down and REVOKES every admin token', async () => {
  const { p, dir } = loadFixture(); const v4 = p + '.pre-upgrade.bak'; fs.copyFileSync(p, v4);
  const live = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); live.close();
  const strict = verifyDatabase(v4, SECRET, { anchorDir: dir }); assert.equal(strict.ok, false);
  assert.deepEqual(strict.schema.pending, [5, 6, 7, 9, 10, 11, 12, 13]); assert.equal(strict.freshness.status, 'ROLLBACK');
  assert.equal(verifyDatabase(v4, SECRET, { anchorDir: dir, allowStale: true }).ok, true);
  const cli = path.resolve(import.meta.dirname, '../../src/cli.ts');
  const rs = spawnSync(process.execPath, ['--no-warnings', cli, 'restore', '--from', v4], { env: { ...process.env, AIF_DB_PATH: p, AIF_SIGNING_KEY: SECRET, AIF_ANCHOR_DIR: dir }, encoding: 'utf8' });
  assert.equal(rs.status, 0, rs.stderr + rs.stdout); const o = JSON.parse(rs.stdout);
  assert.equal(o.freshnessBefore, 'ROLLBACK'); assert.equal(o.freshnessAfter, 'FRESH'); assert.equal(o.lockdown.adminTokensRevoked, 1, 'the one active token');
  const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir });
  assert.deepEqual(b.db.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]);
  assert.equal(b.auth!.activeToken('tok_fixture_active', facts.clock + 1000), undefined, 'restore lockdown revoked it');
  assert.equal(b.auth!.getToken('orgA', 'tok_fixture_active')!.revokedBy, 'system:restore-lockdown');
  assert.equal(b.auth!.getToken('orgA', 'tok_fixture_revoked')!.revokedBy, 'adminA', 'an earlier revocation is kept as it was');
  b.close(); assert.equal(verifyDatabase(p, SECRET, { anchorDir: dir }).ok, true);
});

test('restore lockdown: a token revoked AFTER the backup cannot come back to life through the restored copy', async () => {
  const p = tmpDb(); const dir = anchorDirTmp(); const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }) as SqliteBackend;
  b.registry.createOrg('orgA', 'A'); b.registry.addUser('orgA', 'adminA', 'ORG_ADMIN');
  b.auth!.issueToken({ id: 'tok_stolen_1', orgId: 'orgA', userId: 'adminA', tokenHash: 'c'.repeat(64), label: 'login', createdAt: 10, expiresAt: 10_000_000 });
  const bak = p + '.bak'; await backupDatabase(b.db, bak);
  assert.equal(b.auth!.revokeToken('orgA', 'tok_stolen_1', 'adminA', 20), true); b.close();             // the owner revokes a stolen token...
  for (const s of ['-wal', '-shm']) fs.rmSync(p + s, { force: true }); fs.copyFileSync(bak, p);            // ...then an older backup is restored
  assert.throws(() => openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }), /RESTORE|rollback|ROLLBACK/i, 'the stale copy is refused at open');
  const rec = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir, recovery: true }) as SqliteBackend;
  assert.ok(rec.auth!.activeToken('tok_stolen_1', 30), 'the restored copy has forgotten the revocation');
  const l = postRestoreLockdown(rec, 40); assert.equal(l.adminTokensRevoked, 1); rec.close();
  const ok = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); assert.equal(ok.auth!.activeToken('tok_stolen_1', 50), undefined); ok.close();
});

/* ------------------------------------------------------------------ AuthPort semantics: memory and SQLite must agree */
const memAuth = () => { const b = createMemoryBackend(SECRET); b.registry.createOrg('orgA', 'A'); b.registry.createOrg('orgB', 'B'); b.registry.addUser('orgA', 'u1', 'ORG_ADMIN'); b.registry.addUser('orgB', 'u2', 'AUDITOR'); return { auth: b.auth!, close: () => {} }; };
const sqlAuth = () => { const b = openSqliteBackend({ path: tmpDb(), key: SECRET, anchorDir: anchorDirTmp() }); b.registry.createOrg('orgA', 'A'); b.registry.createOrg('orgB', 'B'); b.registry.addUser('orgA', 'u1', 'ORG_ADMIN'); b.registry.addUser('orgB', 'u2', 'AUDITOR'); return { auth: b.auth!, close: () => b.close() }; };

for (const [name, mk] of [['memory', memAuth], ['sqlite', sqlAuth]] as const) {
  test(`AuthPort (${name}): token validity is decided by the query (revoked / expired / idle), revocation is permanent and org-scoped`, () => {
    const { auth, close } = mk();
    auth.issueToken({ id: 'tok_aaaaaaaa', orgId: 'orgA', userId: 'u1', tokenHash: 'a'.repeat(64), label: 'login', createdAt: 1000, expiresAt: 5000 });
    assert.throws(() => auth.issueToken({ id: 'tok_bbbbbbbb', orgId: 'orgA', userId: 'u2', tokenHash: 'b'.repeat(64), label: 'x', createdAt: 1000, expiresAt: 5000 }), (e: any) => e.code === 'NOT_FOUND');   // user of another org
    assert.throws(() => auth.issueToken({ id: 'tok_cccccccc', orgId: 'orgA', userId: 'u1', tokenHash: 'RAWTOKEN'.repeat(8), label: 'x', createdAt: 1000, expiresAt: 5000 }), /hex/);
    assert.throws(() => auth.issueToken({ id: 'tok_dddddddd', orgId: 'orgA', userId: 'u1', tokenHash: 'd'.repeat(64), label: 'x', createdAt: 1000, expiresAt: 1000 }), /expire/);
    assert.ok(auth.activeToken('tok_aaaaaaaa', 4999)); assert.equal(auth.activeToken('tok_aaaaaaaa', 5000), undefined, 'expired at expiresAt');
    assert.ok(auth.activeToken('tok_aaaaaaaa', 1500, 600)); assert.equal(auth.activeToken('tok_aaaaaaaa', 1600, 600), undefined, 'idle since creation');
    auth.touchToken('tok_aaaaaaaa', 1550, 60); assert.ok(auth.activeToken('tok_aaaaaaaa', 2100, 600), 'use extends the idle window');
    auth.touchToken('tok_aaaaaaaa', 1560, 60); assert.equal(auth.getToken('orgA', 'tok_aaaaaaaa')!.lastUsedAt, 1550, 'touch is rate-limited');
    assert.equal(auth.getToken('orgB', 'tok_aaaaaaaa'), undefined); assert.equal(auth.revokeToken('orgB', 'tok_aaaaaaaa', 'u2', 2000), false, 'cross-tenant revoke refused');
    assert.equal(auth.revokeToken('orgA', 'tok_aaaaaaaa', 'u1', 2000), true); assert.equal(auth.revokeToken('orgA', 'tok_aaaaaaaa', 'u1', 2001), false);
    assert.equal(auth.activeToken('tok_aaaaaaaa', 2000), undefined); assert.equal(auth.getToken('orgA', 'tok_aaaaaaaa')!.revokedBy, 'u1');
    auth.issueToken({ id: 'tok_eeeeeeee', orgId: 'orgA', userId: 'u1', tokenHash: 'e'.repeat(64), label: 'cli', createdAt: 1000, expiresAt: 9000 });
    auth.issueToken({ id: 'tok_ffffffff', orgId: 'orgA', userId: 'u1', tokenHash: 'f'.repeat(64), label: 'cli', createdAt: 1000, expiresAt: 9000 });
    assert.throws(() => auth.issueToken({ id: 'tok_gggggggg', orgId: 'orgA', userId: 'u1', tokenHash: 'f'.repeat(64), label: 'dup', createdAt: 1000, expiresAt: 9000 }));    // a hash is unique
    assert.equal(auth.revokeUserTokens('orgB', 'u1', 'u2', 3000), 0); assert.equal(auth.revokeUserTokens('orgA', 'u1', 'u1', 3000), 2);
    assert.deepEqual(auth.listTokens('orgA').map((t) => [t.id, t.revokedAt !== undefined]), [['tok_aaaaaaaa', true], ['tok_eeeeeeee', true], ['tok_ffffffff', true]]);
    assert.deepEqual(auth.listTokens('orgB'), []);
    close();
  });

  test(`AuthPort (${name}): login throttle is fixed-window, all-or-nothing across scopes, tenant-scoped, clearable and refundable`, () => {
    const { auth, close } = mk(); const W = 1000;
    const acctA = { scope: 'acct:orgA:u1', max: 3 }, acctB = { scope: 'acct:orgB:u1', max: 3 }, ip = { scope: 'ip:203.0.113.9', max: 5 };
    for (let i = 0; i < 3; i++) assert.equal(auth.throttleTake([acctA, ip], W, 100 + i).ok, true);
    const no = auth.throttleTake([acctA, ip], W, 200); assert.equal(no.ok, false); assert.equal((no as any).scope, 'acct:orgA:u1'); assert.equal((no as any).retryAfterMs, 900);
    assert.equal(auth.throttleTake([acctB, ip], W, 200).ok, true, 'the same user id in ANOTHER tenant is a different account');
    assert.equal(auth.throttleTake([ip], W, 200).ok, true, 'the refused attempt charged nothing (ip has 4 of 5)');
    assert.equal(auth.throttleTake([acctB, ip], W, 201).ok, false, 'ip exhausted (5 of 5): refused, and acctB is not charged');
    assert.equal(auth.throttleTake([acctB], W, 202).ok, true); assert.equal(auth.throttleTake([acctB], W, 203).ok, true); assert.equal(auth.throttleTake([acctB], W, 204).ok, false, 'acctB had 1 + 2 = 3');
    assert.equal(auth.throttleTake([acctA], W, 1100).ok, true, 'a new window starts after windowMs');
    auth.throttleClear('acct:orgB:u1', 300); assert.equal(auth.throttleTake([acctB], W, 300).ok, true);
    auth.throttleRefund('ip:203.0.113.9', 300); assert.equal(auth.throttleTake([ip], W, 300).ok, true); assert.equal(auth.throttleTake([ip], W, 301).ok, false);
    assert.ok(auth.throttlePrune(5000, W) >= 3); assert.equal(auth.throttleTake([acctA], W, 5000).ok, true);
    close();
  });
}

test('login throttle state is DURABLE: counters and token revocations survive a restart (SQLite)', () => {
  const p = tmpDb(); const dir = anchorDirTmp();
  const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); b.registry.createOrg('orgA', 'A'); b.registry.addUser('orgA', 'u1', 'ORG_ADMIN');
  for (let i = 0; i < 5; i++) b.auth!.throttleTake([{ scope: 'acct:orgA:u1', max: 5 }], 60_000, 1000);
  b.auth!.issueToken({ id: 'tok_persist1', orgId: 'orgA', userId: 'u1', tokenHash: '1'.repeat(64), label: 'login', createdAt: 1000, expiresAt: 99_999 });
  b.auth!.revokeToken('orgA', 'tok_persist1', 'u1', 1001); b.auth!.setPassword('orgA', 'u1', PHC, 1000); b.close();
  const r = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir });
  assert.equal(r.auth!.throttleTake([{ scope: 'acct:orgA:u1', max: 5 }], 60_000, 2000).ok, false, 'a restart does not reset the lockout');
  assert.equal(r.auth!.activeToken('tok_persist1', 2000), undefined); assert.equal(r.auth!.credential('u1')!.passwordHash, PHC); r.close();
});

test('login throttle cannot be bypassed by concurrency: 8 processes x 10 simultaneous attempts against one account (limit 5) are granted EXACTLY 5 in total (3 rounds)', async () => {
  for (let round = 0; round < 3; round++) {
    const p = tmpDb(); const dir = anchorDirTmp();
    const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); b.close();
    const cfg = { path: p, key: SECRET, anchorDir: dir, attempts: 10, windowMs: 60_000, now: 1_000_000, scopes: [{ scope: 'acct:orgA:victim', max: 5 }, { scope: 'ip:198.51.100.7', max: 1000 }] };
    const rs = await barrier(AUTH_WORKER, Array.from({ length: 8 }, () => cfg));
    assert.ok(rs.every((r) => r.ok), JSON.stringify(rs));
    assert.equal(rs.reduce((n, r) => n + r.granted, 0), 5, `round ${round}: ${JSON.stringify(rs)}`);
    assert.equal(rs.reduce((n, r) => n + r.refused, 0), 75);
    const d = new Db({ path: p, readOnly: true });
    assert.deepEqual(d.all<any>('SELECT scope, attempts FROM auth_throttle ORDER BY scope').map((r) => [r.scope, Number(r.attempts)]), [['acct:orgA:victim', 5], ['ip:198.51.100.7', 5]], 'refused attempts charged nothing');
    d.close();
  }
});

test('differential: memory and SQLite AuthPorts give identical answers to the same random throttle sequence', () => {
  const m = memAuth(), s = sqlAuth(); let seed = 42; const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) % 2 ** 31; return seed % n; };
  const scopes = ['acct:orgA:u1', 'acct:orgB:u1', 'ip:a', 'ip:b']; let t = 0;
  for (let i = 0; i < 400; i++) {
    t += rnd(40); const op = rnd(10); const sc = [{ scope: scopes[rnd(4)], max: 1 + rnd(4) }, { scope: scopes[rnd(4)], max: 2 + rnd(6) }].filter((x, j, a) => a.findIndex((y) => y.scope === x.scope) === j);
    if (op < 7) assert.deepEqual(m.auth.throttleTake(sc, 300, t), s.auth.throttleTake(sc, 300, t), `step ${i}`);
    else if (op === 7) { m.auth.throttleClear(sc[0].scope, t); s.auth.throttleClear(sc[0].scope, t); }
    else if (op === 8) { m.auth.throttleRefund(sc[0].scope, t); s.auth.throttleRefund(sc[0].scope, t); }
    else assert.equal(m.auth.throttlePrune(t, 300), s.auth.throttlePrune(t, 300), `prune ${i}`);
  }
  s.close();
});
