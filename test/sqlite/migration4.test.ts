/**
 * Migration 4 (admin_tokens): fresh installs, upgrades of a REAL Batch 2.1 database (fixture written by the Batch 2.1 code,
 * see repro/make-batch2.1-fixture.ts), concurrent upgrades, pre-upgrade backups, downgrade refusal.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { Db, MIGRATIONS, migrate, openSqliteBackend, readLineage, verifyDatabase } from '../../src/sqlite/index.ts';
import { DatabaseSync } from 'node:sqlite';
import { SECRET } from '../helpers.ts';
import { tmpDb } from './mp.ts';
import { anchorDirTmp, anchorFiles, codes } from './rb.ts';
import { stampede } from './stampede.ts';

const FIX = path.resolve(import.meta.dirname, '../fixtures/batch2.1-db');
const facts = JSON.parse(fs.readFileSync(path.join(FIX, 'fixture.json'), 'utf8'));
/** A private copy of the Batch 2.1 database and its anchor. */
const loadFixture = () => {
  const p = tmpDb(); const dir = anchorDirTmp(); fs.copyFileSync(path.join(FIX, 'aif.db'), p); fs.chmodSync(p, 0o600);
  const a = path.join(dir, `${facts.lineage}.anchor.db`); fs.copyFileSync(path.join(FIX, 'anchors', `${facts.lineage}.anchor.db`), a); fs.chmodSync(a, 0o600);
  return { p, dir };
};
const tables = (p: string) => { const d = new Db({ path: p, readOnly: true }); const t = d.all<any>("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").map((r) => r.name); d.close(); return t; };
/** Every row of every pre-existing application table (everything except the migration ledger and the lineage counter). */
const dump = (p: string, only?: string[]) => {
  const d = new Db({ path: p, readOnly: true }); const o: Record<string, unknown[]> = {};
  for (const t of only ?? tables(p)) if (t !== 'schema_migrations' && t !== 'aif_lineage') o[t] = d.all(`SELECT * FROM "${t}" ORDER BY rowid`);
  const sm = d.all<any>('SELECT * FROM schema_migrations ORDER BY id'); d.close(); return { rows: o, migrations: sm };
};
const gen = (p: string) => { const d = new Db({ path: p, readOnly: true }); const g = readLineage(d)!.gen; d.close(); return g; };
const anchorRow = (dir: string) => { const a = new DatabaseSync(path.join(dir, anchorFiles(dir)[0]), { readOnly: true }); const r: any = a.prepare('SELECT * FROM anchor').get(); a.close(); return r; };
const fwOnFixture = (backend: any, now?: () => number) => {
  const fw = new Firewall({ signingKey: facts.key, now: now ?? (() => facts.clock + 1000), backend }); const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) });
  fw.registerAdapter(pay); for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n)); return { fw, pay };
};
const refund = (fw: Firewall, amount: number, idem: string, approvalId?: string, sessionId = facts.sessionId) => fw.submit({ apiKey: facts.apiKey, sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey: idem, approvalId } as any);

test('the fixture really is a Batch 2.1 database (migrations 1-3, anchored, with security and financial state)', () => {
  const { p } = loadFixture();                                                                   // never open the fixture itself (even read-only creates -wal/-shm)
  assert.deepEqual(facts.migrations, [1, 2, 3]); assert.ok(!tables(p).includes('admin_tokens'));
  assert.equal(facts.spentToday, 800); assert.ok(facts.executions.some((e: any) => e.state === 'UNKNOWN'));
});

test('fresh install: all four migrations; admin_tokens enforces org scoping, hashes only, expiry, immutable identity, permanent revocation, no deletion', () => {
  const p = tmpDb(); const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: anchorDirTmp() });
  assert.deepEqual(b.db.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11]);
  b.registry.createOrg('orgA', 'A'); b.registry.createOrg('orgB', 'B'); b.registry.addUser('orgA', 'adminA', 'ORG_ADMIN'); b.registry.addUser('orgB', 'adminB', 'ORG_ADMIN');
  const H = (c: string) => c.repeat(64); const g0 = readLineage(b.db)!.gen;
  const ins = (id: string, org: string, user: string, hash: string, created = 100, expires = 200) => b.db.run('INSERT INTO admin_tokens (id, org_id, user_id, token_hash, created_at, expires_at) VALUES (?,?,?,?,?,?)', id, org, user, hash, created, expires);
  ins('tok_aaaaaaaa', 'orgA', 'adminA', H('a'));
  assert.ok(readLineage(b.db)!.gen > g0, 'writes to admin_tokens are guarded writes (rollback generation advances)');
  assert.throws(() => ins('tok_bbbbbbbb', 'orgA', 'adminB', H('b')), /FOREIGN KEY/);                 // a user of org B cannot hold an org A token
  assert.throws(() => ins('tok_cccccccc', 'orgA', 'adminA', 'not-a-hash'), /CHECK/);
  assert.throws(() => ins('tok_dddddddd', 'orgA', 'adminA', H('A')), /CHECK/);                       // lowercase hex only
  assert.throws(() => ins('tok_eeeeeeee', 'orgA', 'adminA', H('e'), 200, 200), /CHECK/);             // must expire after creation
  assert.throws(() => ins('tok_ffffffff', 'orgA', 'adminA', H('a')), /UNIQUE/);                      // one hash, one token
  assert.throws(() => ins('short', 'orgA', 'adminA', H('9')), /CHECK/);
  assert.throws(() => b.db.run("UPDATE admin_tokens SET token_hash=? WHERE id='tok_aaaaaaaa'", H('c')), /immutable/);
  assert.throws(() => b.db.run("UPDATE admin_tokens SET org_id='orgB', user_id='adminB' WHERE id='tok_aaaaaaaa'"), /immutable/);
  assert.throws(() => b.db.run("UPDATE admin_tokens SET expires_at=999 WHERE id='tok_aaaaaaaa'"), /immutable/);   // expiry cannot be extended...
  b.db.run("UPDATE admin_tokens SET expires_at=150 WHERE id='tok_aaaaaaaa'");                                       // ...only shortened
  assert.throws(() => b.db.run("UPDATE admin_tokens SET revoked_at=160 WHERE id='tok_aaaaaaaa'"), /CHECK/);        // revocation records who
  b.db.run("UPDATE admin_tokens SET revoked_at=160, revoked_by='adminA' WHERE id='tok_aaaaaaaa'");
  assert.throws(() => b.db.run("UPDATE admin_tokens SET revoked_at=NULL, revoked_by=NULL WHERE id='tok_aaaaaaaa'"), /stays revoked/);
  assert.throws(() => b.db.run("DELETE FROM admin_tokens WHERE id='tok_aaaaaaaa'"), /never deleted/);
  b.db.run("UPDATE admin_tokens SET last_used_at=120 WHERE id='tok_aaaaaaaa'");                                  // bookkeeping stays possible
  b.close();
});

test('upgrading a REAL Batch 2.1 database: every existing row is byte-identical, migration 4 is ONE guarded write, the anchor stays consistent, and security and financial state still enforce', async () => {
  const { p, dir } = loadFixture(); const before = dump(p); const g0 = gen(p);
  const b = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir });
  assert.equal(b.restoreState().status, 'FRESH');
  const after = dump(p, Object.keys(before.rows));
  assert.deepEqual(after.rows, before.rows, 'no existing record changed');
  assert.deepEqual(after.migrations.slice(0, 3), before.migrations, 'migrations 1-3 untouched (same checksums, same applied_at)');
  assert.deepEqual(after.migrations.map((m: any) => Number(m.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11]);
  assert.equal(gen(p), g0 + 7, 'exactly one guarded write per pending migration (4, 5, completion 6, 7, second factor 9, index 10 and credentials 11)'); const a = anchorRow(dir); assert.equal(Number(a.gen), g0 + 7); assert.equal(a.pending_tx, null);
  const { fw, pay } = fwOnFixture(b);
  // Session 2: state changes need an intent contract; an administrator attaches one to the pre-upgrade session first
  if (!fw.backend.intents.getContract(facts.sessionId)) fw.amendIntentContract('adminA', 'orgA', facts.sessionId, { objective: 'post-upgrade contract for the pre-existing session', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' }, 0);
  assert.equal(fw.verifyAudit('auditorA', 'orgA').ok, true); assert.equal(fw.policies.verify('orgA'), true); assert.ok(fw.policies.current('orgA').version >= 2);
  assert.equal(fw.containment.spentToday(facts.agentId, facts.clock), 800);
  assert.equal(fw.approvals.get('orgA', facts.consumedApprovalId)!.status, 'CONSUMED'); assert.equal(fw.approvals.get('orgA', facts.pendingApprovalId)!.status, 'PENDING');
  assert.equal(fw.registry.sessions.get(facts.taintedSessionId)!.tainted, true);
  const reuse = await refund(fw, 750, 'k-new-1', facts.consumedApprovalId); assert.notEqual(reuse.status, 'EXECUTED');
  assert.equal(codes(await refund(fw, 20, 'k-20'))[0], 'PRINCIPAL_INVALID', 'a session from then names a person who is not a user: it gets no credential');
  const s2 = fw.openSession({ orgId: 'orgA', agentId: facts.agentId, userId: 'adminA', instruction: 'x', intentContract: { objective: 'after the upgrade', allowedKinds: ['read', 'write', 'financial'] } }).id;
  const dup = await refund(fw, 20, 'k-20', undefined, s2); assert.equal(codes(dup)[0], 'DUPLICATE_OPERATION');
  const unk = await refund(fw, 30, 'k-new-2', undefined, s2); assert.ok(codes(unk).includes('UNRESOLVED_EXECUTION'), JSON.stringify(codes(unk)));   // the UNKNOWN payment still blocks
  assert.equal(pay.calls.length, 0, 'nothing was paid twice'); fw.close();
  const again = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); const g1 = gen(p);
  assert.equal(again.restoreState().status, 'FRESH'); assert.equal(gen(p), g1, 'a restart applies nothing'); again.close();
});

test('SIX processes upgrading the same Batch 2.1 database at the same instant: all succeed, migration 4 is recorded once, records intact, anchor consistent', async () => {
  for (let round = 0; round < 3; round++) {
    const { p, dir } = loadFixture(); const before = dump(p);
    const rs = await stampede(6, { mode: 'backend', path: p, key: SECRET, anchorDir: dir });
    assert.ok(rs.every((r) => r.ok && r.freshness === 'FRESH' && JSON.stringify(r.migrations) === '[1,2,3,4,5,6,7,9,10,11]'), `round ${round}: ${JSON.stringify(rs)}`);
    const after = dump(p, Object.keys(before.rows)); assert.deepEqual(after.rows, before.rows);
    assert.equal(after.migrations.filter((m: any) => Number(m.id) === 4).length, 1);
    const a = anchorRow(dir); assert.equal(Number(a.gen), gen(p)); assert.equal(a.pending_tx, null);
    assert.equal(verifyDatabase(p, SECRET, { anchorDir: dir }).ok, true);
  }
});

test('a backup taken BEFORE the upgrade: integrity verifies with allowStale (schema pending [4]), it is never accepted as current, and the CLI restores it (migrated during recovery, then locked down)', async () => {
  const { p, dir } = loadFixture(); const v3 = p + '.pre-upgrade.bak';
  fs.copyFileSync(p, v3);                                                                       // the backup: taken while the database was still Batch 2.1 (schema 1-3)
  const live = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); live.close();     // then the live database is upgraded (a guarded write: the backup is now older)
  const strict = verifyDatabase(v3, SECRET, { anchorDir: dir }); assert.equal(strict.ok, false);
  assert.deepEqual(strict.schema.pending, [4, 5, 6, 7, 9, 10, 11]); assert.equal(strict.freshness.status, 'ROLLBACK');
  const lax = verifyDatabase(v3, SECRET, { anchorDir: dir, allowStale: true }); assert.equal(lax.ok, true, JSON.stringify(lax));
  assert.throws(() => openSqliteBackend({ path: v3, key: SECRET, anchorDir: dir, readOnly: true }), /migration 4 not applied/);
  const cli = path.resolve(import.meta.dirname, '../../src/cli.ts');
  const rs = spawnSync(process.execPath, ['--no-warnings', cli, 'restore', '--from', v3], { env: { ...process.env, AIF_DB_PATH: p, AIF_SIGNING_KEY: SECRET, AIF_ANCHOR_DIR: dir }, encoding: 'utf8' });
  assert.equal(rs.status, 0, rs.stderr + rs.stdout); const o = JSON.parse(rs.stdout);
  assert.equal(o.freshnessBefore, 'ROLLBACK'); assert.equal(o.freshnessAfter, 'FRESH'); assert.equal(o.lockdown.orgs, 2);
  const d = new Db({ path: p, readOnly: true }); assert.deepEqual(d.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id)), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11]);
  assert.equal(d.get<any>("SELECT status FROM approvals WHERE id=?", facts.consumedApprovalId)!.status, 'CONSUMED'); d.close();
  assert.equal(verifyDatabase(p, SECRET, { anchorDir: dir }).ok, true);
  const a = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); const { fw } = fwOnFixture(a, Date.now);           // the CLI above used the real clock
  // Session 3 (DEC-S3-12): the lockdown also invalidates every agent key; the pre-restore key is refused, an administrator re-issues one
  assert.equal(codes(await refund(fw, 5, 'k-after-restore'))[0], 'UNAUTHENTICATED');
  const key2 = fw.rotateAgentKey('adminA', 'orgA', facts.agentId);   // adminA: the fixture's ORG_ADMIN
  const r2 = await fw.submit({ apiKey: key2, sessionId: facts.sessionId, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'k-after-restore-2' } as any);
  assert.equal(codes(r2)[0], 'ORG_SUSPENDED'); fw.close();          // kill switch on until reconciliation
});

test('an older build (migrations 1-3 only) refuses an upgraded database and changes nothing', () => {
  const p = tmpDb(); openSqliteBackend({ path: p, key: SECRET, anchorDir: anchorDirTmp() }).close();
  const db = new Db({ path: p }); const n0 = db.all('SELECT * FROM schema_migrations').length;
  assert.throws(() => migrate(db, MIGRATIONS.slice(0, 3)), /newer than the software/);
  assert.equal(db.all('SELECT * FROM schema_migrations').length, n0); db.close();
});

test('verification of an older schema: a CURRENT but not-yet-upgraded database is not "current schema" (fails strict, passes allowStale); an EDITED migration fails even with allowStale', () => {
  const { p, dir } = loadFixture();                                                           // not opened by the new build: still schema 1-3, anchor current
  const strict = verifyDatabase(p, SECRET, { anchorDir: dir });
  assert.equal(strict.freshness.status, 'FRESH'); assert.deepEqual(strict.schema.pending, [4, 5, 6, 7, 9, 10, 11]); assert.equal(strict.ok, false);
  assert.equal(verifyDatabase(p, SECRET, { anchorDir: dir, allowStale: true }).ok, true);
  const t = p + '.edited'; fs.copyFileSync(p, t); const d = new Db({ path: t }); d.exec("UPDATE schema_migrations SET checksum='edited' WHERE id=2"); d.close();
  const edited = verifyDatabase(t, SECRET, { anchorDir: dir, allowStale: true });
  assert.equal(edited.ok, false); assert.deepEqual(edited.schema.pending, [], 'an edited migration is never "just pending"');
});
