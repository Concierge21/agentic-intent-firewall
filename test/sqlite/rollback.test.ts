/**
 * Batch 2.1 / D-1: a database restored or copied from an OLDER state must fail closed, wherever it is opened on this host,
 * until an operator completes restore recovery. Plus the anchor's own failure modes. All in-process, deterministic.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Db, migrate, openSqliteBackend, postRestoreLockdown, readLineage, verifyDatabase } from '../../src/sqlite/index.ts';
import { SECRET } from '../helpers.ts';
import { tmpDb } from './mp.ts';
import { anchorDirTmp, anchorFiles, approved, codes, copyTo, fwOn, openAt, pay, rbWorld, restoreInPlace, snapshot } from './rb.ts';

const REFUSED = { code: 'RESTORE_RECOVERY_REQUIRED' };
const statusOf = (file: string, dir: string) => verifyDatabase(file, SECRET, { anchorDir: dir, allowStale: true }).freshness.status;

test('a new database is anchored on creation: lineage inside, anchor OUTSIDE (0700 directory, 0600 file), verify reports FRESH', () => {
  const w = rbWorld(); const lin = readLineage(w.backend.db)!;
  assert.match(lin.lineage, /^[0-9a-f]{32}$/);
  assert.deepEqual(anchorFiles(w.anchorDir), [`${lin.lineage}.anchor.db`]);
  assert.equal(fs.statSync(w.anchorDir).mode & 0o777, 0o700); assert.equal(fs.statSync(path.join(w.anchorDir, `${lin.lineage}.anchor.db`)).mode & 0o777, 0o600);
  assert.notEqual(path.dirname(w.path), w.anchorDir);
  const v = verifyDatabase(w.path, SECRET, { anchorDir: w.anchorDir }); assert.equal(v.ok, true); assert.equal(v.freshness.status, 'FRESH');
  assert.ok(lin.gen > 0, 'the setup writes advanced the generation'); w.fw.close();
});

test('an older backup restored IN PLACE is refused at open, after every restart, by verify, and cannot pay with an already-used approval', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const bak = await snapshot(w);
  assert.equal((await pay(w.fw, w, s.id, 750, 'k-use', apr)).status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1);
  w.fw.close(); const ino = fs.statSync(w.path).ino; restoreInPlace(bak, w.path); assert.equal(fs.statSync(w.path).ino, ino, 'same file, contents replaced');
  for (let restart = 0; restart < 3; restart++) assert.throws(() => openAt(w.path, w.anchorDir), REFUSED);
  assert.equal(verifyDatabase(w.path, SECRET, { anchorDir: w.anchorDir }).ok, false); assert.equal(statusOf(w.path, w.anchorDir), 'ROLLBACK');
  const r = fwOn(openAt(w.path, w.anchorDir, { recovery: true }), w);
  const again = await pay(r.fw, w, s.id, 750, 'k-replay', apr);
  assert.deepEqual([again.status, codes(again)[0], r.pay.calls.length], ['FAILED_CLOSED', 'RESTORE_RECOVERY_REQUIRED', 0]); r.fw.close();
});

test('an older backup opened at a NEW path on the same host (same anchor directory) is refused the same way', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w);
  await w.refund(s.id, 20, 'k-after');
  for (const f of [bak, copyTo(bak, path.join(path.dirname(w.path), 'moved.db')), copyTo(bak, path.join(anchorDirTmp(), 'elsewhere.db'))]) {
    assert.throws(() => openAt(f, w.anchorDir), REFUSED); assert.equal(statusOf(f, w.anchorDir), 'ROLLBACK');
  }
  w.fw.close();
});

test('a backup only ONE transaction old is detected, in place (same inode) and at another path', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const bak = await snapshot(w);
  assert.equal((await pay(w.fw, w, s.id, 750, 'k-use', apr)).status, 'EXECUTED');    // exactly the transactions of ONE submit after the backup
  assert.throws(() => openAt(copyTo(bak, w.path + '.elsewhere'), w.anchorDir), REFUSED);
  w.fw.close(); restoreInPlace(bak, w.path);
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ROLLBACK');
});

test('a CURRENT copy is not a rollback; as soon as either copy writes, the other is refused, so one approval can never be used by both', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const copy = await snapshot(w);                                                          // identical state, no write since
  const b = fwOn(openAt(copy, w.anchorDir), w);                                            // accepted: nothing is missing from it
  assert.equal((await pay(w.fw, w, s.id, 750, 'k-a', apr)).status, 'EXECUTED');           // the original writes first...
  const r = await pay(b.fw, w, s.id, 750, 'k-b', apr);                                     // ...so the copy is now behind
  assert.deepEqual([r.status, codes(r)[0], b.pay.calls.length, w.pay.calls.length], ['FAILED_CLOSED', 'RESTORE_RECOVERY_REQUIRED', 0, 1]);
  assert.throws(() => (b.fw.backend as any).registry.setOrgSuspended('orgA', true), REFUSED);           // and every write path on it is refused
  b.fw.close(); w.fw.close();
});

test('a write left UNCONFIRMED by a crashed writer: the same file recovers by itself, a copy of that file is refused (fork suspected)', async () => {
  const w = rbWorld(); const s = w.session(); const copy = await snapshot(w);
  const raw = w.backend.db.raw; const exec = raw.exec.bind(raw); let armed = true;
  (raw as any).exec = (sql: string) => { if (armed && sql === 'COMMIT') { armed = false; throw new Error('simulated crash before COMMIT'); } return exec(sql); };
  assert.throws(() => w.backend.audit.append('orgA', 'test', 'c', {}, 1), /simulated crash/);   // the anchor announced a write that never committed
  (raw as any).exec = exec;
  assert.throws(() => openAt(copy, w.anchorDir), REFUSED); assert.equal(statusOf(copy, w.anchorDir), 'FORK_SUSPECTED');
  w.backend.audit.append('orgA', 'test', 'c2', {}, 2);                                     // the SAME file is recognised and continues
  assert.equal(statusOf(w.path, w.anchorDir), 'FRESH'); assert.equal(statusOf(copy, w.anchorDir), 'ROLLBACK');
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).status, 'EXECUTED'); w.fw.close();
});

test('a missing anchor (or anchor directory) is refused and NEVER silently re-created', async () => {
  const w = rbWorld(); w.fw.close(); const lin = readLineage(new Db({ path: w.path, readOnly: true }))!;
  for (const f of anchorFiles(w.anchorDir)) for (const s of ['', '-wal', '-shm']) fs.rmSync(path.join(w.anchorDir, f + s), { force: true });
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.throws(() => openAt(w.path, w.anchorDir), REFUSED);
  assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_MISSING'); assert.deepEqual(anchorFiles(w.anchorDir), [], 'nothing was re-created');
  assert.equal(verifyDatabase(w.path, SECRET, { anchorDir: w.anchorDir }).ok, false);
  const other = path.join(anchorDirTmp(), 'never-created');
  assert.throws(() => openAt(w.path, other), REFUSED); assert.equal(fs.existsSync(other), false);
  assert.ok(lin.lineage);
});

test('a corrupted anchor, an anchor edited to bless an old copy, and an anchor of ANOTHER lineage are refused', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w); await w.refund(s.id, 20, 'k1'); w.fw.close();
  const af = path.join(w.anchorDir, anchorFiles(w.anchorDir)[0]);
  const oldGen = readLineage(new Db({ path: bak, readOnly: true }))!.gen;
  // (a) edited: generation lowered to the backup's, checksum NOT recomputed (an attacker without the algorithm, or bit rot)
  const a = new DatabaseSync(af); a.exec(`UPDATE anchor SET gen = ${oldGen} WHERE id = 1`); a.close();
  assert.throws(() => openAt(bak, w.anchorDir), REFUSED); assert.equal(statusOf(bak, w.anchorDir), 'ANCHOR_INVALID');
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED);
  // (b) garbage bytes
  for (const s2 of ['-wal', '-shm']) fs.rmSync(af + s2, { force: true }); fs.writeFileSync(af, Buffer.alloc(8192, 0x5a)); fs.chmodSync(af, 0o600);
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_INVALID');
  // (c) a perfectly valid anchor that belongs to another database
  const w2 = rbWorld({}, anchorDirTmp()); w2.fw.close();
  const other = path.join(w2.anchorDir, anchorFiles(w2.anchorDir)[0]); fs.copyFileSync(other, af);
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_INVALID');
});

test('documented limitation: whoever can rewrite the anchor AND recompute its checksum can bless an old copy (the anchor is not tamper-proof)', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w); await w.refund(s.id, 20, 'k1'); w.fw.close();
  const lin = readLineage(new Db({ path: bak, readOnly: true }))!; const af = path.join(w.anchorDir, anchorFiles(w.anchorDir)[0]);
  const crypto = await import('node:crypto'); const a = new DatabaseSync(af);
  const r: any = a.prepare('SELECT * FROM anchor').get();
  const row = { lineage: r.lineage, gen: lin.gen, tx: lin.tx, file: r.file, pending_gen: null, pending_tx: null, pending_file: null, updated_at: 1 };
  const sum = crypto.createHash('sha256').update(JSON.stringify([row.lineage, row.gen, row.tx, row.file, null, null, null, 1])).digest('hex');
  a.prepare('UPDATE anchor SET gen=?, tx=?, pending_gen=NULL, pending_tx=NULL, pending_file=NULL, updated_at=1, checksum=? WHERE id=1').run(lin.gen, lin.tx, sum); a.close();
  assert.equal(statusOf(bak, w.anchorDir), 'FRESH', 'a forged anchor is accepted: protect the anchor directory (see trust model)');
});

test('an insecure anchor directory (group/world writable) or an anchor file readable by others is refused', async () => {
  const w = rbWorld(); w.fw.close(); const af = path.join(w.anchorDir, anchorFiles(w.anchorDir)[0]);
  fs.chmodSync(w.anchorDir, 0o777); assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_INSECURE');
  fs.chmodSync(w.anchorDir, 0o700); fs.chmodSync(af, 0o644); assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_INSECURE');
  fs.chmodSync(af, 0o600); openAt(w.path, w.anchorDir).close();                              // back to normal once fixed
});

test('the ANCHOR itself rolled back (an old anchor file put back under a newer database) is refused', async () => {
  const w = rbWorld(); const s = w.session(); w.fw.close();
  const af = path.join(w.anchorDir, anchorFiles(w.anchorDir)[0]); const saved = af + '.saved'; fs.copyFileSync(af, saved);
  const b = fwOn(openAt(w.path, w.anchorDir), w); await b.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 3 } }); b.fw.close();
  for (const s2 of ['-wal', '-shm']) fs.rmSync(af + s2, { force: true }); fs.copyFileSync(saved, af);
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.equal(statusOf(w.path, w.anchorDir), 'ANCHOR_BEHIND');
});

test('an existing database WITHOUT lineage (pre-2.1) is refused, NOT silently anchored; only an explicit recovery adopts it, with a lockdown', () => {
  const p = tmpDb(); const dir = anchorDirTmp(); const db = new Db({ path: p }); migrate(db);
  db.run("INSERT INTO orgs (id,name,suspended,trusted_domains,defaults,risk_mapping) VALUES ('orgA','Acme',0,'[]','{}','{}')"); db.close();
  assert.throws(() => openAt(p, dir), REFUSED); assert.throws(() => openAt(p, dir), REFUSED);
  assert.equal(statusOf(p, dir), 'UNANCHORED'); assert.deepEqual(anchorFiles(dir), []);
  const b = openAt(p, dir, { recovery: true }); assert.equal(b.restoreState().status, 'UNANCHORED');
  assert.throws(() => b.registry.setOrgSuspended('orgA', false), REFUSED);
  const l = postRestoreLockdown(b, Date.now()); assert.equal(l.orgs, 1);
  assert.equal(b.restoreState().status, 'FRESH'); assert.equal(b.registry.orgs.get('orgA')!.suspended, true, 'adoption keeps the kill switch on');
  assert.equal(anchorFiles(dir).length, 1); b.close(); openAt(p, dir).close();
});

test('an EMPTY database is new, not restored: it is anchored without recovery', () => {
  const p = tmpDb(); const dir = anchorDirTmp(); const db = new Db({ path: p }); migrate(db); db.close();
  const b = openAt(p, dir); assert.equal(b.restoreState().status, 'FRESH'); assert.equal(anchorFiles(dir).length, 1); b.close();
});

test('before recovery completes NOTHING enforces: authorize, a token issued earlier, approvals, admin changes and raw store writes are refused; reads work', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const tok = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } });
  const p2 = await w.refund(s.id, 800, 'k-pending');                                       // an approval still PENDING in the backup
  const bak = await snapshot(w); await w.refund(s.id, 10, 'k-later'); w.fw.close(); restoreInPlace(bak, w.path);
  const r = fwOn(openAt(w.path, w.anchorDir, { recovery: true }), w); const be = r.fw.backend as any;
  const sub = await pay(r.fw, w, s.id, 750, 'k-x', apr); const ex = await r.fw.execute(tok.execToken!, { id: 1 });
  assert.deepEqual([codes(sub)[0], codes(ex)[0]], ['RESTORE_RECOVERY_REQUIRED', 'RESTORE_RECOVERY_REQUIRED']);
  assert.throws(() => r.fw.decideApproval(w.A.approver, 'orgA', p2.approvalId!, 'APPROVED', 'x'), REFUSED);
  assert.throws(() => r.fw.setKillSwitch(w.A.admin, 'orgA', true), REFUSED);
  assert.throws(() => r.fw.registerAgent(w.A.admin, 'orgA', { name: 'x', grants: {} }), REFUSED);
  assert.throws(() => be.registry.createOrg('orgZ', 'Z'), REFUSED);                       // an autocommit write outside any transaction
  assert.throws(() => be.audit.append('orgA', 't', 'c', {}, 1), REFUSED);
  assert.throws(() => be.spend.reserve(w.agentId, 1, Date.now(), 100), REFUSED);
  assert.equal(r.fw.approvals.get('orgA', apr)!.status, 'APPROVED'); assert.ok(r.fw.audit.query('orgA').length > 0); assert.equal(r.fw.verifyAudit(w.A.auditor, 'orgA').ok, true);
  assert.equal(r.pay.calls.length, 0); assert.equal(w.crm.calls.length, 0, 'the token issued before the backup never reached the adapter');
  r.fw.close();
});

test('a recovery that fails part-way leaves the database refused (fail closed); a later recovery succeeds', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w); await w.refund(s.id, 10, 'k1'); w.fw.close(); restoreInPlace(bak, w.path);
  const b = openAt(w.path, w.anchorDir, { recovery: true });
  const g: any = b.db.guard; const re = g.reanchor.bind(g); g.reanchor = () => { throw new Error('anchor write failed'); };
  assert.throws(() => postRestoreLockdown(b, Date.now()), /anchor write failed/); g.reanchor = re;
  assert.equal(b.restoreState().blocked, true); assert.equal(b.registry.orgs.get('orgA')!.suspended, false, 'the failed lockdown left nothing behind');
  const raw = b.db.raw; const exec = raw.exec.bind(raw); let armed = true;               // anchor written, database commit fails
  (raw as any).exec = (sql: string) => { if (armed && sql === 'COMMIT') { armed = false; throw new Error('disk full at commit'); } return exec(sql); };
  assert.throws(() => postRestoreLockdown(b, Date.now()), /disk full/); (raw as any).exec = exec;
  assert.equal(b.restoreState().blocked, true, 'anchor ahead of the database: still refused');
  postRestoreLockdown(b, Date.now()); assert.equal(b.restoreState().status, 'FRESH'); b.close();
});

test('after recovery, every OTHER copy of the lineage (including the superseded original) is refused', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w); await w.refund(s.id, 10, 'k1');
  const rec = openAt(copyTo(bak, w.path + '.restored'), w.anchorDir, { recovery: true }); postRestoreLockdown(rec, Date.now());
  const r = await w.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } });
  assert.equal(codes(r)[0], 'RESTORE_RECOVERY_REQUIRED');                                  // the original, still open, is now the stale one
  assert.throws(() => openAt(w.path, w.anchorDir), REFUSED); assert.throws(() => openAt(bak, w.anchorDir), REFUSED);
  rec.close(); w.fw.close();
});

test('in-memory SQLite databases have nothing to roll back and are unaffected', () => {
  const b = openSqliteBackend({ path: ':memory:', key: SECRET }); assert.equal(b.restoreState().status, 'FRESH'); assert.equal(b.guard, undefined); b.close();
});

test('CLI: requires an anchor directory outside the database directory; backup -> restore (atomic + lockdown) -> verify; stale verify exits 2', async () => {
  const w = rbWorld(); const s = w.session(); await w.refund(s.id, 10, 'k0'); w.fw.close();
  const cli = path.resolve(import.meta.dirname, '../../src/cli.ts');
  const env = (extra: Record<string, string>) => ({ ...process.env, AIF_DB_PATH: w.path, AIF_SIGNING_KEY: SECRET, AIF_ANCHOR_DIR: w.anchorDir, ...extra });
  const run = (args: string[], extra: Record<string, string> = {}) => spawnSync(process.execPath, ['--no-warnings', cli, ...args], { env: env(extra), encoding: 'utf8' });
  const noDir = { ...env({}) } as Record<string, string | undefined>; delete noDir.AIF_ANCHOR_DIR;
  const r0 = spawnSync(process.execPath, ['--no-warnings', cli, 'verify'], { env: noDir as any, encoding: 'utf8' }); assert.equal(r0.status, 1); assert.match(r0.stderr, /AIF_ANCHOR_DIR/);
  const r1 = run(['verify'], { AIF_ANCHOR_DIR: path.dirname(w.path) }); assert.equal(r1.status, 1); assert.match(r1.stderr, /must not be the database directory/);
  const bak = path.join(anchorDirTmp(), 'b.db');
  assert.equal(run(['backup', '--to', bak]).status, 0);
  const b = fwOn(openAt(w.path, w.anchorDir), w); await b.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } }); b.fw.close();
  assert.equal(run(['verify', '--db', bak]).status, 2, 'an older backup does not verify as current');
  assert.equal(run(['verify', '--db', bak, '--allow-stale']).status, 0, '...but its integrity does');
  const rs = run(['restore', '--from', bak]); assert.equal(rs.status, 0, rs.stderr);
  const out = JSON.parse(rs.stdout); assert.equal(out.freshnessBefore, 'ROLLBACK'); assert.equal(out.freshnessAfter, 'FRESH'); assert.equal(out.lockdown.orgs, 2);
  assert.equal(run(['verify']).status, 0);
  w.clock.t = Date.now(); const after = fwOn(openAt(w.path, w.anchorDir), w);                          // the CLI above used the real clock
  // Session 3 (DEC-S3-12): the lockdown also invalidates every agent key; the pre-restore key is refused, an administrator re-issues one
  assert.equal(codes(await after.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 2 } }))[0], 'UNAUTHENTICATED');
  const key2 = after.fw.rotateAgentKey(w.A.admin, 'orgA', w.agentId);
  assert.equal(codes(await after.fw.submit({ apiKey: key2, sessionId: s.id, tool: 'get_customer', args: { id: 2 } }))[0], 'ORG_SUSPENDED');   // kill switch on until reconciliation
  after.fw.close();
  const st = JSON.parse(execFileSync(process.execPath, ['--no-warnings', cli, 'anchor-status'], { env: env({}), encoding: 'utf8' }));
  assert.equal(st.report.status, 'FRESH'); assert.ok(st.events.some((e: any) => e.type === 'restore.lockdown'));
});

test('a copy that is current when its transaction BEGINS but superseded before it COMMITS is refused at commit (re-checked under the anchor lock)', async () => {
  const w = rbWorld(); const copy = await snapshot(w);
  const b = openAt(copy, w.anchorDir); const g: any = b.db.guard; const check = g.check.bind(g); let armed = true;
  g.check = () => { check(); if (armed) { armed = false; w.backend.audit.append('orgA', 'original.writes', 'c-a', {}, 1); } };   // the original commits right after b's check passed
  const n0 = b.audit.query('orgA').length;
  assert.throws(() => b.audit.append('orgA', 'copy.writes', 'c-b', {}, 2), { code: 'RESTORE_RECOVERY_REQUIRED' });
  g.check = check;
  assert.equal(b.audit.query('orgA').length, n0, 'nothing was committed on the superseded copy');
  assert.equal(statusOf(copy, w.anchorDir), 'ROLLBACK'); assert.equal(statusOf(w.path, w.anchorDir), 'FRESH');
  b.close(); w.fw.close();
});
