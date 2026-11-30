/**
 * D-5: concurrent initialization of a NEW database. Root cause: converting a file that other connections can already see
 * to WAL needs the write lock, and SQLite answers SQLITE_BUSY IMMEDIATELY (busy_timeout is not honoured) when another
 * connection holds it. Fix: new files are built privately and published atomically; existing WAL files are never converted.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Db, RollbackGuard, migrate, openSqliteBackend, publishNewDatabaseFile, readLineage } from '../../src/sqlite/index.ts';
import { SECRET } from '../helpers.ts';
import { tmpDb } from './mp.ts';
import { anchorDirTmp, anchorFiles } from './rb.ts';
import { stampede } from './stampede.ts';

const walHeader = (p: string) => { const b = Buffer.alloc(20); const fd = fs.openSync(p, 'r'); fs.readSync(fd, b, 0, 20, 0); fs.closeSync(fd); return b[18] === 2 && b[19] === 2; };
const timed = (fn: () => void) => { const t0 = performance.now(); try { fn(); return { ok: true, ms: performance.now() - t0 }; } catch (e: any) { return { ok: false, ms: performance.now() - t0, error: String(e.message) }; } };

test('root cause (SQLite behaviour): converting a VISIBLE fresh file to WAL fails IMMEDIATELY while another connection holds the write lock, despite busy_timeout; a file already in WAL needs no conversion', () => {
  const p = tmpDb(); const holder = new DatabaseSync(p); holder.exec('BEGIN IMMEDIATE');
  const other = new DatabaseSync(p); other.exec('PRAGMA busy_timeout=2000');
  const r = timed(() => other.exec('PRAGMA journal_mode=WAL'));
  assert.equal(r.ok, false); assert.match(r.error!, /database is locked/); assert.ok(r.ms < 500, `failed after ${Math.round(r.ms)} ms: SQLite did not wait for the 2000 ms busy timeout`);
  holder.exec('ROLLBACK'); holder.exec('PRAGMA journal_mode=WAL'); holder.exec('CREATE TABLE t(a)'); holder.exec('BEGIN IMMEDIATE'); holder.exec('INSERT INTO t VALUES (1)');
  const again = timed(() => other.prepare('PRAGMA journal_mode=WAL').get());
  assert.equal(again.ok, true, 'an existing WAL file accepts the pragma even while the write lock is held');
  holder.exec('ROLLBACK'); holder.close(); other.close();
});

test('a new database file appears at its path only COMPLETE: already WAL, mode 0600, no temporary file left behind', () => {
  const p = tmpDb(); let seenBefore: boolean | undefined;
  assert.equal(publishNewDatabaseFile(p, (db) => db.exec('CREATE TABLE marker(a)'), { beforePublish: () => { seenBefore = fs.existsSync(p); } }), 'created');
  assert.equal(seenBefore, false, 'nothing is visible at the target path while the file is being built');
  assert.equal(walHeader(p), true); assert.equal(fs.statSync(p).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(path.dirname(p)).filter((f) => f.includes('.init-')), []);
  const db = new Db({ path: p }); assert.ok(db.get("SELECT 1 AS x FROM sqlite_master WHERE name='marker'")); db.close();
});

test('losing the creation race is harmless: the loser keeps the winner\'s file (no overwrite, no second database) and cleans up', () => {
  const p = tmpDb();
  const r = publishNewDatabaseFile(p, (db) => db.exec('CREATE TABLE loser(a)'), { beforePublish: () => { assert.equal(publishNewDatabaseFile(p, (db) => db.exec('CREATE TABLE winner(a)')), 'created'); } });
  assert.equal(r, 'exists');
  const db = new Db({ path: p });
  assert.ok(db.get("SELECT 1 AS x FROM sqlite_master WHERE name='winner'")); assert.equal(db.get("SELECT 1 AS x FROM sqlite_master WHERE name='loser'"), undefined);
  assert.deepEqual(fs.readdirSync(path.dirname(p)).filter((f) => f.includes('.init-')), []); db.close();
});

test('opening an EXISTING database never converts it: works while another connection holds the write lock', () => {
  const p = tmpDb(); new Db({ path: p }).close();
  const holder = new DatabaseSync(p); holder.exec('CREATE TABLE t(a)'); holder.exec('BEGIN IMMEDIATE'); holder.exec('INSERT INTO t VALUES (1)');
  const r = timed(() => new Db({ path: p, busyTimeoutMs: 2000 }).close());
  assert.equal(r.ok, true, r.error); holder.exec('ROLLBACK'); holder.close();
});

test('a foreign NON-WAL file that is locked by someone else fails CLOSED with an explicit message (never pretends it waited); converted once the lock is gone', () => {
  const p = tmpDb(); const holder = new DatabaseSync(p); holder.exec('CREATE TABLE t(a)'); holder.exec('BEGIN IMMEDIATE');
  const r = timed(() => new Db({ path: p, busyTimeoutMs: 2000 }).close());
  assert.equal(r.ok, false); assert.match(r.error!, /cannot be converted now/);
  holder.exec('ROLLBACK'); holder.close();
  const db = new Db({ path: p }); assert.equal((db.raw.prepare('PRAGMA journal_mode').get() as any).journal_mode, 'wal'); db.close();
});

test('"no lineage" and "empty" are read from ONE snapshot: another process anchoring the new database in between is not mistaken for UNANCHORED', () => {
  const p = tmpDb(); const dir = anchorDirTmp(); const raw = new Db({ path: p }); migrate(raw); raw.close();
  const y = new Db({ path: p }); const g = new RollbackGuard(y, { anchorDir: dir });
  const get = y.get.bind(y); let armed = true;
  (y as any).get = (sql: string, ...a: any[]) => {
    const r = get(sql, ...a);
    if (armed && sql.includes("name='aif_lineage'")) { armed = false; openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }).close(); }   // X anchors it right here
    return r;
  };
  const first = g.report(); (y as any).get = get;
  assert.equal(first.status, 'NEW', JSON.stringify(first));          // consistent with the moment the check began
  assert.equal(g.report().status, 'FRESH'); assert.ok(readLineage(y)); g.closeAnchor(); y.close();
});

/* ---------------- real processes ---------------- */
test('10 processes x 8 rounds create the SAME new database with the raw constructor at the same instant: every open succeeds, all WAL', async () => {
  for (let round = 0; round < 8; round++) {
    const rs = await stampede(10, { mode: 'db', path: tmpDb() });
    assert.ok(rs.every((r) => r.ok && r.journal === 'wal'), `round ${round}: ${JSON.stringify(rs.filter((r) => !r.ok))}`);
  }
});

test('10 processes x 8 rounds open the SAME new database fully (migrations + rollback anchor): all succeed, ONE lineage, ONE anchor, every migration once', async () => {
  for (let round = 0; round < 8; round++) {
    const p = tmpDb(); const dir = anchorDirTmp();
    const rs = await stampede(10, { mode: 'backend', path: p, key: SECRET, anchorDir: dir });
    assert.ok(rs.every((r) => r.ok && r.freshness === 'FRESH'), `round ${round}: ${JSON.stringify(rs.filter((r) => !r.ok || r.freshness !== 'FRESH'))}`);
    assert.equal(new Set(rs.map((r) => r.lineage)).size, 1, 'exactly one lineage'); assert.equal(anchorFiles(dir).length, 1, 'exactly one anchor');
    const db = new Db({ path: p, readOnly: true });
    const ids = db.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id)); db.close();
    assert.deepEqual(ids, [...new Set(ids)], 'no migration recorded twice'); assert.ok(rs.every((r) => JSON.stringify(r.migrations) === JSON.stringify(ids)));
  }
});

test('another process may grab the lock the INSTANT a new database file appears at its path: the creator still succeeds, because the file is born in WAL mode', () => {
  const p = tmpDb(); let holder: DatabaseSync | undefined;
  const grab = () => { if (!holder && fs.existsSync(p)) { holder = new DatabaseSync(p); holder.exec('BEGIN IMMEDIATE'); } };
  const link = fs.linkSync, open = fs.openSync;
  (fs as any).linkSync = (a: any, b: any) => { link(a, b); if (b === p) grab(); };                   // the file just became visible...
  (fs as any).openSync = (f: any, ...r: any[]) => { const fd = (open as any)(f, ...r); if (f === p) grab(); return fd; };   // (old style: created in place)
  try {
    const r = timed(() => new Db({ path: p, busyTimeoutMs: 1000 }).close());
    assert.ok(holder, 'the competing process got the lock'); assert.equal(r.ok, true, r.error);
  } finally { (fs as any).linkSync = link; (fs as any).openSync = open; holder?.exec('ROLLBACK'); holder?.close(); }
});
