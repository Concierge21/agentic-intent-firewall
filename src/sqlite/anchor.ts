/**
 * ROLLBACK GUARD (Batch 2.1, defect D-1): detects that a SQLite database has been replaced by an OLDER copy of itself
 * (a restored backup, a copied file, a snapshot), wherever on this host that copy is opened, and makes enforcement fail closed.
 *
 * Trust model (read docs: README "Rollback protection" and BATCH2_1_FINAL_VERIFICATION_REPORT.md):
 *  - A marker stored only INSIDE the database cannot detect a rollback of that database: an old copy carries an old,
 *    perfectly consistent marker. Freshness can only be judged against something the restore did NOT roll back.
 *  - That something is the ANCHOR: a separate small SQLite file per database lineage, in an ANCHOR DIRECTORY that must live
 *    outside the database directory and outside the database's backups (AIF_ANCHOR_DIR). The database records its lineage id
 *    and a generation counter (table aif_lineage); the anchor records the latest generation that was durably committed.
 *  - An older copy has a lower generation than the anchor -> ROLLBACK -> fail closed. A copy at another path still carries
 *    the same lineage id, so it finds the same anchor. A missing, corrupted, insecure or inconsistent anchor -> fail closed.
 *  - The anchor is NOT tamper-proof: whoever can write the anchor directory can delete it (-> fail closed) or rewrite it
 *    (checksums detect corruption, not forgery). Restoring the database AND its anchor from the same moment defeats the
 *    check; so the anchor directory must never be backed up and restored together with the database.
 *
 * Write protocol (all anchor writes happen under the anchor's own SQLite write lock, which serializes every writer of the
 * lineage on this host even when they use DIFFERENT database files):
 *   inside the database transaction, after the work:  anchor := { committed: current db state, pending: next state, file }
 *   then the database commits (its generation becomes `next`), then:   anchor := { committed: next, pending: none }
 *   A crash between the steps leaves states the next opener on the SAME file can recognise; the same state seen from a
 *   DIFFERENT file (a copy) is ambiguous and therefore refused (FORK_SUSPECTED).
 *
 * THE HISTORY OUTSIDE THE DATABASE (docs/platform/IDEMPOTENCY.md): an older copy of the database has also forgotten the payments made since. So the
 * anchor file keeps a copy of every operation record. It is written in the same anchor transaction that announces the commit, so it can know of one
 * that was never committed (then a person has to settle it), but never miss one that was. Recovery takes the missing ones over from here. Where this
 * copy is missing, damaged or itself older, recovery says so: a gap in the history, and no payment until a person has closed it with evidence.
 */
import { modeTooOpen } from '../platform.ts';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { Db } from './db.ts';
import { beginImmediate, ensureWal, publishNewDatabaseFile } from './db.ts';
import { historyEntry } from './stores.ts';
import type { HistoryEntry } from './stores.ts';

export type Freshness =
  | 'FRESH'            // the database is the latest committed state of its lineage
  | 'NEW'              // an empty database that has never been anchored (safe to anchor: nothing can be lost)
  | 'UNANCHORED'       // a NON-empty database without lineage (pre-2.1 database or pre-2.1 backup): history unverifiable
  | 'ANCHOR_MISSING'   // the database has a lineage but its anchor file does not exist in the anchor directory
  | 'ANCHOR_INVALID'   // the anchor exists but is unreadable, corrupted, or belongs to another lineage
  | 'ANCHOR_INSECURE'  // the anchor directory is missing permissions guarantees (group/world writable, wrong owner, not a dir)
  | 'ROLLBACK'         // the database is OLDER than a state the anchor saw committed
  | 'DIVERGED'         // same generation as the anchor but a different history
  | 'FORK_SUSPECTED'   // another file of the same lineage has an unresolved write: this file cannot prove it is current
  | 'ANCHOR_BEHIND';   // the database is AHEAD of the anchor (the anchor itself was rolled back or replaced)

export interface FreshnessReport { status: Freshness; blocked: boolean; lineage?: string; dbGen?: number; anchorGen?: number; anchorPath?: string; detail: string }

export class RestoreRecoveryRequired extends Error {
  code = 'RESTORE_RECOVERY_REQUIRED'; report: FreshnessReport;
  constructor(r: FreshnessReport) { super(`database freshness cannot be established (${r.status}): ${r.detail}. Enforcement is refused until recovery (node src/cli.ts lockdown).`); this.report = r; }
}

export const LINEAGE_DDL = `
  CREATE TABLE aif_lineage (
    id INTEGER PRIMARY KEY CHECK (id = 1), lineage_id TEXT NOT NULL, gen INTEGER NOT NULL CHECK (gen >= 0), tx TEXT NOT NULL, created_at INTEGER NOT NULL
  ) STRICT;
  CREATE TRIGGER aif_lineage_no_delete BEFORE DELETE ON aif_lineage BEGIN SELECT RAISE(ABORT, 'lineage is permanent'); END;
  CREATE TRIGGER aif_lineage_forward_only BEFORE UPDATE ON aif_lineage WHEN NEW.gen <= OLD.gen OR NEW.lineage_id <> OLD.lineage_id
    BEGIN SELECT RAISE(ABORT, 'lineage generation only moves forward'); END;`;
const ANCHOR_DDL = `
  CREATE TABLE IF NOT EXISTS anchor (
    id INTEGER PRIMARY KEY CHECK (id = 1), lineage TEXT NOT NULL, gen INTEGER NOT NULL, tx TEXT NOT NULL, file TEXT NOT NULL,
    pending_gen INTEGER, pending_tx TEXT, pending_file TEXT, updated_at INTEGER NOT NULL, checksum TEXT NOT NULL
  ) STRICT;
  CREATE TABLE IF NOT EXISTS anchor_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, type TEXT NOT NULL, detail TEXT NOT NULL) STRICT;`;
const HISTORY_DDL = `
  CREATE TABLE IF NOT EXISTS history (kind TEXT NOT NULL, id TEXT NOT NULL, entry TEXT NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY (kind, id)) STRICT;
  CREATE TABLE IF NOT EXISTS history_state (id INTEGER PRIMARY KEY CHECK (id = 1), complete_since INTEGER NOT NULL) STRICT;`;
const entrySum = (kind: string, id: string, entry: string) => crypto.createHash('sha256').update(JSON.stringify([kind, id, entry])).digest('hex');
/** Only these say: this is the anchor of this database, and it saw everything that was committed. */
const HISTORY_COUNTS = new Set<Freshness>(['FRESH', 'ROLLBACK', 'FORK_SUSPECTED']);

export function defaultAnchorDir(env: Record<string, string | undefined> = process.env): string {
  return env.AIF_ANCHOR_DIR && env.AIF_ANCHOR_DIR.trim() ? path.resolve(env.AIF_ANCHOR_DIR.trim()) : path.join(os.homedir(), '.aif', 'anchors');
}
/** Creates the directory 0700 if needed and checks it is a real directory, owned by this user, not group/world writable. */
export function checkAnchorDir(dir: string, create: boolean): string | null {
  try {
    if (!fs.existsSync(dir)) { if (!create) return `anchor directory ${dir} does not exist`; fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); }
    const st = fs.lstatSync(dir);
    if (!st.isDirectory()) return `${dir} is not a directory`;
    if (modeTooOpen(st.mode, 0o022)) return `${dir} is group- or world-writable (mode ${(st.mode & 0o777).toString(8)}); chmod 700 it`;
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return `${dir} is owned by uid ${st.uid}, not by this process (uid ${process.getuid()})`;
    return null;
  } catch (e) { return `anchor directory ${dir} is not accessible: ${(e as Error).message}`; }
}
const rid = () => crypto.randomBytes(16).toString('hex');
const isLineage = (s: string) => /^[0-9a-f]{32}$/.test(s);
interface AnchorRow { lineage: string; gen: number; tx: string; file: string; pending_gen: number | null; pending_tx: string | null; pending_file: string | null; updated_at: number; checksum: string }
const sumOf = (r: Omit<AnchorRow, 'checksum'>) => crypto.createHash('sha256').update(JSON.stringify([r.lineage, r.gen, r.tx, r.file, r.pending_gen, r.pending_tx, r.pending_file, r.updated_at])).digest('hex');

export function fileIdOf(p: string): string { const st = fs.statSync(p); return `${st.dev}:${st.ino}`; }

/** Is this database empty (no application rows)? Only an empty database may be anchored without recovery. */
export function isEmptyDatabase(db: Db): boolean {
  const tables = db.all<{ name: string }>("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations'").map((r) => r.name);
  for (const t of tables) if (db.get(`SELECT 1 AS x FROM "${t.replace(/"/g, '""')}" LIMIT 1`)) return false;
  return true;
}
export function readLineage(db: Db): { lineage: string; gen: number; tx: string } | undefined {
  if (!db.get("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='aif_lineage'")) return undefined;
  const r = db.get<any>('SELECT lineage_id, gen, tx FROM aif_lineage WHERE id = 1');
  return r ? { lineage: String(r.lineage_id), gen: Number(r.gen), tx: String(r.tx) } : undefined;
}

export class RollbackGuard {
  readonly dir: string; readonly fileId: string; readonly busyMs: number;
  lineage?: string;
  private touched = new Map<string, ['operation' | 'gap', string]>();
  private db: Db; private anchor?: DatabaseSync; private myPending?: string; private recovering = false;
  constructor(db: Db, o: { anchorDir: string; busyTimeoutMs?: number }) {
    this.db = db; this.dir = o.anchorDir; this.busyMs = o.busyTimeoutMs ?? 5000; this.fileId = fileIdOf(db.path);
    this.lineage = readLineage(db)?.lineage;
  }
  anchorPath(lineage = this.lineage): string { return path.join(this.dir, `${lineage}.anchor.db`); }

  /** Opens the EXISTING anchor. Anchors are only ever created via publishNewDatabaseFile (WAL from birth, never half-built). */
  private openAnchor(): DatabaseSync {
    if (this.anchor) return this.anchor;
    const p = this.anchorPath();
    if (!fs.existsSync(p)) throw Object.assign(new Error('anchor missing'), { fresh: 'ANCHOR_MISSING' as Freshness });
    const a = new DatabaseSync(p);
    try { a.exec(`PRAGMA busy_timeout=${Math.max(0, Math.floor(this.busyMs))}`); ensureWal(a, p); a.exec('PRAGMA synchronous=FULL'); }
    catch (e) { a.close(); throw e; }
    this.anchor = a; return a;
  }
  /** Creates a NEW anchor file atomically (refuses if one exists). */
  private createAnchor(init: (a: DatabaseSync) => void): void {
    const p = this.anchorPath();
    if (publishNewDatabaseFile(p, (db) => { db.exec(ANCHOR_DDL); init(db); }) === 'exists') throw new Error(`refusing to overwrite an existing anchor ${p}`);
  }
  private readRow(a: DatabaseSync): AnchorRow {
    const r = a.prepare('SELECT lineage, gen, tx, file, pending_gen, pending_tx, pending_file, updated_at, checksum FROM anchor WHERE id = 1').get() as any;
    if (!r) throw Object.assign(new Error('anchor has no record'), { fresh: 'ANCHOR_INVALID' as Freshness });
    const row: AnchorRow = { lineage: r.lineage, gen: Number(r.gen), tx: r.tx, file: r.file, pending_gen: r.pending_gen === null ? null : Number(r.pending_gen), pending_tx: r.pending_tx, pending_file: r.pending_file, updated_at: Number(r.updated_at), checksum: r.checksum };
    if (sumOf(row) !== row.checksum) throw Object.assign(new Error('anchor checksum mismatch (corrupted or edited)'), { fresh: 'ANCHOR_INVALID' as Freshness });
    if (row.lineage !== this.lineage) throw Object.assign(new Error('anchor belongs to another lineage'), { fresh: 'ANCHOR_INVALID' as Freshness });
    return row;
  }
  private writeRow(a: DatabaseSync, r: Omit<AnchorRow, 'checksum' | 'updated_at'>): void {
    const full = { ...r, updated_at: Date.now() };
    a.prepare('INSERT OR REPLACE INTO anchor (id, lineage, gen, tx, file, pending_gen, pending_tx, pending_file, updated_at, checksum) VALUES (1,?,?,?,?,?,?,?,?,?)')
      .run(full.lineage, full.gen, full.tx, full.file, full.pending_gen, full.pending_tx, full.pending_file, full.updated_at, sumOf(full));
  }
  private classify(d: { gen: number; tx: string }, r: AnchorRow): { status: Freshness; detail: string } {
    if (d.gen === r.gen && d.tx === r.tx) {
      if (r.pending_tx === null || r.pending_file === this.fileId) return { status: 'FRESH', detail: 'database matches the anchor' };
      return { status: 'FORK_SUSPECTED', detail: 'another copy of this database has an unconfirmed write in progress' };
    }
    if (r.pending_tx !== null && d.gen === r.pending_gen && d.tx === r.pending_tx) {
      if (r.pending_file === this.fileId) return { status: 'FRESH', detail: 'database holds the last write (anchor confirmation pending)' };
      return { status: 'FORK_SUSPECTED', detail: 'this file is a copy taken during an unconfirmed write' };
    }
    if (d.gen < r.gen) return { status: 'ROLLBACK', detail: `database generation ${d.gen} is older than anchored generation ${r.gen}: it was restored or copied from an older state` };
    if (d.gen === r.gen) return { status: 'DIVERGED', detail: `generation ${d.gen} matches the anchor but the history differs` };
    return { status: 'ANCHOR_BEHIND', detail: `database generation ${d.gen} is ahead of the anchor (${r.pending_gen ?? r.gen}): the anchor was rolled back or replaced` };
  }
  /**
   * Session 3 (criterion 13): the READ-side freshness gate (restoreBlock before serving a request) may reuse a report computed
   * earlier in the SAME event-loop turn; any own write or recovery invalidates it, and it expires at the end of the turn.
   * The WRITE-side check() inside every transaction never uses it: no write can commit on a stale database.
   */
  reportCached(): FreshnessReport {
    if (this.cached) return this.cached;
    const r = this.report();
    if (!r.blocked) { this.cached = r; if (!this.cacheClear) { this.cacheClear = true; setImmediate(() => { this.cached = undefined; this.cacheClear = false; }); } }
    return r;
  }
  private cached?: FreshnessReport; private cacheClear = false;
  /** Full freshness evaluation. Never throws. */
  report(): FreshnessReport {
    const base = { anchorPath: this.lineage ? this.anchorPath() : undefined };
    const mk = (status: Freshness, detail: string, extra: Partial<FreshnessReport> = {}): FreshnessReport => ({ status, blocked: status !== 'FRESH', lineage: this.lineage, detail, ...base, ...extra });
    let d: ReturnType<typeof readLineage>; let empty = false;
    // "has no lineage" and "is empty" must come from ONE snapshot: otherwise another process anchoring this new database
    // between the two reads makes it look like a database with data but no lineage (UNANCHORED). (Batch 2.1 follow-up, D-5 work)
    const raw = this.db.raw; const own = !raw.isTransaction;
    try {
      if (own) raw.exec('BEGIN');
      try { d = readLineage(this.db); if (!d) empty = isEmptyDatabase(this.db); } finally { if (own) { try { raw.exec('COMMIT'); } catch { /* read-only snapshot */ } } }
    } catch (e) { return mk('ANCHOR_INVALID', 'cannot read the database lineage: ' + (e as Error).message); }
    if (!d) return empty ? mk('NEW', 'empty database, not yet anchored') : mk('UNANCHORED', 'this database has data but no lineage (created before Batch 2.1, or restored from such a backup): its history cannot be verified');
    this.lineage = d.lineage;
    if (!isLineage(d.lineage)) return mk('ANCHOR_INVALID', 'malformed lineage id in the database');
    const dirProblem = checkAnchorDir(this.dir, false);
    if (dirProblem) return mk(fs.existsSync(this.dir) ? 'ANCHOR_INSECURE' : 'ANCHOR_MISSING', dirProblem, { dbGen: d.gen });
    try {
      const st = fs.lstatSync(this.anchorPath());
      if (!st.isFile()) return mk('ANCHOR_INVALID', 'anchor path is not a regular file', { dbGen: d.gen });
      if (modeTooOpen(st.mode, 0o077)) return mk('ANCHOR_INSECURE', `anchor file mode ${(st.mode & 0o777).toString(8)} is accessible by group/others`, { dbGen: d.gen });
    } catch { return mk('ANCHOR_MISSING', `no anchor ${this.anchorPath()} for lineage ${d.lineage}`, { dbGen: d.gen }); }
    try {
      // The database and the anchor are two files: read them as ONE consistent view. Without a lock, another process on the
      // SAME file may commit (and confirm in the anchor) between the two reads, which would look like a rollback. So: read the
      // database, then the anchor, then the database again, and only classify when the database did not move in between.
      for (let attempt = 0; attempt < 1000; attempt++) {
        const r = this.readRow(this.openAnchor());
        const d2 = readLineage(this.db);
        if (!d2 || d2.lineage !== d.lineage) return mk('ANCHOR_INVALID', 'the database lineage changed while it was being checked');
        if (d2.gen === d.gen && d2.tx === d.tx) { const c = this.classify(d, r); return mk(c.status, c.detail, { dbGen: d.gen, anchorGen: r.gen }); }
        d = d2;                                                        // the database moved on: take a new view
      }
      return mk('ANCHOR_INVALID', 'could not obtain a consistent view of the database and its anchor (continuous writes); refusing', { dbGen: d.gen });
    } catch (e: any) { this.closeAnchor(); return mk(e.fresh ?? 'ANCHOR_INVALID', 'anchor unreadable: ' + e.message, { dbGen: d.gen }); }
  }
  /* -------- the history outside the database -------- */
  touch(kind: 'operation' | 'gap', id: string): void { this.touched.set(`${kind}:${id}`, [kind, id]); }
  private writeHistory(a: DatabaseSync, l: Array<['operation' | 'gap', string]>, keep = false): void {
    if (!l.length) return; const put = a.prepare(`INSERT OR ${keep ? 'IGNORE' : 'REPLACE'} INTO history (kind, id, entry, checksum) VALUES (?,?,?,?)`);
    for (const [kind, id] of l) { const e = historyEntry(this.db, kind, id); if (!e) continue; const text = JSON.stringify(e); put.run(kind, id, text, entrySum(kind, id, text)); }      // none: its savepoint was rolled back
  }
  private everything = (): Array<['operation' | 'gap', string]> => [...this.db.all<{ id: string }>('SELECT execution_id AS id FROM operations').map((r): ['operation', string] => ['operation', r.id]), ...this.db.all<{ id: string }>('SELECT id FROM history_gaps').map((r): ['gap', string] => ['gap', r.id])];
  /** Once per anchor, on a database that is proven current: what the database already knows. From then on every commit adds its own. */
  completeHistory(): void {
    const a = this.openAnchor(); const has = () => a.prepare("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='history_state'").get() && a.prepare('SELECT 1 AS x FROM history_state WHERE id=1').get();
    if (has()) return;
    beginImmediate(a, this.busyMs);
    try { a.exec(HISTORY_DDL); if (!has()) { this.writeHistory(a, this.everything(), true); a.prepare('INSERT INTO history_state (id, complete_since) VALUES (1, ?)').run(Date.now()); } a.exec('COMMIT'); }
    catch (e) { try { a.exec('ROLLBACK'); } catch { /* ignore */ } throw e; }
  }
  /** For recovery, before the database is anchored again. `missing` says why the history cannot be trusted to be complete. */
  history(): { entries: HistoryEntry[]; missing?: string } {
    const r = this.report(); if (!HISTORY_COUNTS.has(r.status)) return { entries: [], missing: `${r.status}: ${r.detail}` };
    try {
      const a = this.openAnchor(); if (!a.prepare("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='history_state'").get() || !a.prepare('SELECT 1 AS x FROM history_state WHERE id=1').get()) return { entries: [], missing: 'the anchor was written by an older version, which kept no history' };
      const rows = a.prepare('SELECT kind, id, entry, checksum FROM history ORDER BY rowid').all() as Array<{ kind: string; id: string; entry: string; checksum: string }>;
      const good = rows.filter((x) => entrySum(x.kind, x.id, x.entry) === x.checksum);
      return { entries: good.map((x) => JSON.parse(x.entry) as HistoryEntry), ...(good.length < rows.length ? { missing: `${rows.length - good.length} entries of the history outside the database are damaged` } : {}) };
    } catch (e) { return { entries: [], missing: `the history outside the database is unreadable: ${(e as Error).message}` }; }
  }
  /* -------- hooks called by Db.tx (outermost transaction only) -------- */
  check(): void { if (this.recovering) return; const r = this.report(); if (r.blocked) throw new RestoreRecoveryRequired(r); }
  /** After the transaction's work, before COMMIT: announce the next generation in the anchor (durably), then advance the db. */
  prepare(): void {
    this.cached = undefined;
    if (this.recovering) return;
    const d = readLineage(this.db); if (!d) throw new RestoreRecoveryRequired(this.report());
    const a = this.openAnchor();
    beginImmediate(a, this.busyMs);
    try {
      const r = this.readRow(a); const c = this.classify(d, r);
      if (c.status !== 'FRESH') throw new RestoreRecoveryRequired({ status: c.status, blocked: true, lineage: this.lineage, detail: c.detail, dbGen: d.gen, anchorGen: r.gen, anchorPath: this.anchorPath() });
      const next = d.gen + 1, tx = rid();
      this.writeHistory(a, [...this.touched.values()]);
      this.writeRow(a, { lineage: d.lineage, gen: d.gen, tx: d.tx, file: this.fileId, pending_gen: next, pending_tx: tx, pending_file: this.fileId });
      a.exec('COMMIT');
      this.db.run('UPDATE aif_lineage SET gen = ?, tx = ? WHERE id = 1', next, tx);
      this.myPending = tx; this.touched.clear();
    } catch (e) { try { a.exec('ROLLBACK'); } catch { /* not in a transaction */ } throw e; }
  }
  /** After COMMIT: confirm the announced generation (best effort: if it fails, the next writer on this file confirms it). */
  finalize(): void {
    const tx = this.myPending; this.myPending = undefined; if (!tx || !this.anchor) return;
    const a = this.anchor;
    try {
      beginImmediate(a, this.busyMs);
      try { const r = this.readRow(a); if (r.pending_tx === tx) this.writeRow(a, { lineage: r.lineage, gen: r.pending_gen!, tx: r.pending_tx!, file: r.pending_file!, pending_gen: null, pending_tx: null, pending_file: null }); a.exec('COMMIT'); }
      catch { try { a.exec('ROLLBACK'); } catch { /* ignore */ } }
    } catch { /* busy: leave it to the next writer */ }
  }
  /** Rollback of the database transaction after prepare(): nothing to undo (an unconfirmed pending from this file is recognised). */
  abort(): void { this.myPending = undefined; this.touched.clear(); }

  /* -------- recovery: the ONLY way out of a blocked state (called inside Db.recoveryTx) -------- */
  beginRecovery(): void { this.recovering = true; this.cached = undefined; }
  endRecovery(): void { this.recovering = false; this.touched.clear(); this.cached = undefined; }
  /** Re-anchors (or, for an unanchored database, adopts) THIS file as the authoritative state of its lineage. */
  reanchor(reason: string, info: Record<string, unknown>): { lineage: string; gen: number; previous: unknown } {
    let d = readLineage(this.db);
    const err = checkAnchorDir(this.dir, true); if (err) throw new Error('cannot recover: ' + err);
    if (!d) {                                                        // adopt: a new lineage, a new anchor file (never reuse one)
      const lineage = rid();
      this.db.exec(LINEAGE_DDL);
      this.db.run('INSERT INTO aif_lineage (id, lineage_id, gen, tx, created_at) VALUES (1, ?, 0, ?, ?)', lineage, 'adopted-' + rid(), Date.now());
      d = readLineage(this.db)!; this.lineage = lineage;
      if (fs.existsSync(this.anchorPath())) throw new Error('refusing to overwrite an existing anchor');
    }
    this.lineage = d.lineage;
    const p = this.anchorPath(); let previous: unknown = null;
    if (fs.existsSync(p)) {
      try { const a = this.openAnchor(); a.exec(ANCHOR_DDL); const r = a.prepare('SELECT * FROM anchor WHERE id = 1').get(); previous = r ?? null; }
      catch { this.closeAnchor(); const aside = `${p}.corrupt-${Date.now()}`; for (const s of ['', '-wal', '-shm']) if (fs.existsSync(p + s)) fs.renameSync(p + s, aside + s); previous = `unreadable anchor moved to ${aside}`; }
    }
    if (!fs.existsSync(p)) this.createAnchor(() => { /* tables only; the row is written below under the anchor lock */ });
    const a = this.openAnchor();
    const prevGen = previous && typeof previous === 'object' ? Math.max(Number((previous as any).gen ?? 0), Number((previous as any).pending_gen ?? 0)) : 0;
    const next = Math.max(d.gen, prevGen) + 1, tx = rid();
    beginImmediate(a, this.busyMs);
    try {
      a.exec(HISTORY_DDL); this.writeHistory(a, this.everything()); this.touched.clear();      // what recovery took over or found missing is in the database by now
      a.prepare('INSERT OR IGNORE INTO history_state (id, complete_since) VALUES (1, ?)').run(Date.now());
      this.writeRow(a, { lineage: d.lineage, gen: next, tx, file: this.fileId, pending_gen: null, pending_tx: null, pending_file: null });
      a.prepare('INSERT INTO anchor_events (at, type, detail) VALUES (?,?,?)').run(Date.now(), reason, JSON.stringify({ ...info, dbGenBefore: d.gen, previous, file: this.fileId, dbPath: this.db.path }));
      a.exec('COMMIT');
    } catch (e) { try { a.exec('ROLLBACK'); } catch { /* ignore */ } throw e; }
    this.db.run('UPDATE aif_lineage SET gen = ?, tx = ? WHERE id = 1', next, tx);     // if the database commit fails now, db < anchor -> still blocked (fail closed)
    return { lineage: d.lineage, gen: next, previous };
  }
  /**
   * Anchors a brand-new EMPTY database. Refuses anything that is not empty. Decided under the database write lock, so two
   * processes creating the same new file cannot both anchor it: the loser sees the winner's lineage and returns 'raced'.
   */
  initNew(): 'created' | 'raced' {
    const err = checkAnchorDir(this.dir, true); if (err) throw new RestoreRecoveryRequired({ status: 'ANCHOR_INSECURE', blocked: true, detail: err });
    const raw = this.db.raw;
    beginImmediate(raw, this.busyMs);
    let createdAnchor: string | undefined;
    try {
      const existing = readLineage(this.db);
      if (existing) { raw.exec('ROLLBACK'); this.lineage = existing.lineage; return 'raced'; }
      if (!isEmptyDatabase(this.db)) throw new RestoreRecoveryRequired(this.report());
      const lineage = rid(), tx = 'genesis-' + rid(); this.lineage = lineage;
      this.createAnchor((a) => {                                   // complete anchor, published atomically
        this.writeRow(a, { lineage, gen: 0, tx, file: this.fileId, pending_gen: null, pending_tx: null, pending_file: null });
        a.prepare('INSERT INTO anchor_events (at, type, detail) VALUES (?,?,?)').run(Date.now(), 'created', JSON.stringify({ dbPath: this.db.path, file: this.fileId }));
      });
      createdAnchor = this.anchorPath();
      raw.exec(LINEAGE_DDL); raw.prepare('INSERT INTO aif_lineage (id, lineage_id, gen, tx, created_at) VALUES (1, ?, 0, ?, ?)').run(lineage, tx, Date.now());
      raw.exec('COMMIT');
      return 'created';
    } catch (e) {
      try { raw.exec('ROLLBACK'); } catch { /* ignore */ }
      if (createdAnchor) { this.closeAnchor(); for (const sfx of ['', '-wal', '-shm']) fs.rmSync(createdAnchor + sfx, { force: true }); }   // never leave an anchor for a lineage that does not exist
      this.lineage = undefined; throw e;
    }
  }
  events(): Array<{ seq: number; at: number; type: string; detail: string }> { try { return this.openAnchor().prepare('SELECT * FROM anchor_events ORDER BY seq').all() as any; } catch { return []; } }
  /** Kept for the TxGuard interface; confirmation is synchronous (Session 3 tried deferring it: reverted, D-S3-3). */
  flush(): void { /* nothing deferred */ }
  closeAnchor(): void { this.cached = undefined; try { this.anchor?.close(); } catch { /* ignore */ } this.anchor = undefined; }
}
