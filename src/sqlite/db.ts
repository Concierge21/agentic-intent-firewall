import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { StatementSync } from 'node:sqlite';

export interface DbOptions { path: string; synchronous?: 'FULL' | 'NORMAL'; readOnly?: boolean; busyTimeoutMs?: number }
type Param = string | number | null | bigint | Uint8Array;
/** Hooks of the rollback guard (src/sqlite/anchor.ts). Only the OUTERMOST transaction calls them. */
export interface TxGuard {
  check(): void; prepare(): void; finalize(): void; abort(): void;
  beginRecovery(): void; endRecovery(): void; reanchor(reason: string, info: Record<string, unknown>): unknown; closeAnchor(): void;
}

/**
 * Thin wrapper over node:sqlite (synchronous, experimental in Node 22).
 *  - file created 0600; WAL; foreign keys ON; busy_timeout so concurrent processes queue instead of failing
 *  - synchronous=FULL by default: a committed security decision survives power loss (see README for the cost)
 *  - tx(): BEGIN IMMEDIATE at the outermost level (takes the write lock up front -> serializes racing processes),
 *    SAVEPOINTs when nested, ROLLBACK on any exception.
 */
export class Db {
  raw: DatabaseSync; path: string; readOnly: boolean;
  /** Set by openSqliteBackend for protected databases. A raw Db without a guard has NO rollback protection. */
  guard?: TxGuard;
  private depth = 0; private spN = 0;
  private stmts = new Map<string, StatementSync>();
  constructor(o: DbOptions) {
    this.path = o.path; this.readOnly = !!o.readOnly;
    const mem = o.path === ':memory:';
    if (!mem && !o.readOnly) {
      if (!fs.existsSync(o.path)) publishNewDatabaseFile(o.path);   // D-5: never convert a file other processes can already see
      fs.chmodSync(o.path, 0o600);
    }
    this.raw = new DatabaseSync(o.path, { readOnly: this.readOnly });
    this.raw.exec(`PRAGMA busy_timeout=${Math.max(0, Math.floor(o.busyTimeoutMs ?? 5000))}`);
    if (!this.readOnly) {
      this.raw.exec('PRAGMA foreign_keys=ON');
      if (!mem) ensureWal(this.raw, o.path);
      this.raw.exec(`PRAGMA synchronous=${o.synchronous === 'NORMAL' ? 'NORMAL' : 'FULL'}`);
    }
  }
  private prep(sql: string): StatementSync {
    let s = this.stmts.get(sql);
    if (!s) { s = this.raw.prepare(sql); this.stmts.set(sql, s); }
    return s;
  }
  get<T = Record<string, any>>(sql: string, ...p: Array<Param | undefined | boolean>): T | undefined {
    return this.prep(sql).get(...(p.map(norm) as Param[])) as T | undefined;
  }
  all<T = Record<string, any>>(sql: string, ...p: Array<Param | undefined | boolean>): T[] {
    return this.prep(sql).all(...(p.map(norm) as Param[])) as T[];
  }
  /** Returns the number of rows changed. */
  run(sql: string, ...p: Array<Param | undefined | boolean>): number {
    // On a protected database an autocommit write is ALSO a guarded transaction (freshness check + generation bump).
    if (this.guard && this.depth === 0 && !this.raw.isTransaction) return this.tx(() => this.run(sql, ...p));
    return Number(this.prep(sql).run(...(p.map(norm) as Param[])).changes);
  }
  exec(sql: string): void { this.raw.exec(sql); }

  tx<T>(fn: () => T): T {
    if (this.depth === 0) {
      this.raw.exec('BEGIN IMMEDIATE');
      this.depth = 1; let committed = false;
      try {
        const g = this.guard;
        if (g) g.check();                                     // fail closed BEFORE doing any work on a stale database
        const c0 = g ? this.changes() : 0;
        const r = fn();
        if (g && this.changes() !== c0) g.prepare();          // something changed: announce the next generation in the anchor first
        this.raw.exec('COMMIT'); committed = true; return r;
      }
      catch (e) { try { this.raw.exec('ROLLBACK'); } catch { /* already rolled back */ } this.guard?.abort(); throw e; }
      finally { this.depth = 0; if (committed) this.guard?.finalize(); }
    }
    const sp = `sp${++this.spN}`;
    this.raw.exec(`SAVEPOINT ${sp}`); this.depth++;
    try { const r = fn(); this.raw.exec(`RELEASE ${sp}`); return r; }
    catch (e) { this.raw.exec(`ROLLBACK TO ${sp}`); this.raw.exec(`RELEASE ${sp}`); throw e; }
    finally { this.depth--; }
  }
  private changes(): number { return Number((this.raw.prepare('SELECT total_changes() AS n').get() as any).n); }
  /**
   * The ONLY transaction allowed on a database whose freshness cannot be established. Runs `fn` (e.g. the post-restore
   * lockdown) and then re-anchors THIS file as the authoritative state of its lineage, in one database transaction.
   */
  recoveryTx<T>(fn: () => T, reason: string, info: Record<string, unknown> = {}): T {
    if (this.depth !== 0) throw new Error('recoveryTx must be the outermost transaction');
    const g = this.guard; if (!g) throw new Error('recoveryTx needs a rollback guard (open the database with openSqliteBackend)');
    this.raw.exec('BEGIN IMMEDIATE'); this.depth = 1; g.beginRecovery();
    try { const r = fn(); g.reanchor(reason, info); this.raw.exec('COMMIT'); return r; }
    catch (e) { try { this.raw.exec('ROLLBACK'); } catch { /* already rolled back */ } throw e; }
    finally { this.depth = 0; g.endRecovery(); }
  }
  close(): void { this.stmts.clear(); this.guard?.closeAnchor(); try { this.raw.close(); } catch { /* already closed */ } }
}
function norm(v: unknown): unknown { return v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : v; }

/* ------------------------------------------------------------------ D-5: race-free creation of database files */
const isBusy = (e: unknown) => /database is locked|SQLITE_BUSY/i.test(String((e as Error)?.message)) || (e as any)?.errcode === 5;
export interface PublishHooks { beforePublish?: () => void }
/**
 * Creates a NEW SQLite file at `target` without ever exposing a half-initialized file:
 * the file is built and switched to WAL in a private temporary file in the same directory (no other process can lock it),
 * optionally initialized by `init`, closed, fsynced, and then published with link(2), which fails if `target` already exists.
 * Returns 'exists' when another process published first (the caller then simply opens the winner's file).
 * Why: converting a shared file to WAL needs the write lock, and SQLite returns SQLITE_BUSY IMMEDIATELY (ignoring
 * busy_timeout) when another connection holds it. Concurrent first starts used to fail that way ("database is locked").
 */
export function publishNewDatabaseFile(target: string, init?: (db: DatabaseSync) => void, hooks: PublishHooks = {}): 'created' | 'exists' {
  const dir = path.dirname(path.resolve(target));
  const tmp = path.join(dir, `.${path.basename(target)}.init-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  fs.closeSync(fs.openSync(tmp, 'wx', 0o600));
  try {
    const db = new DatabaseSync(tmp);
    try { db.exec('PRAGMA journal_mode=WAL'); init?.(db); } finally { db.close(); }
    if (fs.existsSync(tmp + '-wal') && fs.statSync(tmp + '-wal').size > 0) throw new Error('internal: the new database was not fully checkpointed');
    const fd = fs.openSync(tmp, 'r'); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    hooks.beforePublish?.();
    try { fs.linkSync(tmp, target); }
    catch (e: any) {
      if (e?.code === 'EEXIST') return 'exists';
      if (['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'EXDEV', 'ENOSYS'].includes(e?.code)) throw new Error(`cannot create ${target} atomically: this filesystem does not support hard links (${e.code}). AIF supports local POSIX filesystems only.`);
      throw e;
    }
    try { const dfd = fs.openSync(dir, 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } } catch { /* directory fsync unsupported: the file is still complete */ }
    return 'created';
  } finally { for (const sfx of ['', '-wal', '-shm']) fs.rmSync(tmp + sfx, { force: true }); }
}
/**
 * Makes sure an EXISTING file is in WAL mode. Files AIF creates are WAL from birth, so this is a no-op for them (reading the
 * mode needs no write lock). Only a file created by something else (or by pre-2.2 code as an empty file) is converted; if
 * another process holds the lock during that one-time conversion, this fails closed with an explicit message instead of
 * pretending to have waited.
 */
export function ensureWal(raw: DatabaseSync, file: string): void {
  const mode = () => String((raw.prepare('PRAGMA journal_mode').get() as any).journal_mode).toLowerCase();
  if (mode() === 'wal') return;
  try { raw.exec('PRAGMA journal_mode=WAL'); }
  catch (e) {
    if (isBusy(e) && mode() === 'wal') return;                       // another process converted it in the meantime
    if (isBusy(e)) throw new Error(`${file} is not in WAL mode and another process holds a lock on it, so it cannot be converted now (SQLite refuses to wait here). Convert it once, from a single process (node src/cli.ts migrate), before starting several processes.`);
    throw e;
  }
  if (mode() !== 'wal') throw new Error(`${file}: could not switch to WAL mode`);
}
