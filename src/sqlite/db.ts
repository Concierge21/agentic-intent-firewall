import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { StatementSync } from 'node:sqlite';

export interface DbOptions { path: string; synchronous?: 'FULL' | 'NORMAL'; readOnly?: boolean; busyTimeoutMs?: number }
type Param = string | number | null | bigint | Uint8Array;
/** Hooks of the rollback guard (src/sqlite/anchor.ts). Only the OUTERMOST transaction calls them. */
export interface TxGuard {
  check(): void; prepare(): void; finalize(): void; abort(): void; flush(): void;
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
  private depth = 0; readonly busyMs: number;
  private stmts = new Map<string, StatementSync>();
  constructor(o: DbOptions) {
    this.path = o.path; this.readOnly = !!o.readOnly;
    const mem = o.path === ':memory:';
    if (!mem && !o.readOnly) {
      if (!fs.existsSync(o.path)) publishNewDatabaseFile(o.path);   // D-5: never convert a file other processes can already see
      fs.chmodSync(o.path, 0o600);
    }
    this.raw = new DatabaseSync(o.path, { readOnly: this.readOnly });
    this.busyMs = Math.max(0, Math.floor(o.busyTimeoutMs ?? 5000));
    this.raw.exec(`PRAGMA busy_timeout=${this.busyMs}`);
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
  /* ---------------- one row, read once in a transaction (criterion 13) ----------------
   * Inside a write transaction (BEGIN IMMEDIATE) nobody else can change the database, so reading the same row a second time gives the same answer. `one` keeps it
   * until the transaction ends, or this transaction writes to that table, or a part of it is rolled back. Outside a transaction it always reads. Nothing about a
   * permission, a credential or a revocation is ever remembered from one transaction to the next. */
  private kept = new Map<string, Map<string, unknown>>();
  one<T = Record<string, any>>(table: string, sql: string, key: unknown): T | undefined {
    const v = norm(key as string) as Param; if (this.depth === 0 || typeof v !== 'string') return this.prep(sql).get(v) as T | undefined;
    let t = this.kept.get(table); if (!t) this.kept.set(table, (t = new Map())); const k = sql + '\0' + v; if (t.has(k)) return t.get(k) as T | undefined;
    const r = this.prep(sql).get(v) as T | undefined; if (r) Object.freeze(r); t.set(k, r); return r;
  }
  /** Which table a statement writes. A deletion can reach other tables, and an unknown form anything: then everything is read again. */
  private static target(sql: string): string { return /^\s*(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|UPDATE)\s+(\w+)/i.exec(sql)?.[1] ?? ''; }
  private targets = new Map<string, string>();
  private forget(sql: string): void { if (!this.kept.size) return; let t = this.targets.get(sql); if (t === undefined) this.targets.set(sql, (t = Db.target(sql))); if (t) this.kept.delete(t); else this.kept.clear(); }
  /** Returns the number of rows changed. */
  run(sql: string, ...p: Array<Param | undefined | boolean>): number {
    // On a protected database an autocommit write is ALSO a guarded transaction (freshness check + generation bump).
    if (this.guard && this.depth === 0 && !this.raw.isTransaction) return this.tx(() => this.run(sql, ...p));
    this.forget(sql); return Number(this.prep(sql).run(...(p.map(norm) as Param[])).changes);
  }
  exec(sql: string): void { this.kept.clear(); this.raw.exec(sql); }

  tx<T>(fn: () => T): T {
    if (this.depth === 0) {
      beginImmediate(this.raw, this.busyMs);
      this.kept.clear(); this.depth = 1; let committed = false;
      try {
        const g = this.guard;
        if (g) g.check();                                     // fail closed BEFORE doing any work on a stale database
        const c0 = g ? this.changes() : 0;
        const r = fn();
        if (g && this.changes() !== c0) g.prepare();          // something changed: announce the next generation in the anchor first
        this.raw.exec('COMMIT'); committed = true; return r;
      }
      catch (e) { try { this.raw.exec('ROLLBACK'); } catch { /* already rolled back */ } this.guard?.abort(); throw e; }
      finally { this.depth = 0; this.kept.clear(); if (committed) this.guard?.finalize(); }
    }
    // Savepoints are stack-structured, so the name only needs to be unique per nesting depth; S3 (criterion 13): the three
    // statements per depth are prepared once instead of re-parsed on every nested call.
    const sp = this.spStmts(this.depth);
    sp.save.run(); this.depth++;
    try { const r = fn(); sp.release.run(); return r; }
    catch (e) { this.kept.clear(); sp.rollback.run(); sp.release.run(); throw e; }
    finally { this.depth--; }
  }
  /* ---------------- Session 3 (criterion 13): group commit ----------------
   * Callers queued in the same event-loop turn share ONE outermost transaction (one BEGIN IMMEDIATE, one rollback-guard
   * check/prepare/finalize, one durable COMMIT). Each fn runs in its own SAVEPOINT in queue order, so a fn that throws is
   * rolled back alone and the others see exactly the state serial execution would have given them. No promise resolves
   * before the COMMIT has returned (synchronous=FULL: durable), and if the COMMIT fails every fn in the batch is rejected:
   * nothing is acknowledged that is not durable. If a transaction is already open (nested use), fn runs inline. */
  private queue: Array<{ fn: () => unknown; ok: (v: any) => void; err: (e: unknown) => void }> = [];
  private flushScheduled = false;
  /** Statistics for tests and benchmarks: batches committed and fns carried. */
  groupStats = { batches: 0, fns: 0, maxBatch: 0 };
  txGroup<T>(fn: () => T): Promise<T> {
    if (this.depth !== 0) { try { return Promise.resolve(this.tx(fn)); } catch (e) { return Promise.reject(e); } }
    return new Promise<T>((ok, err) => {
      this.queue.push({ fn, ok, err });
      if (!this.flushScheduled) { this.flushScheduled = true; setImmediate(() => this.flushGroup()); }
    });
  }
  private flushGroup(): void {
    this.flushScheduled = false;
    const batch = this.queue; this.queue = [];
    if (!batch.length) return;
    const results: Array<{ v?: unknown; e?: unknown; failed: boolean }> = [];
    try {
      this.tx(() => {
        for (const it of batch) {
          try { results.push({ v: this.tx(it.fn), failed: false }); }      // nested tx = SAVEPOINT: a throwing fn rolls back alone
          catch (e) { results.push({ e, failed: true }); }
        }
      });
    } catch (e) { for (const it of batch) it.err(e); return; }          // COMMIT (or the guard) failed: nothing is durable, nobody is told otherwise
    this.groupStats.batches++; this.groupStats.fns += batch.length; this.groupStats.maxBatch = Math.max(this.groupStats.maxBatch, batch.length);
    batch.forEach((it, i) => (results[i].failed ? it.err(results[i].e) : it.ok(results[i].v)));
  }
  private spCache: Array<{ save: StatementSync; release: StatementSync; rollback: StatementSync }> = [];
  private spStmts(d: number) {
    return (this.spCache[d] ??= { save: this.raw.prepare(`SAVEPOINT aif_sp${d}`), release: this.raw.prepare(`RELEASE aif_sp${d}`), rollback: this.raw.prepare(`ROLLBACK TO aif_sp${d}`) });
  }
  private changes(): number { return Number((this.raw.prepare('SELECT total_changes() AS n').get() as any).n); }
  /**
   * The ONLY transaction allowed on a database whose freshness cannot be established. Runs `fn` (e.g. the post-restore
   * lockdown) and then re-anchors THIS file as the authoritative state of its lineage, in one database transaction.
   */
  recoveryTx<T>(fn: () => T, reason: string, info: Record<string, unknown> = {}): T {
    if (this.depth !== 0) throw new Error('recoveryTx must be the outermost transaction');
    const g = this.guard; if (!g) throw new Error('recoveryTx needs a rollback guard (open the database with openSqliteBackend)');
    beginImmediate(this.raw, this.busyMs); this.kept.clear(); this.depth = 1; g.beginRecovery();
    try { const r = fn(); g.reanchor(reason, info); this.raw.exec('COMMIT'); return r; }
    catch (e) { try { this.raw.exec('ROLLBACK'); } catch { /* already rolled back */ } throw e; }
    finally { this.depth = 0; this.kept.clear(); g.endRecovery(); }
  }
  close(): void { if (this.queue.length) this.flushGroup(); this.stmts.clear(); this.spCache = []; this.guard?.flush(); this.guard?.closeAnchor(); try { this.raw.close(); } catch { /* already closed */ } }
}
/**
 * Session 3 (criterion 13): take the write lock with fine-grained retries instead of SQLite's default busy handler, whose
 * sleeps grow to 100 ms per attempt and produced ~1 s tails with several processes. Same lock (BEGIN IMMEDIATE), same overall
 * deadline (busyMs), same failure (SQLITE_BUSY after the deadline); only the waiting granularity changes (0.05 ms -> 2 ms).
 */
const SLEEP = new Int32Array(new SharedArrayBuffer(4));
export function beginImmediate(raw: DatabaseSync, busyMs: number): void {
  const isBusy = (e: unknown) => /SQLITE_BUSY|database is locked/i.test(String((e as any)?.message ?? e)) || (e as any)?.errcode === 5;
  raw.exec('PRAGMA busy_timeout=0');       // EVERY attempt is non-blocking; SQLite's own handler (sleeps up to 100 ms) is not used
  try {
    const deadline = performance.now() + busyMs; let wait = 0.05;
    for (;;) {
      try { raw.exec('BEGIN IMMEDIATE'); return; } catch (e) { if (!isBusy(e) || performance.now() >= deadline) throw e; }
      Atomics.wait(SLEEP, 0, 0, wait); wait = Math.min(wait * 1.6, 0.25);
    }
  } finally { raw.exec(`PRAGMA busy_timeout=${Math.max(0, Math.floor(busyMs))}`); }   // other statements keep the normal timeout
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
    const fd = fs.openSync(tmp, 'r+'); try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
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
