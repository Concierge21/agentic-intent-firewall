/**
 * Offline queue. It holds ONLY kinds listed in RETRY_SAFE: sending such an item twice does no harm, and each carries a
 * delivery id the receiver can use to drop a repeat. Everything else is refused at enqueue AND again at send time. Agent
 * operations (payments, messages, deletions, ...) never come here: the enforcement core records their outcome, and an UNKNOWN
 * outcome is held for a person, never repeated.
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { NotificationRefused, alertRecord, meaning, releaseHostAlert } from '../notification-boundary.ts';
import type { AlertRecord, NotifyResult } from '../notification-boundary.ts';
import { attempt } from '../notification-delivery.ts';
import type { Destination } from '../notification-delivery.ts';
export const RETRY_SAFE: readonly string[] = Object.freeze(['alert.webhook']);
export class NotRetrySafe extends Error {}
export interface QueueItem { id: string; kind: string; payload: any; createdAt: number; attempts: number; nextAt: number; lastError: string | null }
/** The receiver did not take it. `final`: trying again will not help. `unsure`: it may have it all the same. The message is one of AIF's own codes. */
export class AlertNotDelivered extends Error {
  readonly code: string; readonly final: boolean; readonly unsure: boolean;
  constructor(r: NotifyResult) {
    super(r.httpStatus ? `HTTP ${r.httpStatus}` : r.code); this.code = r.code; this.unsure = meaning(r) === 'UNKNOWN';
    this.final = ['REDIRECT', 'DESTINATION', 'REFUSED'].includes(r.code) || (r.code === 'HTTP_STATUS' && r.httpStatus! >= 400 && r.httpStatus! < 500 && r.httpStatus !== 429);
  }
}
const MAX_ITEMS = 500, MAX_AGE = 3 * 86_400_000, MAX_ATTEMPTS = 12;
/** Kept instead of the address: an alert goes only to the receiver it was queued for. */
export const receiverOf = (url: string): string => createHash('sha256').update(url).digest('hex');
/**
 * queued: waiting, or (last_error UNFINISHED) under way when the program stopped. sent: the receiver said yes. dropped: ended without
 * that; `unsure` says that it may have arrived. An attempt is counted before it starts, so a crash cannot hide one.
 */
export class OfflineQueue {
  private db: DatabaseSync; private draining = false; private now: () => number;
  constructor(file: string, now: () => number = Date.now) {
    this.now = now; this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS q (id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, created_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('queued','sent','dropped')), last_error TEXT) STRICT;
      CREATE TABLE IF NOT EXISTS q_more (id TEXT PRIMARY KEY, receiver TEXT, unsure INTEGER NOT NULL DEFAULT 0) STRICT`);        // a second table: the first one stays as every earlier version wrote it, so going back also works
  }
  add(kind: string, payload: unknown, receiver?: string): string {
    if (!RETRY_SAFE.includes(kind)) throw new NotRetrySafe(`"${kind}" is not safe to retry, so it is not queued`);
    if (this.counts().queued >= MAX_ITEMS) throw new Error('the offline queue is full');
    const id = randomUUID(); this.db.prepare("INSERT INTO q (id, kind, payload, created_at, attempts, next_at, state, last_error) VALUES (?,?,?,?,0,?,'queued',NULL)").run(id, kind, JSON.stringify(payload), this.now(), this.now()); this.more(id, false, receiver); return id;
  }
  private more(id: string, unsure: boolean, receiver?: string): void {
    this.db.prepare('INSERT INTO q_more VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET unsure=excluded.unsure').run(id, receiver ?? null, unsure ? 1 : 0);
  }
  /**
   * Sends what is due, oldest first, one at a time. Stops at the first failure that may pass (the connection is probably down again);
   * what can never be sent is dropped and holds up nobody. `ended` hears of every alert that is given up, before it is marked: when it
   * cannot be written down, the alert stays in the queue.
   */
  async drain(send: (i: QueueItem) => Promise<void>, o: { receiver?: string; ended?: (r: AlertRecord) => void } = {}): Promise<{ sent: number; failed: number; dropped: number }> {
    const r = { sent: 0, failed: 0, dropped: 0 }; if (this.draining) return r; this.draining = true;
    try {
      const rows = this.db.prepare("SELECT q.*, m.receiver, m.unsure FROM q LEFT JOIN q_more m ON m.id=q.id WHERE state='queued' AND next_at<=? ORDER BY created_at, q.rowid").all(this.now()) as any[];
      for (const x of rows) {
        let payload: unknown, tries = Number(x.attempts), unsure = Number(x.unsure) === 1 || x.last_error === 'UNFINISHED' || (tries > 0 && x.unsure === null);      // null: tried by a version that did not keep how it ended
        const drop = (why: string) => { o.ended?.(alertRecord({ id: x.id, payload, reason: why, attempts: tries, unsure, now: this.now() })); this.more(x.id, unsure); this.db.prepare("UPDATE q SET state='dropped', attempts=?, last_error=? WHERE id=?").run(tries, why, x.id); r.dropped++; };
        try { payload = JSON.parse(x.payload); } catch { drop('MALFORMED'); continue; }
        if (!RETRY_SAFE.includes(x.kind)) { drop('NOT_RETRY_SAFE'); continue; }
        if (this.now() - Number(x.created_at) > MAX_AGE) { drop('TOO_OLD'); continue; }
        if (o.receiver !== undefined && x.receiver !== o.receiver) { drop('OTHER_RECEIVER'); continue; }       // the owner changed the address since, or it waited from a version that did not keep it
        if (tries >= MAX_ATTEMPTS) { drop('TOO_MANY_ATTEMPTS'); continue; }
        this.more(x.id, unsure); this.db.prepare("UPDATE q SET attempts=?, last_error='UNFINISHED' WHERE id=?").run(tries + 1, x.id);
        try { await send({ id: x.id, kind: x.kind, payload, createdAt: Number(x.created_at), attempts: tries, nextAt: Number(x.next_at), lastError: x.last_error }); this.db.prepare("UPDATE q SET state='sent', last_error=NULL WHERE id=?").run(x.id); r.sent++; }
        catch (e) {
          if (e instanceof NotificationRefused) { drop(e.code); continue; }      // nothing was sent; trying again would not change it, and the others must not wait for it
          tries++; r.failed++; const known = e instanceof AlertNotDelivered; unsure ||= !known || e.unsure; const code = known ? e.code : 'CHANNEL_ERROR';
          if (known && e.final) { drop(code); continue; }
          if (tries >= MAX_ATTEMPTS) drop('TOO_MANY_ATTEMPTS'); else { this.more(x.id, unsure); this.db.prepare('UPDATE q SET attempts=?, next_at=?, last_error=? WHERE id=?').run(tries, this.now() + Math.min(3_600_000, 5000 * 2 ** tries), code, x.id); }
          break;
        }
      }
    } finally { this.draining = false; }
    return r;
  }
  counts(): { queued: number; sent: number; dropped: number } { const c = { queued: 0, sent: 0, dropped: 0 } as any; for (const r of this.db.prepare('SELECT state, COUNT(*) AS n FROM q GROUP BY state').all() as any[]) c[r.state] = Number(r.n); return c; }
  dueNow(): void { this.db.prepare("UPDATE q SET next_at=? WHERE state='queued'").run(this.now()); }
  close(): void { this.db.close(); }
}
/** Signed alert to the owner's own webhook. The same delivery id is used on every attempt. The notification boundary writes the text, src/notification-delivery.ts sends it. */
export async function sendAlert(i: QueueItem, url: string, secret: string, f?: typeof fetch, o: Pick<Destination, 'allowPrivateNetwork' | 'ca' | 'lookup'> & { timeoutMs?: number } = {}): Promise<void> {
  const { timeoutMs, ...to } = o; const { reached: _, ...r } = await attempt(releaseHostAlert(i), { ...to, url, secret, fetchImpl: f }, { timeoutMs: timeoutMs ?? 5000 });
  if (!r.delivered) throw new AlertNotDelivered(r);
}
