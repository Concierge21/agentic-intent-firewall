/**
 * Offline queue. It holds ONLY kinds listed in RETRY_SAFE: sending such an item twice does no harm, and each carries a
 * delivery id the receiver can use to drop a repeat. Everything else is refused at enqueue AND again at send time. Agent
 * operations (payments, messages, deletions, ...) never come here: the enforcement core records their outcome, and an UNKNOWN
 * outcome is held for a person, never repeated.
 */
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomUUID } from 'node:crypto';
import { NotificationRefused, releaseHostAlert } from '../notification-boundary.ts';
export const RETRY_SAFE: readonly string[] = Object.freeze(['alert.webhook']);
export class NotRetrySafe extends Error {}
export interface QueueItem { id: string; kind: string; payload: any; createdAt: number; attempts: number; nextAt: number; lastError: string | null }
const MAX_ITEMS = 500, MAX_AGE = 3 * 86_400_000, MAX_ATTEMPTS = 12;
export class OfflineQueue {
  private db: DatabaseSync; private draining = false; private now: () => number;
  constructor(file: string, now: () => number = Date.now) {
    this.now = now; this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS q (id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, created_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('queued','sent','dropped')), last_error TEXT) STRICT`);
  }
  add(kind: string, payload: unknown): string {
    if (!RETRY_SAFE.includes(kind)) throw new NotRetrySafe(`"${kind}" is not safe to retry, so it is not queued`);
    if (this.counts().queued >= MAX_ITEMS) throw new Error('the offline queue is full');
    const id = randomUUID(); this.db.prepare("INSERT INTO q VALUES (?,?,?,?,0,?,'queued',NULL)").run(id, kind, JSON.stringify(payload), this.now(), this.now()); return id;
  }
  /** Sends what is due, oldest first, one at a time. Stops at the first failure (the connection is probably down again). */
  async drain(send: (i: QueueItem) => Promise<void>): Promise<{ sent: number; failed: number; dropped: number }> {
    const r = { sent: 0, failed: 0, dropped: 0 }; if (this.draining) return r; this.draining = true;
    try {
      const rows = this.db.prepare("SELECT * FROM q WHERE state='queued' AND next_at<=? ORDER BY created_at, rowid").all(this.now()) as any[];
      for (const x of rows) {
        const drop = (why: string) => { this.db.prepare("UPDATE q SET state='dropped', last_error=? WHERE id=?").run(why, x.id); r.dropped++; };
        if (!RETRY_SAFE.includes(x.kind)) { drop('not safe to retry'); continue; }
        if (this.now() - Number(x.created_at) > MAX_AGE) { drop('too old to be useful'); continue; }
        try { await send({ id: x.id, kind: x.kind, payload: JSON.parse(x.payload), createdAt: Number(x.created_at), attempts: Number(x.attempts), nextAt: Number(x.next_at), lastError: x.last_error }); this.db.prepare("UPDATE q SET state='sent', attempts=attempts+1, last_error=NULL WHERE id=?").run(x.id); r.sent++; }
        catch (e) {
          if (e instanceof NotificationRefused) { drop(e.message); continue; }      // trying again would not change it, and the others must not wait for it
          const n = Number(x.attempts) + 1; const msg = String((e as Error).message).slice(0, 160); r.failed++;
          if (n >= MAX_ATTEMPTS) drop(`gave up after ${n} attempts: ${msg}`); else this.db.prepare('UPDATE q SET attempts=?, next_at=?, last_error=? WHERE id=?').run(n, this.now() + Math.min(3_600_000, 5000 * 2 ** n), msg, x.id);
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
/** Signed alert to the owner's own webhook. The same delivery id is used on every attempt. The notification boundary writes the text. */
export async function sendAlert(i: QueueItem, url: string, secret: string, f: typeof fetch = fetch): Promise<void> {
  const body = releaseHostAlert(i);
  const r = await f(url, { method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json', 'x-aif-delivery-id': i.id, 'x-aif-signature': 'sha256=' + createHmac('sha256', secret).update(body).digest('hex') }, body, signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
}
