/**
 * Who may reach AIF through the tunnel. A device is let in with a one-time pairing code that the owner creates on the host
 * computer; it then holds a random, short-lived session. Only hashes are stored. This comes BEFORE the AIF sign-in, which
 * is still required: a paired device has no AIF rights at all.
 */
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
export interface Device { id: string; name: string; createdAt: number; expiresAt: number; lastSeenAt: number; lastIp: string; active: boolean }
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';     // no 0/O, 1/I/L
export const CODE_LENGTH = 10, CODE_TTL_MS = 10 * 60_000, CODE_TRIES = 50;     // about 49 bits per code, so 50 guesses are worthless to an attacker; a very low limit would let strangers cancel codes
const eq = (a: string, b: string) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
export class Devices {
  private db: DatabaseSync; private key: string; private now: () => number; private code?: { hash: string; name: string; expiresAt: number; tries: number };
  readonly ttlMs: number; readonly idleMs: number;
  constructor(file: string, key: string, o: { ttlMs?: number; idleMs?: number; now?: () => number } = {}) {
    this.key = key; this.now = o.now ?? Date.now; this.ttlMs = o.ttlMs ?? 12 * 3_600_000; this.idleMs = o.idleMs ?? 2 * 3_600_000; this.db = new DatabaseSync(file);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, last_ip TEXT NOT NULL, revoked_at INTEGER) STRICT`);
  }
  private mac(kind: string, v: string): string { return createHmac('sha256', this.key).update(`aif-host-${kind}|${v}`).digest('hex'); }
  /** One code at a time; a new one replaces the old. */
  newCode(name: string): { code: string; expiresAt: number } {
    const code = Array.from({ length: CODE_LENGTH }, () => ALPHABET[randomInt(ALPHABET.length)]).join(''); const expiresAt = this.now() + CODE_TTL_MS;
    this.code = { hash: this.mac('pair', code), name, expiresAt, tries: 0 }; return { code, expiresAt };
  }
  cancelCode(): void { this.code = undefined; }
  codePending(): number | null { return this.code && this.code.expiresAt > this.now() ? this.code.expiresAt : null; }
  pair(input: unknown, ip: string): { token: string; device: Device } | { error: 'NO_CODE' | 'WRONG' | 'BURNT' } {
    const c = this.code; if (!c || c.expiresAt <= this.now()) { this.code = undefined; return { error: 'NO_CODE' }; }
    const v = typeof input === 'string' ? input.toUpperCase().replace(/[\s-]/g, '') : '';
    c.tries++;
    if (!eq(this.mac('pair', v), c.hash)) { if (c.tries >= CODE_TRIES) { this.code = undefined; return { error: 'BURNT' }; } return { error: 'WRONG' }; }
    this.code = undefined;                                                                              // one use
    const id = 'dev_' + randomBytes(8).toString('hex'), secret = randomBytes(32).toString('base64url'), now = this.now();
    this.db.prepare('INSERT INTO devices VALUES (?,?,?,?,?,?,?,NULL)').run(id, c.name, this.mac('device', secret), now, now + this.ttlMs, now, ip);
    return { token: `${id}.${secret}`, device: this.list().find((d) => d.id === id)! };
  }
  check(token: unknown, ip: string): Device | null {
    const m = typeof token === 'string' ? /^(dev_[0-9a-f]{16})\.([A-Za-z0-9_-]{43})$/.exec(token) : null; if (!m) return null;
    const now = this.now(); const r = this.db.prepare('SELECT * FROM devices WHERE id=? AND revoked_at IS NULL AND expires_at>? AND last_seen>?').get(m[1], now, now - this.idleMs) as any;
    if (!r || !eq(this.mac('device', m[2]), r.hash)) return null;
    if (now - Number(r.last_seen) > 30_000 || r.last_ip !== ip) this.db.prepare('UPDATE devices SET last_seen=?, last_ip=? WHERE id=?').run(now, ip, r.id);
    return this.view(r);
  }
  private view(r: any): Device { const now = this.now(); return { id: r.id, name: r.name, createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), lastSeenAt: Number(r.last_seen), lastIp: r.last_ip, active: r.revoked_at === null && Number(r.expires_at) > now && Number(r.last_seen) > now - this.idleMs }; }
  list(): Device[] { return (this.db.prepare('SELECT * FROM devices ORDER BY created_at DESC LIMIT 50').all() as any[]).map((r) => this.view(r)); }
  revoke(id: string): boolean { return Number(this.db.prepare('UPDATE devices SET revoked_at=? WHERE id=? AND revoked_at IS NULL').run(this.now(), id).changes) > 0; }
  revokeAll(): number { this.code = undefined; return Number(this.db.prepare('UPDATE devices SET revoked_at=? WHERE revoked_at IS NULL AND expires_at>?').run(this.now(), this.now()).changes); }
  close(): void { this.db.close(); }
}
