/**
 * Password hashing for administrator login: Argon2id (RFC 9106, version 0x13) in the standard PHC string format
 *   $argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt b64>$<hash b64>     (unpadded standard base64)
 *
 * Implementation: `argon2idAsync` from @noble/hashes 2.4.0 (pinned exactly; pure JS, no native code, no transitive
 * dependencies), executed in a bounded pool of worker threads (src/auth/kdf-worker.ts). There is NO fallback: if Argon2id
 * cannot run, hashing and verification fail and login is refused (fail closed). Never bcrypt, scrypt, Argon2i or plaintext.
 *   AUDIT NOTE: the package's Cure53 audit (v1.0.0, Jan 2022) explicitly EXCLUDES argon2 (its README: "Scope: everything,
 *   besides blake3, sha3-addons, sha1 and argon2, which have not been audited"). Our own check is limited to a byte-for-byte
 *   comparison with the reference C implementation and the RFC 9106 test vector (test/auth/password.test.ts).
 *
 * Parameters (explicit, never library defaults):
 *   m = 19456 KiB (19 MiB), t = 2, p = 1, salt 16 random bytes, output 32 bytes.
 *   = the OWASP Password Storage Cheat Sheet minimum for Argon2id. Stronger RFC 9106 settings (e.g. m = 64 MiB, t = 3) cost
 *   several seconds per login in pure JS here; p > 1 buys nothing because the JS implementation computes lanes sequentially.
 *   Parameters below the floor are refused unless `allowWeakForTests` is set explicitly (test suites only).
 *
 * Resource-exhaustion controls (all in this class):
 *   - at most `threads` derivations run at once (default: cores - 1), at most `maxQueue` wait; anything beyond is refused at once with BUSY
 *     (the caller answers 503 + Retry-After, identically for existing and unknown accounts);
 *   - every derivation has a deadline (`timeoutMs`): a stuck worker is terminated and the call fails (fail closed);
 *   - stored hashes are only accepted within bounds (m <= 64 MiB, t <= 10, p <= 4) and the worker caps memory (maxmem),
 *     so a hostile or corrupt row cannot make a verification allocate more;
 *   - passwords are capped at 1024 UTF-8 bytes before hashing.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { availableParallelism } from 'node:os';
import { Worker } from 'node:worker_threads';
import { AifError } from '../types.ts';

export interface KdfParams { m: number; t: number; p: number }
export const OWASP_MIN: KdfParams = { m: 19_456, t: 2, p: 1 };
export const SALT_BYTES = 16, HASH_BYTES = 32;
const LIMITS = { mMax: 65_536, tMax: 10, pMax: 4 };
export const PASSWORD_MIN = 12, PASSWORD_MAX = 256;               // characters; the byte length is capped too (UTF-8)
export const PASSWORD_MAX_BYTES = 1024;

export function checkKdfParams(k: KdfParams, allowWeakForTests = false): void {
  const int = (x: number) => Number.isInteger(x) && x > 0;
  if (!k || !int(k.m) || !int(k.t) || !int(k.p) || k.m > LIMITS.mMax || k.t > LIMITS.tMax || k.p > LIMITS.pMax || k.m < 8 * k.p) throw new AifError('CONFIG', 'invalid Argon2id parameters');
  if (!allowWeakForTests && (k.m < OWASP_MIN.m || k.t < OWASP_MIN.t)) throw new AifError('CONFIG', `Argon2id parameters below the minimum (m >= ${OWASP_MIN.m} KiB, t >= ${OWASP_MIN.t}); allowWeakForTests is for test suites only`);
}

/** Acceptance rule for NEW passwords. Returns a problem or null. (It cannot measure entropy; length is the main control.) */
export function passwordProblem(pw: unknown, userId?: string): string | null {
  if (typeof pw !== 'string') return 'password must be a string';
  const n = [...pw].length;
  if (n < PASSWORD_MIN) return `password must be at least ${PASSWORD_MIN} characters`;
  if (n > PASSWORD_MAX || Buffer.byteLength(pw, 'utf8') > PASSWORD_MAX_BYTES) return `password must be at most ${PASSWORD_MAX} characters`;
  if (userId && pw.toLowerCase().includes(userId.toLowerCase())) return 'password must not contain the user id';
  if (/^(.)\1+$/u.test(pw)) return 'password must not be one repeated character';
  return null;
}

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64').replace(/=+$/, '');
const PHC = /^\$argon2id\$v=19\$m=(\d{1,7}),t=(\d{1,3}),p=(\d{1,2})\$([A-Za-z0-9+/]{11,88})\$([A-Za-z0-9+/]{22,88})$/;
export function parsePhc(s: unknown): { params: KdfParams; salt: Buffer; hash: Buffer } | null {
  const m = typeof s === 'string' ? PHC.exec(s) : null; if (!m) return null;
  const params = { m: Number(m[1]), t: Number(m[2]), p: Number(m[3]) };
  try { checkKdfParams(params, true); } catch { return null; }
  const salt = Buffer.from(m[4], 'base64'), hash = Buffer.from(m[5], 'base64');
  if (salt.length < 8 || hash.length < 16 || hash.length > 64) return null;
  return { params, salt, hash };
}
export const encodePhc = (p: KdfParams, salt: Uint8Array, hash: Uint8Array) => `$argon2id$v=19$m=${p.m},t=${p.t},p=${p.p}$${b64(salt)}$${b64(hash)}`;

export interface HasherOptions {
  params?: KdfParams; allowWeakForTests?: boolean;
  /** Concurrent derivations (worker threads). Default: CPU cores - 1 (at least 1, at most 4), so one core always stays free for the event loop. */
  threads?: number;
  /** Derivations allowed to wait for a thread; beyond this the call is refused with BUSY. Default 8. */
  maxQueue?: number;
  /** Deadline per derivation, including queueing. Default 10 s. */
  timeoutMs?: number;
}
interface Pending { resolve: (h: Buffer) => void; reject: (e: Error) => void; w: Worker; timer: ReturnType<typeof setTimeout> }

export class PasswordHasher {
  readonly params: KdfParams;
  /** Counters for tests and the status endpoint. */
  readonly stats = { derived: 0, refusedBusy: 0, timedOut: 0, failed: 0, peakInFlight: 0 };
  private workers: Worker[] = []; private idle: Worker[] = [];
  /** Completion C8 (QR-NEW-2): each waiting caller carries its own deadline and timer; an entry is settled exactly once. */
  private queue: Array<{ res: (w: Worker) => void; rej: (e: Error) => void; deadline: number; timer?: ReturnType<typeof setTimeout>; settled: boolean }> = [];
  private pending = new Map<number, Pending>();
  private seq = 0; private closed = false; private inFlight = 0;
  private size: number; private maxQueue: number; private timeoutMs: number;
  private dummy?: Promise<{ params: KdfParams; salt: Buffer; hash: Buffer }>;
  constructor(o: HasherOptions = {}) {
    this.params = { ...(o.params ?? OWASP_MIN) }; checkKdfParams(this.params, !!o.allowWeakForTests);
    this.size = Math.max(1, Math.min(8, o.threads ?? Math.min(4, availableParallelism() - 1))); this.maxQueue = Math.max(0, o.maxQueue ?? 8); this.timeoutMs = Math.max(100, o.timeoutMs ?? 10_000);
  }
  get running(): number { return this.inFlight; }
  get queued(): number { return this.queue.length; }
  get capacity(): number { return this.size + this.maxQueue; }

  private spawn(): Worker {
    const w = new Worker(new URL('./kdf-worker.ts', import.meta.url));
    w.on('message', (m: { id: number; ok: boolean; hash?: Uint8Array }) => {
      const p = this.pending.get(m.id); if (!p) return;
      this.pending.delete(m.id); clearTimeout(p.timer);
      if (m.ok && m.hash) { this.stats.derived++; p.resolve(Buffer.from(m.hash)); } else { this.stats.failed++; p.reject(new AifError('KDF_FAILED', 'password hashing failed')); }
      this.release(w);
    });
    w.on('error', () => { /* the pending call is rejected by 'exit' */ });
    w.on('exit', () => {
      this.workers = this.workers.filter((x) => x !== w); this.idle = this.idle.filter((x) => x !== w);
      for (const [id, p] of this.pending) if (p.w === w) { this.pending.delete(id); clearTimeout(p.timer); this.inFlight--; this.stats.failed++; p.reject(new AifError('KDF_FAILED', 'password hashing worker stopped')); }
      if (this.closed) return;
      const next = this.nextLive(); if (!next) return;                                           // a waiting caller gets a fresh worker
      let fresh: Worker;
      try { fresh = this.spawn(); } catch { this.stats.failed++; next.rej(new AifError('KDF_FAILED', 'password hashing worker unavailable')); return; }
      this.inFlight++; next.res(fresh);
    });
    this.workers.push(w); return w;
  }
  /** Removes and settles the next waiting caller whose deadline has not passed; expired ones are rejected on the way. */
  private nextLive(): { res: (w: Worker) => void; rej: (e: Error) => void } | undefined {
    for (let e = this.queue.shift(); e; e = this.queue.shift()) {
      if (e.settled) continue;
      e.settled = true; clearTimeout(e.timer);
      if (Date.now() >= e.deadline) { this.stats.timedOut++; e.rej(new AifError('KDF_FAILED', 'password hashing deadline exceeded')); continue; }
      return e;
    }
    return undefined;
  }
  private release(w: Worker): void {
    this.inFlight--;
    const next = this.nextLive(); if (next) { this.inFlight++; next.res(w); return; }
    w.unref(); this.idle.push(w);                                                              // an idle pool never keeps the process alive
  }
  private acquire(deadline: number): Promise<Worker> {
    if (this.closed) return Promise.reject(new AifError('UNAVAILABLE', 'password hasher closed'));
    const take = (w: Worker) => { this.inFlight++; this.stats.peakInFlight = Math.max(this.stats.peakInFlight, this.inFlight); return w; };
    const w = this.idle.pop(); if (w) return Promise.resolve(take(w));
    if (this.workers.length < this.size) return Promise.resolve(take(this.spawn()));
    if (this.queue.length >= this.maxQueue) { this.stats.refusedBusy++; return Promise.reject(new AifError('BUSY', 'too many concurrent password operations')); }
    return new Promise((res, rej) => {
      const e: (typeof this.queue)[number] = { res: (x) => { this.stats.peakInFlight = Math.max(this.stats.peakInFlight, this.inFlight); res(x); }, rej, deadline, settled: false };
      // the deadline covers queueing: a caller still waiting at its deadline is refused THEN, not when a worker frees up
      e.timer = setTimeout(() => {
        if (e.settled) return;
        e.settled = true; const i = this.queue.indexOf(e); if (i >= 0) this.queue.splice(i, 1);
        this.stats.timedOut++; rej(new AifError('KDF_FAILED', 'password hashing deadline exceeded'));
      }, Math.max(0, deadline - Date.now()));
      this.queue.push(e);
    });
  }
  private async derive(password: string, salt: Uint8Array, k: KdfParams, dkLen: number): Promise<Buffer> {
    const deadline = Date.now() + this.timeoutMs;                                              // set at entry: includes queueing
    const w = await this.acquire(deadline);
    const id = ++this.seq;
    const left = deadline - Date.now();
    if (left <= 0) { this.stats.timedOut++; this.release(w); throw new AifError('KDF_FAILED', 'password hashing deadline exceeded'); }   // return a healthy worker; never terminate it
    return new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => { this.stats.timedOut++; void w.terminate(); }, left);   // 'exit' rejects the call; the pool replaces the worker
      this.pending.set(id, { resolve, reject, w, timer }); w.ref();                           // a busy worker keeps the process alive until it answers
      w.postMessage({ id, password: new Uint8Array(Buffer.from(password, 'utf8')), salt: new Uint8Array(salt), t: k.t, m: k.m, p: k.p, dkLen });
    });
  }
  /** New Argon2id PHC string with the configured parameters and a fresh 16-byte salt. */
  async hash(password: string): Promise<string> {
    if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES) throw new AifError('INVALID', 'invalid password');
    const salt = randomBytes(SALT_BYTES);
    return encodePhc(this.params, salt, await this.derive(password, salt, this.params, HASH_BYTES));
  }
  /** Constant-time verification. A malformed or out-of-bounds stored value verifies as false after doing the same work. */
  async verify(password: unknown, stored: string): Promise<boolean> {
    const ph = parsePhc(stored);
    if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES || !ph) { await this.burn(); return false; }
    const got = await this.derive(password, ph.salt, ph.params, ph.hash.length);
    return got.length === ph.hash.length && timingSafeEqual(got, ph.hash);
  }
  /** Same work as a real verification, for unknown/disabled accounts: no timing difference reveals whether an account exists. */
  async burn(): Promise<void> {
    const d = await this.warm();
    const got = await this.derive(randomBytes(18).toString('base64url'), d.salt, d.params, d.hash.length);
    timingSafeEqual(got, d.hash.length === got.length ? d.hash : got);
  }
  /** Prepares the dummy hash used by burn() (call at startup so the first unknown-account login costs the same as the others). */
  warm(): Promise<{ params: KdfParams; salt: Buffer; hash: Buffer }> {
    this.dummy ??= this.hash(randomBytes(24).toString('base64url')).then((s) => parsePhc(s)!);
    this.dummy.catch(() => { this.dummy = undefined; });
    return this.dummy;
  }
  needsRehash(stored: string): boolean { const ph = parsePhc(stored); return !ph || ph.params.m !== this.params.m || ph.params.t !== this.params.t || ph.params.p !== this.params.p || ph.hash.length !== HASH_BYTES; }
  async close(): Promise<void> {
    this.closed = true;
    for (const q of this.queue.splice(0)) { if (q.settled) continue; q.settled = true; clearTimeout(q.timer); q.rej(new AifError('UNAVAILABLE', 'password hasher closed')); }
    await Promise.all(this.workers.map((w) => w.terminate()));
  }
}
