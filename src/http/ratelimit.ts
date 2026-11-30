/**
 * Edge rate limiting (per PROCESS, in memory). N server processes on one database allow about N x these rates; the
 * security-relevant login throttle is NOT this: it is shared in SQLite (auth_throttle) and charged before any password
 * check. The engine's own per-agent limits (Containment) also stay in force behind this layer.
 */
export class TokenBuckets {
  private b = new Map<string, { tokens: number; at: number }>();
  private rate: number; private burst: number; private maxKeys: number;
  /** rate = tokens per second, burst = bucket size. */
  constructor(o: { perMinute: number; burst?: number; maxKeys?: number }) { this.rate = o.perMinute / 60_000; this.burst = o.burst ?? Math.max(1, Math.ceil(o.perMinute / 4)); this.maxKeys = o.maxKeys ?? 50_000; }
  /** Takes one token. Returns 0 when allowed, otherwise the milliseconds until a token is available. */
  take(key: string, now: number): number {
    let e = this.b.get(key);
    if (!e) {
      if (this.b.size >= this.maxKeys) this.sweep(now);
      if (this.b.size >= this.maxKeys) return 1000;                       // table full: refuse rather than grow without bound
      e = { tokens: this.burst, at: now }; this.b.set(key, e);
    }
    e.tokens = Math.min(this.burst, e.tokens + (now - e.at) * this.rate); e.at = now;
    if (e.tokens >= 1) { e.tokens -= 1; return 0; }
    return Math.ceil((1 - e.tokens) / this.rate);
  }
  /** Peek without taking (used to refuse a source that already exhausted its failure budget). */
  exhausted(key: string, now: number): number {
    const e = this.b.get(key); if (!e) return 0;
    const t = Math.min(this.burst, e.tokens + (now - e.at) * this.rate);
    return t >= 1 ? 0 : Math.ceil((1 - t) / this.rate);
  }
  private sweep(now: number): void { for (const [k, e] of this.b) if (e.tokens + (now - e.at) * this.rate >= this.burst) this.b.delete(k); }
}
