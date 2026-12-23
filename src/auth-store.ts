import type { AdminCredential, AdminTokenRecord, AuthPort, MapLike, SecondFactor, ThrottleResult, ThrottleScope } from './ports.ts';
import { AifError } from './types.ts';
import type { UserRecord } from './types.ts';

const PHC = /^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** Shared input rules so the memory and SQLite stores accept and refuse exactly the same records (the SQL schema enforces them too). */
export function checkPasswordHash(h: unknown): void {
  if (typeof h !== 'string' || h.length < 60 || h.length > 256 || !PHC.test(h)) throw new AifError('INVALID', 'password hash must be an argon2id v=19 PHC string');
}
export function checkTokenRecord(t: Omit<AdminTokenRecord, 'revokedAt' | 'revokedBy' | 'lastUsedAt'>): void {
  if (typeof t.id !== 'string' || t.id.length < 8 || t.id.length > 64) throw new AifError('INVALID', 'token id');
  if (typeof t.tokenHash !== 'string' || !HEX64.test(t.tokenHash)) throw new AifError('INVALID', 'token hash must be 64 lowercase hex characters');
  if (typeof t.label !== 'string' || t.label.length > 200) throw new AifError('INVALID', 'token label');
  if (!(t.expiresAt > t.createdAt)) throw new AifError('INVALID', 'token must expire after it is created');
}

export function checkSecondFactor(f: Omit<SecondFactor, 'userId' | 'orgId'>): void {
  for (const b of [f.secret, f.pending]) if (b !== undefined && !/^v1\.[A-Za-z0-9_-]{60,300}$/.test(b)) throw new AifError('INVALID', 'a second-factor secret must be encrypted');
  if ((f.pending === undefined) !== (f.pendingAt === undefined) || !Number.isSafeInteger(f.lastStep) || f.lastStep < 0 || !f.recovery.every((h) => HEX64.test(h))) throw new AifError('INVALID', 'second factor record');
}

/**
 * In-memory administrator authentication state (single process, lost on exit). Mirrors the SQLite schema's rules
 * (migrations 4 and 5): user must belong to the org, hashes only, revocation and disabling are permanent, nothing is deleted.
 */
export class MemoryAuth implements AuthPort {
  private creds = new Map<string, AdminCredential>();
  private tokens = new Map<string, AdminTokenRecord>();
  private throttle = new Map<string, { windowStart: number; attempts: number }>();
  private factors = new Map<string, SecondFactor>();
  private users: MapLike<UserRecord>;
  constructor(users: MapLike<UserRecord>) { this.users = users; }

  credential(userId: string): AdminCredential | undefined { const c = this.creds.get(userId); return c ? { ...c } : undefined; }
  setPassword(orgId: string, userId: string, passwordHash: string, now: number): void {
    checkPasswordHash(passwordHash);
    const u = this.users.get(userId); if (!u || u.orgId !== orgId) throw new AifError('NOT_FOUND', 'user');
    const c = this.creds.get(userId);
    if (c?.disabledAt !== undefined) throw new AifError('CONFLICT', 'credential is disabled');
    this.creds.set(userId, c ? { ...c, passwordHash, updatedAt: Math.max(now, c.createdAt) } : { userId, orgId, passwordHash, createdAt: now, updatedAt: now });
  }
  disableCredential(orgId: string, userId: string, by: string, now: number): boolean {
    const c = this.creds.get(userId);
    if (!c || c.orgId !== orgId || c.disabledAt !== undefined) return false;
    this.creds.set(userId, { ...c, disabledAt: now, disabledBy: by }); return true;
  }
  issueToken(t: Omit<AdminTokenRecord, 'revokedAt' | 'revokedBy' | 'lastUsedAt'>): void {
    checkTokenRecord(t);
    const u = this.users.get(t.userId); if (!u || u.orgId !== t.orgId) throw new AifError('NOT_FOUND', 'user');
    if (this.tokens.has(t.id) || [...this.tokens.values()].some((x) => x.tokenHash === t.tokenHash)) throw new AifError('CONFLICT', 'token exists');
    this.tokens.set(t.id, { ...t });
  }
  activeToken(id: string, now: number, idleMs?: number): AdminTokenRecord | undefined {
    const t = this.tokens.get(id);
    if (!t || t.revokedAt !== undefined || t.expiresAt <= now) return undefined;
    if (idleMs !== undefined && (t.lastUsedAt ?? t.createdAt) <= now - idleMs) return undefined;
    return { ...t };
  }
  getToken(orgId: string, id: string): AdminTokenRecord | undefined { const t = this.tokens.get(id); return t && t.orgId === orgId ? { ...t } : undefined; }
  touchToken(id: string, now: number, minIntervalMs: number): void {
    const t = this.tokens.get(id);
    if (t && t.revokedAt === undefined && (t.lastUsedAt === undefined || t.lastUsedAt <= now - minIntervalMs)) t.lastUsedAt = now;
  }
  revokeToken(orgId: string, id: string, by: string, now: number): boolean {
    const t = this.tokens.get(id);
    if (!t || t.orgId !== orgId || t.revokedAt !== undefined) return false;
    t.revokedAt = Math.max(now, t.createdAt); t.revokedBy = by; return true;
  }
  revokeUserTokens(orgId: string, userId: string, by: string, now: number): number {
    let n = 0;
    for (const t of this.tokens.values()) if (t.orgId === orgId && t.userId === userId && t.revokedAt === undefined) { t.revokedAt = Math.max(now, t.createdAt); t.revokedBy = by; n++; }
    return n;
  }
  listTokens(orgId: string, userId?: string): AdminTokenRecord[] {
    return [...this.tokens.values()].filter((t) => t.orgId === orgId && (userId === undefined || t.userId === userId)).map((t) => ({ ...t }));
  }
  throttleTake(scopes: ThrottleScope[], windowMs: number, now: number): ThrottleResult {
    const cur = scopes.map((s) => { const r = this.throttle.get(s.scope); return !r || r.windowStart + windowMs <= now ? { windowStart: now, attempts: 0 } : r; });
    for (let i = 0; i < scopes.length; i++)
      if (cur[i].attempts >= scopes[i].max) return { ok: false, scope: scopes[i].scope, retryAfterMs: Math.max(1, cur[i].windowStart + windowMs - now) };
    scopes.forEach((s, i) => this.throttle.set(s.scope, { windowStart: cur[i].windowStart, attempts: cur[i].attempts + 1 }));
    return { ok: true };
  }
  throttleClear(scope: string, _now: number): void { this.throttle.delete(scope); }
  throttleRefund(scope: string, _now: number): void { const r = this.throttle.get(scope); if (r && r.attempts > 0) r.attempts--; }
  throttlePrune(now: number, windowMs: number): number {
    let n = 0; for (const [k, r] of this.throttle) if (r.windowStart + windowMs <= now) { this.throttle.delete(k); n++; }
    return n;
  }
  secondFactor(userId: string): SecondFactor | undefined { const f = this.factors.get(userId); return f ? structuredClone(f) : undefined; }
  putSecondFactor(orgId: string, userId: string, f: Omit<SecondFactor, 'userId' | 'orgId'>, _now: number): void {
    checkSecondFactor(f); const u = this.users.get(userId); if (!u || u.orgId !== orgId) throw new AifError('NOT_FOUND', 'user');
    this.factors.set(userId, structuredClone({ ...f, userId, orgId }));
  }
  useCodeStep(userId: string, secret: string, step: number, _now: number): boolean { const f = this.factors.get(userId); if (!f || f.secret !== secret || f.lastStep >= step) return false; f.lastStep = step; return true; }
  useRecoveryCode(userId: string, hash: string, _now: number): boolean { const f = this.factors.get(userId); const i = f?.secret ? f.recovery.indexOf(hash) : -1; if (i < 0) return false; f!.recovery.splice(i, 1); return true; }
}
