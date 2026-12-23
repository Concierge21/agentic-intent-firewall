/**
 * Administrator authentication (Batch 3). Built on the Firewall's backend (AuthPort: admin_tokens = migration 4,
 * admin_credentials + auth_throttle = migration 5) and the engine's own RBAC (Firewall.authorizeAdmin). It decides WHO the
 * caller is; WHAT they may do is decided by the engine.
 *
 *  Credentials   password (Argon2id PHC, src/auth/password.ts) -> login -> session token; or a CLI-issued API token.
 *  Token format  aift.<id>.<secret>   id = tok_<18 hex>, secret = 32 random bytes (base64url). Shown ONCE.
 *  Stored        only HMAC-SHA256(server signing key, secret) as 64 lowercase hex (a database leak alone cannot be replayed).
 *  Freshness     nothing is authenticated while the database cannot be proven current (Firewall.restoreBlocked): a restored
 *                copy has forgotten revocations made after it was taken. Login and token checks then fail with UNAVAILABLE.
 *  Validity      unrevoked AND unexpired (absolute TTL) AND, for login sessions, used within the idle timeout: conditions of the
 *                SQL query (AuthPort.activeToken); then a constant-time hash comparison; then the user must still exist in the
 *                token's org and its credential must not be disabled.
 *  Throttling    charged BEFORE the password is checked, per account (acct:<org>:<user>) and per source (ip:<addr>), in one
 *                atomic step shared by every process (auth_throttle). Unknown accounts cost the same work and get the same answer.
 */
import { hmacHex, randomId, randomSecret, safeEqual } from '../crypto.ts';
import type { Firewall } from '../gateway.ts';
import { PERMISSIONS } from '../registry.ts';
import { AifError } from '../types.ts';
import type { Permission, Role } from '../types.ts';
import type { AdminTokenRecord, AuthPort } from '../ports.ts';
import { PasswordHasher, passwordProblem } from './password.ts';
import { cleanCode, matchStep, newRecoveryCodes, newSecret, recoveryHash, seal, setupUri, unseal } from './second-factor.ts';

export interface AdminIdentity { userId: string; orgId: string; role: Role; tokenId: string; tokenKind: 'session' | 'api'; expiresAt: number }
export interface AdminAuthOptions {
  hasher: PasswordHasher;
  /** Absolute lifetime of a login session (default 8 h). */
  sessionTtlMs?: number;
  /** A login session unused for this long stops working (default 30 min; granularity = touchIntervalMs). */
  idleTimeoutMs?: number;
  /** How often last_used_at is written (default 60 s): one write per token per interval, not per request. */
  touchIntervalMs?: number;
  /** Upper bound for CLI-issued API tokens (default 90 days). */
  apiTokenMaxTtlMs?: number;
  throttle?: { windowMs?: number; perAccount?: number; perSource?: number };
  /** Without a second factor an account can sign in and look, but not approve or widen anything (DEFAULT: true, the owner's decision of 2026-12-23). false: each account decides for itself. */
  requireSecondFactor?: boolean;
}
export type LoginResult =
  | { ok: true; token: string; tokenId: string; expiresAt: number; idleTimeoutMs: number; userId: string; orgId: string; role: Role }
  | { ok: false; code: 'INVALID_CREDENTIALS' | 'THROTTLED' | 'BUSY'; retryAfterMs?: number };

const TOKEN_RE = /^aift\.(tok_[0-9a-f]{18})\.([A-Za-z0-9_-]{43})$/;
export const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/;
const SESSION = 'session', API = 'api:', SETUP_MS = 10 * 60_000;
const ROLES: Role[] = ['SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ENGINEER', 'SECURITY_ANALYST', 'APPROVER', 'AUDITOR'];

export class AdminAuth {
  readonly hasher: PasswordHasher;
  private fw: Firewall; private key: Buffer | string; private auth: AuthPort;
  private o: Required<Omit<AdminAuthOptions, 'hasher' | 'throttle'>> & { throttle: { windowMs: number; perAccount: number; perSource: number } };
  constructor(fw: Firewall, signingKey: Buffer | string, o: AdminAuthOptions) {
    if (!fw.backend.auth) throw new AifError('CONFIG', 'the backend has no authentication store (AuthPort)');
    this.fw = fw; this.key = signingKey; this.auth = fw.backend.auth; this.hasher = o.hasher;
    this.o = {
      sessionTtlMs: o.sessionTtlMs ?? 8 * 3_600_000, idleTimeoutMs: o.idleTimeoutMs ?? 30 * 60_000, touchIntervalMs: o.touchIntervalMs ?? 60_000,
      apiTokenMaxTtlMs: o.apiTokenMaxTtlMs ?? 90 * 86_400_000, requireSecondFactor: o.requireSecondFactor ?? true,
      throttle: { windowMs: o.throttle?.windowMs ?? 15 * 60_000, perAccount: o.throttle?.perAccount ?? 5, perSource: o.throttle?.perSource ?? 50 },
    };
    if (this.o.touchIntervalMs >= this.o.idleTimeoutMs) throw new AifError('CONFIG', 'touchIntervalMs must be shorter than idleTimeoutMs');
  }
  get idleTimeoutMs(): number { return this.o.idleTimeoutMs; }
  private hashSecret(secret: string): string { return hmacHex(this.key, 'aif-admin-token|v1|' + secret); }
  private now(): number { return this.fw.time(); }
  private orgForAudit(orgId: unknown): string { return typeof orgId === 'string' && this.fw.registry.orgs.has(orgId) ? orgId : '_unauthenticated'; }

  /** Creates a token row and returns the raw token ONCE (callers must not log it). */
  private mint(orgId: string, userId: string, label: string, ttlMs: number): { token: string; tokenId: string; expiresAt: number } {
    const id = randomId('tok', 9), secret = randomSecret(32), now = this.now();
    this.auth.issueToken({ id, orgId, userId, tokenHash: this.hashSecret(secret), label, createdAt: now, expiresAt: now + ttlMs });
    return { token: `aift.${id}.${secret}`, tokenId: id, expiresAt: now + ttlMs };
  }

  /** A database that cannot be proven current must never authenticate anybody: a restored copy has forgotten later revocations. */
  private assertCurrent(): void { if (this.fw.restoreBlocked()) throw new AifError('UNAVAILABLE', 'database freshness cannot be established; restore recovery required'); }

  /**
   * Checks a code and uses it up. 'none' = this account has no second factor. A code works once, also across processes, and an older
   * one never after a newer one. A secret that cannot be decrypted (the signing key changed) refuses; it never counts as 'none'.
   */
  private useCode(orgId: string, userId: string, given: unknown): 'none' | 'ok' | 'recovery' | 'missing' | 'wrong' {
    const f = this.auth.secondFactor(userId); if (!f?.secret) return 'none'; const code = cleanCode(given), now = this.now(); if (!code) return 'missing';
    if (/^\d{6}$/.test(code)) {
      let secret: string; try { secret = unseal(this.key, orgId, userId, f.secret); } catch { return 'wrong'; }
      const step = matchStep(secret, code, now); return step !== undefined && this.auth.useCodeStep(userId, f.secret, step, now) ? 'ok' : 'wrong';
    }
    return this.auth.useRecoveryCode(userId, recoveryHash(this.key, userId, code), now) ? 'recovery' : 'wrong';
  }
  secondFactorStatus(id: AdminIdentity): { active: boolean; required: boolean; recoveryCodesLeft: number } {
    const f = this.auth.secondFactor(id.userId); return { active: !!f?.secret, required: this.o.requireSecondFactor, recoveryCodesLeft: f?.secret ? f.recovery.length : 0 };
  }
  /** Step 1 (the route demands password and, when one is in use, a current code). The factor in use stays in use until step 2. */
  startSecondFactor(id: AdminIdentity): { secret: string; uri: string; expiresAt: number } {
    const secret = newSecret(), now = this.now(), f = this.auth.secondFactor(id.userId);
    this.auth.putSecondFactor(id.orgId, id.userId, { secret: f?.secret, lastStep: f?.lastStep ?? 0, recovery: f?.recovery ?? [], pending: seal(this.key, id.orgId, id.userId, secret), pendingAt: now }, now);
    this.fw.recordAuthEvent(id.orgId, 'auth.second_factor.started', { userId: id.userId, replaces: !!f?.secret });
    return { secret, uri: setupUri(secret, id.orgId, id.userId), expiresAt: now + SETUP_MS };
  }
  /** Step 2: a code of the new app proves that it works. Every other sign-in of the account ends; the recovery codes are shown once. */
  confirmSecondFactor(id: AdminIdentity, given: unknown, source: string): { active: true; recoveryCodes: string[] } {
    const t = this.o.throttle, acct = `acct:${id.orgId}:${id.userId}`, now = this.now();
    const taken = this.auth.throttleTake([{ scope: acct, max: t.perAccount }, { scope: `ip:${source}`.slice(0, 300), max: t.perSource }], t.windowMs, now);
    if (!taken.ok) throw Object.assign(new AifError('THROTTLED', 'too many attempts'), { retryAfterMs: taken.retryAfterMs });
    const done = this.fw.backend.tx(() => {
      const f = this.auth.secondFactor(id.userId); if (!f?.pending || f.pendingAt! + SETUP_MS <= now) return undefined;
      const step = matchStep(unseal(this.key, id.orgId, id.userId, f.pending), cleanCode(given), now); if (step === undefined) return undefined;
      const recoveryCodes = newRecoveryCodes();
      this.auth.putSecondFactor(id.orgId, id.userId, { secret: f.pending, lastStep: step, recovery: recoveryCodes.map((c) => recoveryHash(this.key, id.userId, c)) }, now);
      let ended = 0; for (const x of this.auth.listTokens(id.orgId, id.userId)) if (x.label === SESSION && x.id !== id.tokenId && this.auth.revokeToken(id.orgId, x.id, id.userId, now)) ended++;
      this.auth.throttleClear(acct, now); this.auth.throttleRefund(`ip:${source}`.slice(0, 300), now);
      this.fw.recordAuthEvent(id.orgId, 'auth.second_factor.enabled', { userId: id.userId, replaced: !!f.secret, sessionsEnded: ended }); return { active: true as const, recoveryCodes };
    });
    if (!done) { this.fw.recordAuthEvent(id.orgId, 'auth.second_factor.setup_failed', { userId: id.userId }); throw new AifError('INVALID_STATE', 'the code is not right, or the setup is older than 10 minutes; nothing was changed'); }
    return done;
  }
  private clearFactor(orgId: string, userId: string): boolean { const f = this.auth.secondFactor(userId); if (!f?.secret && !f?.pending) return false; this.auth.putSecondFactor(orgId, userId, { lastStep: 0, recovery: [] }, this.now()); return true; }
  removeSecondFactor(id: AdminIdentity): void {
    if (this.o.requireSecondFactor) throw new AifError('INVALID_STATE', 'a second factor is required here; set up a new one to replace it');
    if (!this.clearFactor(id.orgId, id.userId)) throw new AifError('INVALID_STATE', 'no second factor is set up'); this.fw.recordAuthEvent(id.orgId, 'auth.second_factor.removed', { userId: id.userId });
  }
  /** Somebody lost their phone. Another administrator does it; one's own needs one's own code or recovery code (removeSecondFactor). */
  resetSecondFactor(id: AdminIdentity, userId: string): { tokensRevoked: number } {
    this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== id.orgId) throw new AifError('NOT_FOUND', 'user');
    if (userId === id.userId) throw new AifError('INVALID_STATE', 'use the removal of your own second factor');
    if (u.role === 'SUPER_ADMIN' && id.role !== 'SUPER_ADMIN') throw new AifError('FORBIDDEN', 'only a SUPER_ADMIN can reset a SUPER_ADMIN');
    return this.fw.backend.tx(() => {
      if (!this.clearFactor(id.orgId, userId)) throw new AifError('INVALID_STATE', 'no second factor is set up');
      const n = this.auth.revokeUserTokens(id.orgId, userId, id.userId, this.now()); this.fw.recordAuthEvent(id.orgId, 'admin.user.second_factor_reset', { by: id.userId, userId, tokensRevoked: n }); return { tokensRevoked: n };
    });
  }
  /** CLI only: whoever can run it already has the database and the keys. */
  resetSecondFactorCli(orgId: string, userId: string): boolean {
    return this.fw.backend.tx(() => { const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== orgId) throw new AifError('NOT_FOUND', 'user'); const had = this.clearFactor(orgId, userId);
      const n = this.auth.revokeUserTokens(orgId, userId, 'cli', this.now()); this.fw.recordAuthEvent(orgId, 'admin.user.second_factor_reset', { by: 'cli', userId, tokensRevoked: n }); return had; });
  }

  async login(p: { orgId: unknown; userId: unknown; password: unknown; code?: unknown; source: string }): Promise<LoginResult> {
    this.assertCurrent();
    const orgId = typeof p.orgId === 'string' ? p.orgId : '', userId = typeof p.userId === 'string' ? p.userId : '';
    const auditOrg = this.orgForAudit(orgId); const now = this.now(); const t = this.o.throttle;
    const fp = { userId: userId.slice(0, 64), source: p.source };
    // 1. charge the attempt FIRST (atomically, shared by every process): no password work for an exhausted account/source
    const taken = this.auth.throttleTake([{ scope: `acct:${orgId.slice(0, 64)}:${userId.slice(0, 64)}`, max: t.perAccount }, { scope: `ip:${p.source}`.slice(0, 300), max: t.perSource }], t.windowMs, now);
    if (!taken.ok) {
      this.fw.recordAuthEvent(auditOrg, 'auth.login.throttled', { ...fp, scope: taken.scope.startsWith('acct:') ? 'account' : 'source', retryAfterMs: taken.retryAfterMs });
      return { ok: false, code: 'THROTTLED', retryAfterMs: taken.retryAfterMs };
    }
    // 2. same work whether or not the account exists
    const user = ID_RE.test(userId) ? this.fw.registry.users.get(userId) : undefined;
    const cred = user ? this.auth.credential(userId) : undefined;
    const eligible = !!(user && cred && user.orgId === orgId && cred.orgId === orgId && cred.disabledAt === undefined && typeof p.password === 'string');
    let ok = false;
    try {
      if (eligible) ok = await this.hasher.verify(p.password as string, cred!.passwordHash);
      else await this.hasher.burn();
    } catch (e) {
      // BUSY: no password work was done, so the charged attempt is given back (the same for existing and unknown accounts).
      // Any other failure (worker crash, timeout) propagates: the request fails closed (503), never "authenticated".
      if ((e as AifError).code === 'BUSY') {
        this.auth.throttleRefund(`acct:${orgId.slice(0, 64)}:${userId.slice(0, 64)}`, now); this.auth.throttleRefund(`ip:${p.source}`.slice(0, 300), now);
        return { ok: false, code: 'BUSY', retryAfterMs: 1000 };
      }
      throw e;
    }
    if (!ok) {
      this.fw.recordAuthEvent(auditOrg, 'auth.login.failed', { ...fp, reason: !user || user.orgId !== orgId ? 'unknown_account' : !cred ? 'no_password' : cred.disabledAt !== undefined ? 'disabled' : 'wrong_password' });
      return { ok: false, code: 'INVALID_CREDENTIALS' };
    }
    const rehash = this.hasher.needsRehash(cred!.passwordHash) ? await this.hasher.hash(p.password as string).catch(() => undefined) : undefined;
    // 3. ONE unit: the credential is re-read (a disable or password change that raced with the hash check wins), counters reset, session issued, audited
    return this.fw.backend.tx(() => {
      const c2 = this.auth.credential(userId); const u2 = this.fw.registry.users.get(userId);
      if (!c2 || c2.disabledAt !== undefined || c2.passwordHash !== cred!.passwordHash || !u2 || u2.orgId !== orgId) {
        this.fw.recordAuthEvent(auditOrg, 'auth.login.failed', { ...fp, reason: 'credential_changed' });
        return { ok: false as const, code: 'INVALID_CREDENTIALS' as const };
      }
      // the same answer as for a wrong password, on purpose: the caller must not learn that the password was right. The audit log does say it.
      const second = this.useCode(orgId, userId, p.code);
      if (second === 'missing' || second === 'wrong') { this.fw.recordAuthEvent(auditOrg, 'auth.login.failed', { ...fp, reason: 'second_factor_' + second, note: 'the password was correct' }); return { ok: false as const, code: 'INVALID_CREDENTIALS' as const }; }
      this.auth.throttleClear(`acct:${orgId}:${userId}`, now); this.auth.throttleRefund(`ip:${p.source}`.slice(0, 300), now);
      if (rehash) this.auth.setPassword(orgId, userId, rehash, now);
      const m = this.mint(orgId, userId, SESSION, this.o.sessionTtlMs);
      this.fw.recordAuthEvent(orgId, 'auth.login.succeeded', { ...fp, tokenId: m.tokenId, expiresAt: m.expiresAt, rehashed: !!rehash, secondFactor: second });
      return { ok: true as const, ...m, idleTimeoutMs: this.o.idleTimeoutMs, userId, orgId, role: u2.role };
    });
  }

  /** Bearer token -> identity, or null for ANY failure (malformed, unknown, wrong secret, revoked, expired, idle, user gone, disabled). */
  authenticate(bearer: unknown): AdminIdentity | null {
    this.assertCurrent();                                                  // UNAVAILABLE (503) instead of an answer from a stale copy
    const m = typeof bearer === 'string' ? TOKEN_RE.exec(bearer) : null; if (!m) return null;
    const now = this.now();
    let t = this.auth.activeToken(m[1], now);
    if (t && t.label === SESSION) t = this.auth.activeToken(m[1], now, this.o.idleTimeoutMs);
    if (!t || !safeEqual(t.tokenHash, this.hashSecret(m[2]))) return null;
    const u = this.fw.registry.users.get(t.userId);
    if (!u || u.orgId !== t.orgId || !this.fw.registry.orgs.has(t.orgId)) return null;
    if (this.auth.credential(t.userId)?.disabledAt !== undefined) return null;
    this.auth.touchToken(t.id, now, this.o.touchIntervalMs);            // a write at most once per interval; failure throws -> request fails closed
    return { userId: u.id, orgId: u.orgId, role: u.role, tokenId: t.id, tokenKind: t.label === SESSION ? 'session' : 'api', expiresAt: t.expiresAt };
  }
  permissions(id: AdminIdentity): Permission[] { return [...(PERMISSIONS[id.role] ?? [])].sort(); }

  logout(id: AdminIdentity): void {
    this.fw.backend.tx(() => { this.auth.revokeToken(id.orgId, id.tokenId, id.userId, this.now()); this.fw.recordAuthEvent(id.orgId, 'auth.logout', { userId: id.userId, tokenId: id.tokenId }); });
  }
  private static view(t: AdminTokenRecord) {
    return { id: t.id, userId: t.userId, kind: t.label === SESSION ? 'session' : 'api', label: t.label.startsWith(API) ? t.label.slice(API.length) : '', createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt, revokedAt: t.revokedAt, revokedBy: t.revokedBy };
  }
  listOwnTokens(id: AdminIdentity) { return this.auth.listTokens(id.orgId, id.userId).map(AdminAuth.view); }
  listUserTokens(id: AdminIdentity, userId: string) {
    this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== id.orgId) throw new AifError('NOT_FOUND', 'user');
    return this.auth.listTokens(id.orgId, userId).map(AdminAuth.view);
  }
  /** Own tokens: any authenticated administrator. Somebody else's: org:manage. Another org's: NOT_FOUND. */
  revokeToken(id: AdminIdentity, tokenId: string): void {
    const t = this.auth.getToken(id.orgId, tokenId); if (!t) throw new AifError('NOT_FOUND', 'token');
    if (t.userId !== id.userId) this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    this.fw.backend.tx(() => {
      if (!this.auth.revokeToken(id.orgId, tokenId, id.userId, this.now())) throw new AifError('INVALID_STATE', 'token already revoked');
      this.fw.recordAuthEvent(id.orgId, 'auth.token.revoked', { by: id.userId, tokenId, owner: t.userId });
    });
  }

  /** Change one's own password: the current password is required (and throttled like a login); every token of the user is revoked. */
  async changePassword(id: AdminIdentity, current: unknown, next: unknown, source: string, code?: unknown): Promise<void> {
    const problem = passwordProblem(next, id.userId); if (problem) throw new AifError('INVALID', problem);
    const t = this.o.throttle;
    const taken = this.auth.throttleTake([{ scope: `acct:${id.orgId}:${id.userId}`, max: t.perAccount }, { scope: `ip:${source}`.slice(0, 300), max: t.perSource }], t.windowMs, this.now());
    if (!taken.ok) throw Object.assign(new AifError('THROTTLED', 'too many attempts'), { retryAfterMs: taken.retryAfterMs });
    const cred = this.auth.credential(id.userId);
    const ok = cred && cred.disabledAt === undefined && typeof current === 'string' ? await this.hasher.verify(current, cred.passwordHash) : (await this.hasher.burn(), false);
    const second = ok ? this.useCode(id.orgId, id.userId, code) : 'none';
    if (!ok || second === 'missing' || second === 'wrong') { this.fw.recordAuthEvent(id.orgId, 'auth.password.change_failed', { userId: id.userId, reason: ok ? 'second_factor_' + second : 'wrong_password' }); throw new AifError('INVALID_CREDENTIALS', 'current password or code is incorrect'); }
    const h = await this.hasher.hash(next as string);
    this.fw.backend.tx(() => {
      const c2 = this.auth.credential(id.userId);
      if (!c2 || c2.passwordHash !== cred!.passwordHash || c2.disabledAt !== undefined) throw new AifError('CONFLICT', 'credential changed concurrently');
      this.auth.setPassword(id.orgId, id.userId, h, this.now());
      this.auth.throttleClear(`acct:${id.orgId}:${id.userId}`, this.now());
      const n = this.auth.revokeUserTokens(id.orgId, id.userId, id.userId, this.now());
      this.fw.recordAuthEvent(id.orgId, 'auth.password.changed', { userId: id.userId, tokensRevoked: n });
    });
  }

  /**
   * Step-up check for an APPROVAL (finding C11) or another action that widens authority (finding SU-1): the bearer token alone is not enough, the caller must also present the
   * password of the same account now. Charged to the same throttle scopes as a login, so it is not a second guessing channel.
   * Returns a condition the engine evaluates INSIDE the deciding transaction: a disable, a password change or a revocation of
   * the token that raced with the password check wins. Nothing reusable is issued. An account with a second factor also needs a
   * code; it is used up here, whatever is decided afterwards.
   */
  async stepUp(id: AdminIdentity, password: unknown, source: string, ctx: { event: string; data: Record<string, string> }, code?: unknown, settingUp = false): Promise<() => void> {
    this.assertCurrent();
    const refused = (code: string, reason: string) => this.fw.recordAuthEvent(id.orgId, ctx.event, { ...ctx.data, by: id.userId, code, reason, tokenId: id.tokenId, source });
    if (typeof password !== 'string' || password === '') { refused('STEP_UP_REQUIRED', 'no_password_sent'); throw new AifError('STEP_UP_REQUIRED', 'this action requires the password of the signed-in account'); }
    const factor = this.auth.secondFactor(id.userId)?.secret;
    if (factor && !cleanCode(code)) { refused('STEP_UP_REQUIRED', 'no_code_sent'); throw new AifError('STEP_UP_REQUIRED', 'this action also requires a current code of your authenticator app'); }
    if (!factor && this.o.requireSecondFactor && !settingUp) { refused('SECOND_FACTOR_NOT_SET_UP', 'no_second_factor'); throw new AifError('SECOND_FACTOR_NOT_SET_UP', 'this AIF requires a second factor; set one up for your account first'); }
    const t = this.o.throttle, acct = `acct:${id.orgId}:${id.userId}`, ip = `ip:${source}`.slice(0, 300);
    const taken = this.auth.throttleTake([{ scope: acct, max: t.perAccount }, { scope: ip, max: t.perSource }], t.windowMs, this.now());
    if (!taken.ok) { refused('THROTTLED', 'too_many_attempts'); throw Object.assign(new AifError('THROTTLED', 'too many attempts'), { retryAfterMs: taken.retryAfterMs }); }
    const cred = this.auth.credential(id.userId);
    let ok = false;
    try {
      if (cred && cred.orgId === id.orgId && cred.disabledAt === undefined) ok = await this.hasher.verify(password, cred.passwordHash);
      else await this.hasher.burn();
    } catch (e) {
      if ((e as AifError).code === 'BUSY') { this.auth.throttleRefund(acct, this.now()); this.auth.throttleRefund(ip, this.now()); }   // no password work was done
      throw e;                                                             // anything else fails closed
    }
    if (!ok) { refused('STEP_UP_FAILED', 'wrong_password'); throw new AifError('STEP_UP_FAILED', factor ? 'the password or the code is incorrect; a code works only once, wait for the next one' : 'the password is incorrect; nothing was decided'); }
    const second = this.useCode(id.orgId, id.userId, code);
    if (second === 'missing' || second === 'wrong') { refused('STEP_UP_FAILED', 'second_factor_' + second); throw new AifError('STEP_UP_FAILED', 'the password or the code is incorrect; a code works only once, wait for the next one'); }
    // the password was right: the attempt is given back whatever the engine decides next (an expired approval is not a guess)
    this.auth.throttleClear(acct, this.now()); this.auth.throttleRefund(ip, this.now());
    return () => {
      const c2 = this.auth.credential(id.userId);
      if (!c2 || c2.disabledAt !== undefined || c2.passwordHash !== cred!.passwordHash || !this.auth.activeToken(id.tokenId, this.now()) || this.auth.secondFactor(id.userId)?.secret !== factor)
        throw new AifError('STEP_UP_FAILED', 'the account or its session changed during the check; nothing was decided');
    };
  }

  /* ---------------- user administration (engine permission org:manage) ---------------- */
  async createUser(id: AdminIdentity, p: { userId: string; role: Role; password: string }, confirmed?: () => void): Promise<{ userId: string; role: Role }> {
    this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    if (!ID_RE.test(p.userId)) throw new AifError('INVALID', 'invalid user id');
    if (!ROLES.includes(p.role)) throw new AifError('INVALID', 'invalid role');
    if (p.role === 'SUPER_ADMIN' && id.role !== 'SUPER_ADMIN') throw new AifError('FORBIDDEN', 'only a SUPER_ADMIN can create a SUPER_ADMIN');
    const problem = passwordProblem(p.password, p.userId); if (problem) throw new AifError('INVALID', problem);
    const h = await this.hasher.hash(p.password);
    return this.fw.backend.tx(() => {
      confirmed?.();                                                     // the caller's own account may have changed while hashing
      this.fw.registry.addUser(id.orgId, p.userId, p.role);
      this.auth.setPassword(id.orgId, p.userId, h, this.now());
      this.fw.recordAuthEvent(id.orgId, 'admin.user.created', { by: id.userId, userId: p.userId, role: p.role });
      return { userId: p.userId, role: p.role };
    });
  }
  async resetPassword(id: AdminIdentity, userId: string, password: string, confirmed?: () => void): Promise<void> {
    this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== id.orgId) throw new AifError('NOT_FOUND', 'user');
    if (u.role === 'SUPER_ADMIN' && id.role !== 'SUPER_ADMIN') throw new AifError('FORBIDDEN', 'only a SUPER_ADMIN can reset a SUPER_ADMIN');
    const problem = passwordProblem(password, userId); if (problem) throw new AifError('INVALID', problem);
    const h = await this.hasher.hash(password);
    this.fw.backend.tx(() => {
      confirmed?.();
      this.auth.setPassword(id.orgId, userId, h, this.now());
      const n = this.auth.revokeUserTokens(id.orgId, userId, id.userId, this.now());
      this.fw.recordAuthEvent(id.orgId, 'admin.user.password_reset', { by: id.userId, userId, tokensRevoked: n });
    });
  }
  /** Permanent: the credential is disabled and every token of the user is revoked, in one unit. */
  disableUser(id: AdminIdentity, userId: string): { tokensRevoked: number } {
    this.fw.authorizeAdmin(id.userId, id.orgId, 'org:manage');
    const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== id.orgId) throw new AifError('NOT_FOUND', 'user');
    if (userId === id.userId) throw new AifError('INVALID_STATE', 'you cannot disable your own account');
    if (u.role === 'SUPER_ADMIN' && id.role !== 'SUPER_ADMIN') throw new AifError('FORBIDDEN', 'only a SUPER_ADMIN can disable a SUPER_ADMIN');
    return this.fw.backend.tx(() => {
      const had = this.auth.credential(userId);
      if (had?.disabledAt !== undefined) throw new AifError('INVALID_STATE', 'already disabled');
      if (had) this.auth.disableCredential(id.orgId, userId, id.userId, this.now());
      else { this.auth.setPassword(id.orgId, userId, DISABLED_PLACEHOLDER, this.now()); this.auth.disableCredential(id.orgId, userId, id.userId, this.now()); }
      const n = this.auth.revokeUserTokens(id.orgId, userId, id.userId, this.now());
      this.fw.recordAuthEvent(id.orgId, 'admin.user.disabled', { by: id.userId, userId, tokensRevoked: n });
      return { tokensRevoked: n };
    });
  }

  /* ---------------- provisioning (CLI only: there is no HTTP route for these) ---------------- */
  /** First organization and its first SUPER_ADMIN. Refuses if the organization exists. */
  async bootstrap(p: { orgId: string; orgName: string; userId: string; password: string }): Promise<void> {
    if (!ID_RE.test(p.orgId) || !ID_RE.test(p.userId)) throw new AifError('INVALID', 'invalid org or user id');
    const problem = passwordProblem(p.password, p.userId); if (problem) throw new AifError('INVALID', problem);
    if (this.fw.registry.orgs.has(p.orgId)) throw new AifError('CONFLICT', 'organization exists');
    const h = await this.hasher.hash(p.password);
    this.fw.backend.tx(() => {
      this.fw.registry.createOrg(p.orgId, p.orgName);
      this.fw.registry.addUser(p.orgId, p.userId, 'SUPER_ADMIN');
      this.auth.setPassword(p.orgId, p.userId, h, this.now());
      this.fw.recordAuthEvent(p.orgId, 'admin.bootstrap', { userId: p.userId, role: 'SUPER_ADMIN', via: 'cli' });
    });
  }
  async addUserCli(p: { orgId: string; userId: string; role: Role; password: string }): Promise<void> {
    if (!ID_RE.test(p.userId) || !ROLES.includes(p.role)) throw new AifError('INVALID', 'invalid user id or role');
    const problem = passwordProblem(p.password, p.userId); if (problem) throw new AifError('INVALID', problem);
    const h = await this.hasher.hash(p.password);
    this.fw.backend.tx(() => {
      this.fw.registry.addUser(p.orgId, p.userId, p.role); this.auth.setPassword(p.orgId, p.userId, h, this.now());
      this.fw.recordAuthEvent(p.orgId, 'admin.user.created', { by: 'cli', userId: p.userId, role: p.role });
    });
  }
  async setPasswordCli(orgId: string, userId: string, password: string): Promise<number> {
    const problem = passwordProblem(password, userId); if (problem) throw new AifError('INVALID', problem);
    const h = await this.hasher.hash(password);
    return this.fw.backend.tx(() => {
      this.auth.setPassword(orgId, userId, h, this.now()); const n = this.auth.revokeUserTokens(orgId, userId, 'cli', this.now());
      this.fw.recordAuthEvent(orgId, 'admin.user.password_reset', { by: 'cli', userId, tokensRevoked: n }); return n;
    });
  }
  /** A long-lived API token for automation (no idle timeout). Printed once by the CLI. */
  issueApiToken(orgId: string, userId: string, label: string, ttlMs: number): { token: string; tokenId: string; expiresAt: number } {
    if (!(ttlMs > 0) || ttlMs > this.o.apiTokenMaxTtlMs) throw new AifError('INVALID', `ttl must be between 1 ms and ${this.o.apiTokenMaxTtlMs} ms`);
    if (typeof label !== 'string' || label.length > 100) throw new AifError('INVALID', 'label');
    const u = this.fw.registry.users.get(userId); if (!u || u.orgId !== orgId) throw new AifError('NOT_FOUND', 'user');
    if (this.auth.credential(userId)?.disabledAt !== undefined) throw new AifError('INVALID_STATE', 'user is disabled');
    return this.fw.backend.tx(() => {
      const m = this.mint(orgId, userId, API + label, ttlMs);
      this.fw.recordAuthEvent(orgId, 'auth.token.issued', { by: 'cli', userId, tokenId: m.tokenId, expiresAt: m.expiresAt, kind: 'api' }); return m;
    });
  }
  revokeAllCli(orgId: string, userId: string): number {
    return this.fw.backend.tx(() => { const n = this.auth.revokeUserTokens(orgId, userId, 'cli', this.now()); this.fw.recordAuthEvent(orgId, 'auth.token.revoked', { by: 'cli', userId, all: true, n }); return n; });
  }
}
/** Recorded (already disabled) for a user who never had a password, so that disabling is permanent for them too. It is never verified: disabled credentials are refused before any password check. */
const DISABLED_PLACEHOLDER = '$argon2id$v=19$m=19456,t=2,p=1$ZGlzYWJsZWQtdXNlcg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
