/**
 * Session 3 (criterion 4, criterion 15): purpose-separated signing keys with identifiers, versions, controlled rotation,
 * revocation, expiry, overlap windows and crash-safe recovery.
 *
 * Purposes (never interchangeable): 'token' (execution authorization), 'audit' (audit-chain entry signatures),
 * 'checkpoint' (audit checkpoints), 'approval' (human decisions). Each signature binds a domain string, the purpose, the algorithm and the key id, so
 * a MAC made for one purpose can never verify for another, and the algorithm is fixed by the key entry, never by the input.
 *
 * Custody: the keyring lives in its own directory (keyring.json, mode 0600, plus an append-only, hash-chained
 * keyring-events.log holding key ids and fingerprints, never material). It is meant to be administered by an operator
 * with filesystem access, not through the AIF admin API. ON ONE HOST THIS IS NOT A SEPARATE TRUST BOUNDARY: whoever
 * controls the host controls the keys. It is not an HSM or KMS and must not be described as enterprise key management.
 *
 * Legacy mode: Keyring.legacy(rootKey) reproduces the pre-Session-3 single-key formats exactly, so existing chains,
 * tokens and checkpoints keep verifying. A file keyring can include the legacy key (purpose-less, verify-only) so that
 * history signed before the migration remains verifiable after it.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, writeSync, appendFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { AifError } from './types.ts';
import { canonical } from './crypto.ts';
import { modeTooOpen } from './platform.ts';

export type KeyPurpose = 'token' | 'audit' | 'checkpoint' | 'approval';
export const PURPOSES: readonly KeyPurpose[] = ['token', 'audit', 'checkpoint', 'approval'];
/** Keyrings made before this purpose existed stay valid; addPurpose() adds the missing key. */
const OPTIONAL: readonly KeyPurpose[] = ['approval'];
export type KeyStatus = 'pending' | 'active' | 'retired' | 'revoked';
export const ALG = 'HS256';
const DOMAIN: Record<KeyPurpose, string> = { token: 'aif-token|v2', audit: 'aif-audit|v2', checkpoint: 'aif-audit-checkpoint|v2', approval: 'aif-approval|v2' };

export interface KeyEntry {
  kid: string; purpose: KeyPurpose; alg: typeof ALG; ver: number; created: number;
  status: KeyStatus;
  /** the key may sign only while now < signUntil (active keys: expiry; retired keys: their retirement time) */
  signUntil: number;
  /** token purpose only: after retirement, tokens still verify until this time (the overlap window) */
  verifyUntil?: number;
  revokedAt?: number; reason?: string;
  material: string;   // base64url, >= 32 bytes
}
interface KeyringFile { format: 'aif-keyring'; version: 1; legacy?: string; keys: KeyEntry[]; journal?: { op: 'rotate'; purpose: KeyPurpose; newKid: string; startedAt: number } }

export interface KeyringOptions { now?: () => number; activeLifetimeMs?: number; tokenOverlapMs?: number; skewMs?: number }
export type VerifyResult = { ok: true; kid: string; legacy?: boolean; revokedKey?: boolean } | { ok: false; reason: string };

export const fingerprint = (material: string): string => createHash('sha256').update('aif-key-fingerprint|' + material).digest('hex').slice(0, 32);
const mac = (material: string, data: string, enc: 'hex' | 'base64url' = 'hex'): string => createHmac('sha256', Buffer.from(material, 'base64url')).update(data).digest(enc);
const eq = (a: string, b: string): boolean => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
const KID = /^[a-z]+-v[0-9]+-[0-9a-f]{8}$/;

function inconsistent(detail: string): never { throw new AifError('CONFIG', `KEYRING_INCONSISTENT: ${detail}`); }

/** Structural check of a keyring: fails closed on anything ambiguous. */
export function checkKeyring(f: KeyringFile, _now: number): void {
  if (f?.format !== 'aif-keyring' || f.version !== 1 || !Array.isArray(f.keys)) inconsistent('not an aif-keyring v1 file');
  const kids = new Set<string>();
  for (const k of f.keys) {
    if (!KID.test(k.kid) || kids.has(k.kid)) inconsistent(`bad or duplicate key id ${String(k.kid)}`);
    kids.add(k.kid);
    if (!PURPOSES.includes(k.purpose)) inconsistent(`unknown purpose for ${k.kid}`);
    if (!k.kid.startsWith(k.purpose + '-')) inconsistent(`key id ${k.kid} does not name its purpose`);
    if (k.alg !== ALG) inconsistent(`unsupported algorithm for ${k.kid}`);
    if (!['pending', 'active', 'retired', 'revoked'].includes(k.status)) inconsistent(`unknown status for ${k.kid}`);
    if (typeof k.material !== 'string' || Buffer.from(k.material, 'base64url').length < 32) inconsistent(`key material for ${k.kid} is shorter than 32 bytes`);
  }
  for (const p of PURPOSES) {
    const act = f.keys.filter((k) => k.purpose === p && k.status === 'active');
    if (OPTIONAL.includes(p) && !f.keys.some((k) => k.purpose === p)) continue;
    if (act.length !== 1) inconsistent(`purpose ${p} has ${act.length} active keys (exactly 1 required)`);
  }
}

/** Atomic, durable replace: write tmp, fsync, rename, fsync the directory. A crash leaves either the old or the new file. */
function writeAtomic(path: string, data: string): void {
  const tmp = path + '.tmp-' + randomBytes(4).toString('hex');
  const fd = openSync(tmp, 'w', 0o600); try { writeSync(fd, data); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path);
  try { const d = openSync(join(path, '..'), 'r'); try { fsyncSync(d); } finally { closeSync(d); } } catch { /* directory fsync unsupported */ }
}

export class Keyring {
  private f: KeyringFile;
  private dir?: string;
  private mtime = 0; private checkedAt = 0;
  readonly now: () => number;
  readonly activeLifetimeMs: number; readonly tokenOverlapMs: number; readonly skewMs: number;
  /** what load-time recovery did (e.g. a rotation interrupted by a crash was rolled back) */
  recovery: string[] = [];

  private constructor(f: KeyringFile, o: KeyringOptions, dir?: string) {
    this.f = f; this.dir = dir; this.now = o.now ?? Date.now;
    this.activeLifetimeMs = o.activeLifetimeMs ?? 90 * 86_400_000; this.tokenOverlapMs = o.tokenOverlapMs ?? 5 * 60_000; this.skewMs = o.skewMs ?? 5_000;
  }

  /** Single-key compatibility mode: exactly the pre-Session-3 formats. Rotation is impossible in this mode. */
  static legacy(rootKey: Buffer | string, o: KeyringOptions = {}): Keyring {
    const kr = new Keyring({ format: 'aif-keyring', version: 1, legacy: Buffer.from(rootKey).toString('base64url'), keys: [] }, o);
    kr.isLegacy = true; return kr;
  }
  private isLegacy = false;
  get legacyOnly(): boolean { return this.isLegacy; }

  /** Creates a new keyring directory with one active key per purpose. Refuses to overwrite an existing keyring. */
  static init(dir: string, o: KeyringOptions & { includeLegacyKey?: Buffer | string } = {}): Keyring {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const path = join(dir, 'keyring.json');
    if (existsSync(path)) throw new AifError('CONFLICT', 'a keyring already exists here; refusing to replace it (that would destroy historical verification)');
    const now = (o.now ?? Date.now)();
    const kr = new Keyring({ format: 'aif-keyring', version: 1, keys: [], legacy: o.includeLegacyKey ? Buffer.from(o.includeLegacyKey).toString('base64url') : undefined }, o, dir);
    for (const p of PURPOSES) kr.f.keys.push(kr.newKey(p, 1, now, 'active'));
    checkKeyring(kr.f, now);
    kr.persist();
    for (const k of kr.f.keys) kr.event({ op: 'created', kid: k.kid, purpose: k.purpose, fp: fingerprint(k.material) });
    if (kr.f.legacy) kr.event({ op: 'legacy-included', fp: fingerprint(kr.f.legacy) });
    return kr;
  }

  /** Loads a keyring directory. Rolls back an interrupted rotation, verifies the event log and every fingerprint, fails closed otherwise. */
  static load(dir: string, o: KeyringOptions = {}): Keyring {
    const kr = new Keyring(Keyring.readFile(dir), o, dir);
    kr.recover(); kr.checkAgainstEvents(); return kr;
  }
  private static readFile(dir: string): KeyringFile {
    const path = join(dir, 'keyring.json');
    if (!existsSync(path)) throw new AifError('CONFIG', `KEYRING_MISSING: no keyring.json in ${dir}`);
    const st = statSync(path);
    if (modeTooOpen(st.mode, 0o077)) throw new AifError('CONFIG', 'KEYRING_PERMISSIONS: keyring.json must not be readable by group or others (chmod 600)');
    try { return JSON.parse(readFileSync(path, 'utf8')); } catch { return inconsistent('keyring.json is not valid JSON'); }
  }
  private recover(): void {
    const now = this.now();
    if (this.f.journal) {
      const j = this.f.journal;
      // A pending key has never signed anything, so dropping it cannot break any historical verification. Roll back.
      this.f.keys = this.f.keys.filter((k) => !(k.kid === j.newKid && k.status === 'pending'));
      delete this.f.journal;
      this.recovery.push(`rolled back interrupted rotation of ${j.purpose} (pending key ${j.newKid} discarded)`);
      checkKeyring(this.f, now); this.persist();
      this.event({ op: 'rotation-rolled-back', kid: j.newKid, purpose: j.purpose });
    }
    if (this.f.keys.some((k) => k.status === 'pending')) inconsistent('a pending key exists without a rotation journal');
    checkKeyring(this.f, now);
  }
  /** Every key must have been recorded in the hash-chained event log with the same fingerprint: no silent replacement. */
  private checkAgainstEvents(): void {
    if (!this.dir) return;
    const evs = this.readEvents();
    const created = new Map<string, string>();
    for (const e of evs) if (e.op === 'created') created.set(e.kid, e.fp);
    for (const k of this.f.keys) {
      const fp = created.get(k.kid);
      if (!fp) inconsistent(`key ${k.kid} has no creation record in keyring-events.log`);
      if (fp !== fingerprint(k.material)) inconsistent(`key material of ${k.kid} differs from its recorded fingerprint (silent replacement)`);
    }
    if (this.f.legacy) { const l = evs.find((e) => e.op === 'legacy-included'); if (!l || l.fp !== fingerprint(this.f.legacy)) inconsistent('legacy key differs from its recorded fingerprint'); }
  }
  readEvents(): Array<Record<string, any>> {
    if (!this.dir) return [];
    const p = join(this.dir, 'keyring-events.log');
    if (!existsSync(p)) return [];
    let prev = 'GENESIS'; const out: Array<Record<string, any>> = [];
    for (const [i, line] of readFileSync(p, 'utf8').split('\n').filter(Boolean).entries()) {
      let e: Record<string, any>; try { e = JSON.parse(line); } catch { inconsistent(`keyring-events.log line ${i + 1} is not JSON`); }
      const { h, ...body } = e;
      if (body.prev !== prev || createHash('sha256').update(canonical(body)).digest('hex') !== h) inconsistent(`keyring-events.log broken at line ${i + 1}`);
      prev = h; out.push(e);
    }
    return out;
  }
  private event(e: Record<string, unknown>): void {
    if (!this.dir) return;
    const evs = this.readEvents(); const prev = evs.length ? evs[evs.length - 1].h : 'GENESIS';
    const body = { ...e, at: this.now(), prev };
    const line = JSON.stringify({ ...body, h: createHash('sha256').update(canonical(body)).digest('hex') });
    const p = join(this.dir, 'keyring-events.log');
    appendFileSync(p, line + '\n', { mode: 0o600 }); try { chmodSync(p, 0o600); } catch { /* best effort */ }
  }
  private persist(): void {
    if (!this.dir) return;
    writeAtomic(join(this.dir, 'keyring.json'), JSON.stringify(this.f, null, 1));
    this.mtime = statSync(join(this.dir, 'keyring.json')).mtimeMs;
  }
  private newKey(purpose: KeyPurpose, ver: number, now: number, status: KeyStatus): KeyEntry {
    return { kid: `${purpose}-v${ver}-${randomBytes(4).toString('hex')}`, purpose, alg: ALG, ver, created: now, status, signUntil: now + this.activeLifetimeMs, material: randomBytes(32).toString('base64url') };
  }
  /** Other processes rotate the shared keyring: re-read it when the file changed (checked at most once a second). */
  refresh(force = false): void {
    if (!this.dir) return;
    const now = Date.now(); if (!force && now - this.checkedAt < 1000) return; this.checkedAt = now;
    const m = statSync(join(this.dir, 'keyring.json')).mtimeMs;
    if (!force && m === this.mtime) return;
    const f = Keyring.readFile(this.dir); checkKeyring(f, this.now());
    if (f.journal) return;    // a rotation is in flight in another process: keep the previous, consistent view
    const prevKids = new Set(this.f.keys.map((k) => k.kid));
    for (const k of this.f.keys) { const n = f.keys.find((x) => x.kid === k.kid); if (!n) inconsistent(`key ${k.kid} disappeared from the keyring (keys are never deleted)`); if (n.material !== k.material) inconsistent(`key material of ${k.kid} changed`); }
    this.f = f; this.mtime = m;
    if ([...f.keys].some((k) => !prevKids.has(k.kid))) this.checkAgainstEvents();
  }

  /* ------------------------------------------------------------ operations (operator CLI, filesystem custody) */
  has(purpose: KeyPurpose): boolean { this.refresh(); return this.f.keys.some((k) => k.purpose === purpose); }
  /** Adds the first key of a purpose to a keyring that was made before that purpose existed. */
  addPurpose(purpose: KeyPurpose): KeyEntry {
    this.mustBeFile(); this.refresh(true); if (!OPTIONAL.includes(purpose)) throw new AifError('VALIDATION', 'this purpose cannot be added');
    if (this.f.keys.some((k) => k.purpose === purpose)) throw new AifError('CONFLICT', `the keyring already has a ${purpose} key`);
    const k = this.newKey(purpose, 1, this.now(), 'active'); this.event({ op: 'created', kid: k.kid, purpose, fp: fingerprint(k.material) });
    this.f.keys.push(k); checkKeyring(this.f, this.now()); this.persist(); return { ...k, material: '[REDACTED]' };
  }
  /**
   * Two-phase rotation. Phase 1 durably records a journal and the new key as 'pending'; phase 2 atomically activates it and
   * retires the old key (it stops signing now; token keys keep verifying for the overlap window; audit and checkpoint keys
   * keep verifying their history forever). A crash between the phases is rolled back by load(). `fault` is a test hook.
   */
  rotate(purpose: KeyPurpose, o: { fault?: 'after-pending' | 'before-pending' } = {}): KeyEntry {
    this.mustBeFile(); if (!PURPOSES.includes(purpose)) throw new AifError('VALIDATION', 'unknown key purpose');
    const now = this.now();
    const old = this.active(purpose);
    const nk = this.newKey(purpose, Math.max(...this.f.keys.filter((k) => k.purpose === purpose).map((k) => k.ver)) + 1, now, 'pending');
    if (o.fault === 'before-pending') throw new AifError('INTERNAL', 'simulated failure before the rotation was recorded');
    this.event({ op: 'created', kid: nk.kid, purpose, fp: fingerprint(nk.material) });
    this.f.keys.push(nk); this.f.journal = { op: 'rotate', purpose, newKid: nk.kid, startedAt: now };
    this.persist();
    if (o.fault === 'after-pending') throw new AifError('INTERNAL', 'simulated crash after phase 1 of the rotation');
    old.status = 'retired'; old.signUntil = now; if (purpose === 'token') old.verifyUntil = now + this.tokenOverlapMs;
    nk.status = 'active'; delete this.f.journal;
    checkKeyring(this.f, now); this.persist();
    this.event({ op: 'rotated', purpose, from: old.kid, to: nk.kid });
    return { ...nk, material: '[REDACTED]' };
  }
  /**
   * Revocation. A revoked token key verifies nothing. A revoked audit/checkpoint key still verifies what it signed BEFORE
   * revokedAt (reported as signed by a revoked key) and nothing after. The active key cannot be revoked without rotating
   * first: use compromise() for that.
   */
  revoke(kid: string, reason: string): void {
    this.mustBeFile();
    const k = this.f.keys.find((x) => x.kid === kid); if (!k) throw new AifError('NOT_FOUND', 'unknown key id');
    if (k.status === 'active') throw new AifError('CONFLICT', 'the active key cannot be revoked; rotate first or use compromise()');
    if (!reason || reason.length < 3) throw new AifError('VALIDATION', 'a revocation reason is required');
    const now = this.now();
    k.status = 'revoked'; k.revokedAt = Math.min(now, k.revokedAt ?? now); k.reason = reason; k.signUntil = Math.min(k.signUntil, now);
    this.persist(); this.event({ op: 'revoked', kid, reason });
  }
  /** Compromised-key response: rotate immediately with no overlap, then revoke the old key with an explicit compromise time. */
  compromise(purpose: KeyPurpose, reason: string, compromisedSince?: number): { revoked: string; active: string } {
    const old = this.active(purpose).kid;
    const nk = this.rotate(purpose);
    const k = this.f.keys.find((x) => x.kid === old)!;
    if (purpose === 'token') k.verifyUntil = this.now();
    if (compromisedSince !== undefined) k.revokedAt = compromisedSince;
    this.revoke(old, `compromised: ${reason}`);
    return { revoked: old, active: nk.kid };
  }
  /** Operator repair of an inconsistent file (e.g. two active keys after a bad manual edit): keep exactly one active key. */
  static repair(dir: string, purpose: KeyPurpose, keepActiveKid: string, o: KeyringOptions = {}): string[] {
    const kr = new Keyring(Keyring.readFile(dir), o, dir); const now = kr.now(); const done: string[] = [];
    if (kr.f.journal) { kr.recover(); done.push(...kr.recovery); }
    const keep = kr.f.keys.find((k) => k.kid === keepActiveKid && k.purpose === purpose);
    if (!keep || keep.status === 'revoked') throw new AifError('VALIDATION', 'keepActiveKid must be an existing, unrevoked key of that purpose');
    for (const k of kr.f.keys) if (k.purpose === purpose && k.status === 'active' && k.kid !== keepActiveKid) { k.status = 'retired'; k.signUntil = now; if (purpose === 'token') k.verifyUntil = now; done.push(`retired ${k.kid}`); }
    keep.status = 'active'; if (keep.signUntil <= now) keep.signUntil = now + kr.activeLifetimeMs;
    checkKeyring(kr.f, now); kr.persist(); kr.event({ op: 'repaired', purpose, keep: keepActiveKid, done });
    return done;
  }
  private mustBeFile(): void { if (!this.dir) throw new AifError('CONFIG', 'this keyring is not file-backed (legacy single-key mode cannot rotate)'); }

  /* ------------------------------------------------------------ signing and verification */
  active(purpose: KeyPurpose): KeyEntry {
    const k = this.f.keys.find((x) => x.purpose === purpose && x.status === 'active');
    if (!k) inconsistent(`no active ${purpose} key`); return k;
  }
  /** Throws KEY_EXPIRED when the purpose's active key can no longer sign (no-op in legacy mode). */
  assertCanSign(purpose: KeyPurpose): void { if (!this.legacyOnly) this.signingKey(purpose); }
  private signingKey(purpose: KeyPurpose): KeyEntry {
    this.refresh(); const k = this.active(purpose);
    if (this.now() >= k.signUntil) throw new AifError('CONFIG', `KEY_EXPIRED: the active ${purpose} key ${k.kid} has passed its lifetime; rotate it`);
    return k;
  }
  /** Public description without material (safe to log or audit). */
  describe(): Array<Omit<KeyEntry, 'material'> & { fp: string }> {
    return this.f.keys.map(({ material, ...k }) => ({ ...k, fp: fingerprint(material) }));
  }

  // tokens: v2.<kid>.<payload>.<mac>; v1 (legacy) tokens: <payload>.<mac>
  signToken(payload: object): string {
    const body = Buffer.from(canonical(payload)).toString('base64url');
    if (this.legacyOnly) return `${body}.${createHmac('sha256', Buffer.from(this.f.legacy!, 'base64url')).update(body).digest('base64url')}`;
    const k = this.signingKey('token');
    return `v2.${k.kid}.${body}.${mac(k.material, `${DOMAIN.token}|${ALG}|${k.kid}|${body}`, 'base64url')}`;
  }
  verifyToken<T>(token: string): { ok: true; claims: T; kid: string } | { ok: false; reason: string } {
    if (typeof token !== 'string' || token.length > 16_384) return { ok: false, reason: 'TOKEN_MALFORMED' };
    const parts = token.split('.');
    if (parts.length === 2) {
      if (!this.legacyOnly) return { ok: false, reason: 'TOKEN_LEGACY_FORMAT_NOT_ACCEPTED' };   // a file keyring accepts token-key tokens only
      const exp = createHmac('sha256', Buffer.from(this.f.legacy!, 'base64url')).update(parts[0]).digest('base64url');
      if (!eq(parts[1], exp)) return { ok: false, reason: 'TOKEN_BAD_SIGNATURE' };
      try { return { ok: true, claims: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')), kid: 'legacy' }; } catch { return { ok: false, reason: 'TOKEN_MALFORMED' }; }
    }
    if (parts.length !== 4 || parts[0] !== 'v2') return { ok: false, reason: 'TOKEN_MALFORMED' };
    this.refresh();
    const [, kid, body, sig] = parts;
    const k = this.f.keys.find((x) => x.kid === kid);
    if (!k || k.purpose !== 'token') return { ok: false, reason: 'TOKEN_UNKNOWN_KEY' };     // includes keys of other purposes
    if (k.status === 'revoked') return { ok: false, reason: 'TOKEN_KEY_REVOKED' };
    if (k.status === 'pending') return { ok: false, reason: 'TOKEN_UNKNOWN_KEY' };
    if (!eq(sig, mac(k.material, `${DOMAIN.token}|${k.alg}|${k.kid}|${body}`, 'base64url'))) return { ok: false, reason: 'TOKEN_BAD_SIGNATURE' };
    const now = this.now();
    if (k.status === 'retired' && now > (k.verifyUntil ?? k.signUntil)) return { ok: false, reason: 'TOKEN_KEY_RETIRED' };
    let claims: any; try { claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return { ok: false, reason: 'TOKEN_MALFORMED' }; }
    if (claims?.alg !== undefined && claims.alg !== ALG) return { ok: false, reason: 'TOKEN_ALG_MISMATCH' };
    if (typeof claims?.iat === 'number' && claims.iat > k.signUntil + this.skewMs) return { ok: false, reason: 'TOKEN_SIGNED_AFTER_KEY_RETIREMENT' };
    return { ok: true, claims, kid };
  }

  /** Audit entry signature. Legacy: plain hex HMAC(rootKey, hash). Keyring: "k2:<kid>:<hex>" over domain|purpose|alg|kid|hash. */
  signAudit(hash: string): string {
    if (this.legacyOnly) return createHmac('sha256', Buffer.from(this.f.legacy!, 'base64url')).update(hash).digest('hex');
    const k = this.signingKey('audit');
    return `k2:${k.kid}:${mac(k.material, `${DOMAIN.audit}|${ALG}|${k.kid}|${hash}`)}`;
  }
  verifyAudit(hash: string, sig: string, ts: number): VerifyResult { return this.verifyHistoric('audit', hash, sig, ts); }
  /** A human decision. Verified when it is USED, so a revoked key authorizes nothing, whenever it signed (unlike history). */
  signApproval(data: string): string { const k = this.signingKey('approval'); return `k2:${k.kid}:${mac(k.material, `${DOMAIN.approval}|${ALG}|${k.kid}|${data}`)}`; }
  verifyApproval(data: string, sig: string): boolean {
    if (typeof sig !== 'string' || !sig.startsWith('k2:')) return false;                 // never the old single-key format once this key exists
    this.refresh(); const [, kid, hex] = sig.split(':'); const k = this.f.keys.find((x) => x.kid === kid);
    return !!k && k.purpose === 'approval' && (k.status === 'active' || k.status === 'retired') && !!hex && eq(hex, mac(k.material, `${DOMAIN.approval}|${k.alg}|${k.kid}|${data}`));
  }
  signCheckpoint(canonicalBody: string): { kid: string; sig: string } {
    if (this.legacyOnly) return { kid: 'legacy', sig: createHmac('sha256', Buffer.from(this.f.legacy!, 'base64url')).update('aif-audit-checkpoint:' + canonicalBody).digest('hex') };
    const k = this.signingKey('checkpoint');
    return { kid: k.kid, sig: `k2:${k.kid}:${mac(k.material, `${DOMAIN.checkpoint}|${ALG}|${k.kid}|${canonicalBody}`)}` };
  }
  verifyCheckpoint(canonicalBody: string, sig: string, at: number): VerifyResult {
    if (typeof sig === 'string' && !sig.startsWith('k2:')) {   // legacy checkpoint
      if (!this.f.legacy) return { ok: false, reason: 'legacy signature, no legacy key' };
      const exp = createHmac('sha256', Buffer.from(this.f.legacy, 'base64url')).update('aif-audit-checkpoint:' + canonicalBody).digest('hex');
      return eq(sig, exp) ? { ok: true, kid: 'legacy', legacy: true } : { ok: false, reason: 'invalid signature' };
    }
    return this.verifyHistoric('checkpoint', canonicalBody, sig, at);
  }
  private verifyHistoric(purpose: 'audit' | 'checkpoint', data: string, sig: string, ts: number): VerifyResult {
    if (typeof sig !== 'string') return { ok: false, reason: 'missing signature' };
    if (!sig.startsWith('k2:')) {
      if (purpose !== 'audit' || !this.f.legacy) return { ok: false, reason: 'legacy signature, no legacy key' };
      return eq(sig, createHmac('sha256', Buffer.from(this.f.legacy, 'base64url')).update(data).digest('hex')) ? { ok: true, kid: 'legacy', legacy: true } : { ok: false, reason: 'invalid signature' };
    }
    const [, kid, hex] = sig.split(':');
    this.refresh();
    const k = this.f.keys.find((x) => x.kid === kid);
    if (!k || k.purpose !== purpose || k.status === 'pending') return { ok: false, reason: `unknown ${purpose} key ${String(kid).slice(0, 40)}` };
    if (!hex || !eq(hex, mac(k.material, `${DOMAIN[purpose]}|${k.alg}|${k.kid}|${data}`))) return { ok: false, reason: 'invalid signature' };
    if (ts > k.signUntil + this.skewMs) return { ok: false, reason: `signed by ${kid} after it stopped signing` };
    if (k.status === 'revoked' && k.revokedAt !== undefined && ts >= k.revokedAt) return { ok: false, reason: `signed by revoked key ${kid} after its revocation` };
    return { ok: true, kid, revokedKey: k.status === 'revoked' };
  }
}

/** Loads the keyring named by AIF_KEYRING_DIR, or null (legacy single-key mode). */
export function keyringFromEnv(o: KeyringOptions = {}): Keyring | null {
  const dir = process.env.AIF_KEYRING_DIR; return dir ? Keyring.load(dir, o) : null;
}
