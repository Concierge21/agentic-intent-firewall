/**
 * Second factor for administrators: codes of an authenticator app (TOTP, RFC 6238: HMAC-SHA1, 30 s, 6 digits, the only variant every
 * app supports) and one-time recovery codes. Node's own crypto, no dependency. Pure functions; storage is AuthPort, rules are AdminAuth.
 *
 *  Stored       the shared secret encrypted (AES-256-GCM, key derived from the signing key, bound to organization and user): a copy of
 *               the database alone gives no codes. Recovery codes only as HMAC. Changing the signing key makes both unusable (closed, not open).
 *  Limit        a code can be passed on to a fake sign-in page while it is valid. Only passkeys prevent that; they are not built.
 */
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { hmacHex, safeEqual } from '../crypto.ts';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(b: Uint8Array): string { let bits = 0, v = 0, o = ''; for (const x of b) { v = ((v << 8) | x) & 0xffff; bits += 8; while (bits >= 5) { bits -= 5; o += B32[(v >> bits) & 31]; } } return bits ? o + B32[(v << (5 - bits)) & 31] : o; }
export function unbase32(s: string): Buffer { let bits = 0, v = 0; const o: number[] = []; for (const c of s) { const i = B32.indexOf(c); if (i < 0) throw new Error('not base32'); v = ((v << 5) | i) & 0xffff; bits += 5; if (bits >= 8) { bits -= 8; o.push((v >> bits) & 255); } } return Buffer.from(o); }

export const STEP_MS = 30_000;
export const stepAt = (now: number): number => Math.floor(now / STEP_MS);
export function totp(secret: string, step: number): string {
  const m = Buffer.alloc(8); m.writeBigUInt64BE(BigInt(step)); const h = createHmac('sha1', unbase32(secret)).update(m).digest(); const p = h[19] & 15;
  return String((h.readUInt32BE(p) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
/** The time step a code belongs to: now, one before (slow typing) or one after (clock a little ahead). All three are always compared. */
export function matchStep(secret: string, code: string, now: number): number | undefined {
  let hit: number | undefined; const s = stepAt(now); for (const x of [s + 1, s, s - 1]) if (safeEqual(totp(secret, x), code)) hit = x; return hit;
}
export const newSecret = (): string => base32(randomBytes(20));
export const setupUri = (secret: string, orgId: string, userId: string): string => `otpauth://totp/${encodeURIComponent(`AIF ${orgId}`)}:${encodeURIComponent(userId)}?secret=${secret}&issuer=${encodeURIComponent(`AIF ${orgId}`)}&algorithm=SHA1&digits=6&period=30`;
/** Spaces and dashes are for reading only. */
export const cleanCode = (c: unknown): string => (typeof c === 'string' ? c.replace(/[\s-]/g, '').toUpperCase() : '');
export const newRecoveryCodes = (): string[] => Array.from({ length: 10 }, () => base32(randomBytes(10)).match(/.{4}/g)!.join('-'));
export const recoveryHash = (key: Buffer | string, userId: string, code: string): string => hmacHex(key, `aif-recovery-code|v1|${userId}|${cleanCode(code)}`);

const boxKey = (key: Buffer | string) => Buffer.from(hkdfSync('sha256', key, '', 'aif-second-factor|v1', 32));
export function seal(key: Buffer | string, orgId: string, userId: string, secret: string): string {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', boxKey(key), iv); c.setAAD(Buffer.from(JSON.stringify([orgId, userId]))); const x = Buffer.concat([c.update(secret, 'utf8'), c.final()]);
  return 'v1.' + Buffer.concat([iv, c.getAuthTag(), x]).toString('base64url');
}
export function unseal(key: Buffer | string, orgId: string, userId: string, box: string): string {
  const b = Buffer.from(box.slice(3), 'base64url'); const d = createDecipheriv('aes-256-gcm', boxKey(key), b.subarray(0, 12), { authTagLength: 16 }); d.setAAD(Buffer.from(JSON.stringify([orgId, userId]))); d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}
