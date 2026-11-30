import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/** Deterministic JSON: sorted keys, undefined dropped. Used for every hash/signature in the system. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const o = value as Record<string, unknown>;
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
}
export const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex');
export const hashOf = (v: unknown): string => sha256(canonical(v));
export const randomId = (prefix: string, bytes = 12): string => `${prefix}_${randomBytes(bytes).toString('hex')}`;
export const randomSecret = (bytes = 32): string => randomBytes(bytes).toString('base64url');

export function hmacHex(key: Buffer | string, data: string): string {
  return createHmac('sha256', key).update(data).digest('hex');
}
export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** token = base64url(canonical payload) . base64url(HMAC-SHA256) */
export function sign(payload: object, key: Buffer | string): string {
  const body = Buffer.from(canonical(payload)).toString('base64url');
  const mac = createHmac('sha256', key).update(body).digest('base64url');
  return `${body}.${mac}`;
}
export function verifySigned<T>(token: string, key: Buffer | string): T | null {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const expected = createHmac('sha256', key).update(parts[0]).digest('base64url');
  if (!safeEqual(parts[1], expected)) return null;
  try { return JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as T; } catch { return null; }
}
