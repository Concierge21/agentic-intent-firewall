/**
 * Decoys (canaries): values that no legitimate workflow ever sends. An administrator plants one in a record, a document or a mailbox;
 * the first request that carries it proves that somebody is moving data they should not be moving. Nothing is stored: the
 * value authenticates itself with a MAC under the AIF key, so a value an attacker makes up raises no alarm, and only its fingerprint
 * is ever audited. Defensive only: a decoy sits in data the owner controls and does nothing by itself.
 */
import { randomBytes } from 'node:crypto';
import { hmacHex, safeEqual, sha256 } from './crypto.ts';
import { textViews } from './normalize.ts';

const RE = /AIFC([0-9A-F]{16})([0-9A-F]{16})([0-9A-F]{8})/g;
const tag = (key: Buffer | string, data: string, n: number) => hmacHex(key, 'aif-canary|v1|' + data).slice(0, n).toUpperCase();
export const canaryPrint = (v: string) => sha256('aif-canary-print|' + v).slice(0, 12);
export function makeCanary(key: Buffer | string, orgId: string): string {
  const id = randomBytes(8).toString('hex').toUpperCase(); return `AIFC${id}${tag(key, id, 16)}${tag(key, id + '|' + orgId, 8)}`;
}
/** Fingerprints of genuine canaries anywhere in `v` (keys, values, encoded forms). `foreign`: planted by another organization. */
export function findCanaries(key: Buffer | string, orgId: string, v: unknown): Array<{ print: string; foreign: boolean }> {
  const out = new Map<string, boolean>(); const all: string[] = [], keys: string[] = [];
  const walk = (x: unknown, d: number): void => { if (d > 32) return; if (typeof x === 'string') all.push(x); else if (Array.isArray(x)) for (const y of x) walk(y, d + 1); else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) { keys.push(k); walk(y, d + 1); } };
  walk(v, 0);
  for (const s of [...keys, ...all, all.join('')]) for (const w of s.length >= 44 ? textViews(s) : []) for (const m of w.text.toUpperCase().matchAll(RE))
    if (safeEqual(m[2], tag(key, m[1], 16))) out.set(canaryPrint(m[0]), !safeEqual(m[3], tag(key, m[1] + '|' + orgId, 8)));
  return [...out].map(([print, foreign]) => ({ print, foreign }));
}
