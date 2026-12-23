/**
 * AUD-8 (case D6): a password sent in several messages, a piece in each. One message alone shows nothing. AIF therefore remembers the short, wordless
 * pieces an agent has sent during the last day (encrypted, at most 60) and looks at them together with each new one, in the order sent and backwards.
 * Limits, on purpose: only credentials with a known beginning (sk_live_, AKIA, ghp_, xox...), only tools, only one agent. Pieces that are disguised one by
 * one, spread over several agents or mixed with other wordless pieces are not recognized; what was sent before the piece that completes it is already gone.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { CHAINED, normalizeText } from './dlp.ts';

export interface Piece { field: string; text: string }
export const KEEP_MS = 86_400_000, KEEP = 60, LONGEST = 64;

/** The wordless short pieces of a payload with the field each stands in. The last wordless piece of a longer text counts too ("next part: Ab12Ab1"). */
export function piecesOf(v: unknown): Piece[] {
  const out: Piece[] = []; const walk = (x: unknown, field: string, d: number) => {
    if (d > 8 || out.length >= 40) return; if (typeof x === 'number') x = String(x);
    if (typeof x === 'string') { const t = normalizeText(x.slice(-400)).trim(); const w = t.split(/\s+/).at(-1) ?? ''; if (w && w.length <= LONGEST && /^[A-Za-z0-9_-]+$/.test(w) && (/[\d_-]/.test(w) || w === t)) out.push({ field, text: w }); }
    else if (Array.isArray(x)) x.forEach((y) => walk(y, field, d + 1)); else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) walk(y, field ? `${field}.${k}` : k, d + 1);
  };
  walk(v, '', 0); return out;
}
/** Does one of the new pieces complete a credential that was begun in earlier messages? Answers with the number of pieces. */
export function completes(before: Piece[], now: Piece[]): number {
  for (const field of new Set(now.map((p) => p.field))) {
    const old = before.filter((p) => p.field === field), fresh = now.filter((p) => p.field === field), all = [...old, ...fresh]; if (!old.length) continue;
    for (const back of [false, true]) {
      const row = all.map((p, i) => ({ text: p.text, isNew: i >= old.length })); if (back) row.reverse();
      let line = ''; const from: number[] = []; row.forEach((p, i) => { line += p.text; for (let k = 0; k < p.text.length; k++) from.push(i); });
      for (const m of line.matchAll(CHAINED)) { const a = from[m.index], b = from[m.index + m[0].length - 1]; let fresh1 = false; for (let i = a; i <= b; i++) fresh1 ||= row[i].isNew; if (b > a && fresh1) return b - a + 1; }
    }
  }
  return 0;
}
let derived: { from: Buffer | string; key: Buffer } | undefined;       // one process has one key; deriving it anew for every piece costs more than sealing
const keyOf = (key: Buffer | string) => (derived?.from === key ? derived : (derived = { from: key, key: Buffer.from(hkdfSync('sha256', key, 'aif', 'outgoing-pieces-1', 32)) })).key;
export function sealPieces(key: Buffer | string, orgId: string, agentId: string, p: Piece[]): string {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', keyOf(key), iv); c.setAAD(Buffer.from(JSON.stringify([orgId, agentId]))); const x = Buffer.concat([c.update(JSON.stringify(p), 'utf8'), c.final()]); return Buffer.concat([iv, x, c.getAuthTag()]).toString('base64url');
}
export function openPieces(key: Buffer | string, orgId: string, agentId: string, sealed: string): Piece[] {
  const b = Buffer.from(sealed, 'base64url'); const d = createDecipheriv('aes-256-gcm', keyOf(key), b.subarray(0, 12), { authTagLength: 16 }); d.setAAD(Buffer.from(JSON.stringify([orgId, agentId]))); d.setAuthTag(b.subarray(b.length - 16)); return JSON.parse(Buffer.concat([d.update(b.subarray(12, b.length - 16)), d.final()]).toString('utf8'));
}
