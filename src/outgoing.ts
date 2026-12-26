/**
 * AUD-8 (case D6): a password sent in several messages, a piece in each. One message alone shows nothing. AIF therefore remembers the short, wordless
 * pieces an agent has sent during the last day (encrypted, at most 60) and looks at them together with each new one, in the order sent and backwards.
 * Since 2026-12-25 the pieces are also joined over fields and tools and from the middle of a text. There only words that look like code count (`codeLike`), and
 * other codes in between are taken along: after a known beginning any sixteen letters and digits complete it. So whoever sends "sk_live_" as a word and then
 * order numbers is refused too, until the beginning is a day old.
 * Since 2026-12-26 also: pieces that stand as separate words in ONE message, pieces that are base64 or hex one by one, and one base64 or hex text cut into pieces.
 * Limits, on purpose: only credentials with a known beginning (sk_live_, AKIA, ghp_, xox...), only tools, only one agent, one day, sixty messages. Pieces spread
 * over several agents or disguised in another way (letters exchanged, encoded twice) are not recognized; what was sent before the piece that completes it is already gone.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { CHAINED, normalizeText } from './dlp.ts';

/** `inside`: stood in the middle of a text; joined only over fields, so that the comparison within one field stays as it was. */
export interface Piece { field: string; text: string; inside?: true }
const codeLike = (w: string) => /^[A-Za-z0-9_]+$/.test(w) && (/[\d_]/.test(w) || /[a-z][A-Z]/.test(w));
/** The known beginnings, as they look at the start of a base64 or hex text. */
const DISGUISED = new RegExp(['sk_live_', 'sk_test_', 'pk_live_', 'pk_test_', 'rk_live_', 'AKIA', 'ghp_', 'xoxa-', 'xoxb-', 'xoxp-'].flatMap((x) => { const b = Buffer.from(x); return [b.toString('base64').slice(0, Math.floor(b.length * 8 / 6)) + '[A-Za-z0-9+/_-]{20,}', `(?:${b.toString('hex')}|${b.toString('hex').toUpperCase()})[0-9A-Fa-f]{30,}`]; }).join('|'), 'g');
/** A piece that is base64 or hex of something that looks like code; otherwise the piece itself. Chance: a word of nine letters decodes to that about once in ten thousand. */
function undisguised(t: string): string {
  if (t.length < 6) return t; const code = /^[A-Za-z0-9_-]{4,}$/;
  if (t.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(t)) { const s = Buffer.from(t, 'hex').toString('latin1'); if (code.test(s)) return s; }
  const s = Buffer.from(t, 'base64').toString('latin1'); return code.test(s) ? s : t;
}
export const KEEP_MS = 86_400_000, KEEP = 60, LONGEST = 64;

/** The wordless short pieces of a payload with the field each stands in. The last wordless piece of a longer text counts too ("next part: Ab12Ab1"). */
export function piecesOf(v: unknown): Piece[] {
  const out: Piece[] = []; const walk = (x: unknown, field: string, d: number) => {
    if (d > 8 || out.length >= 40) return; if (typeof x === 'number') x = String(x);
    if (typeof x === 'string') { const t = normalizeText(x.slice(-400)).trim(); const words = t.split(/\s+/), w = (words.pop() ?? '').replace(/=+$/, ''); for (const x of words) { const c = x.replace(/^[^A-Za-z0-9_]+|[^A-Za-z0-9_]+$/g, ''); if (c.length <= LONGEST && codeLike(c) && out.length < 40) out.push({ field, text: c, inside: true }); }
      if (w && w.length <= LONGEST && /^[A-Za-z0-9_-]+$/.test(w) && (/[\d_-]/.test(w) || w === t.replace(/=+$/, ''))) out.push({ field, text: w }); }
    else if (Array.isArray(x)) x.forEach((y) => walk(y, field, d + 1)); else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) walk(y, field ? `${field}.${k}` : k, d + 1);
  };
  walk(v, '', 0); return out;
}
/** Does one of the new pieces complete a credential that was begun in earlier messages, or in this one? Answers with the number of pieces. */
export function completes(before: Piece[], now: Piece[]): number {
  for (const field of [...new Set(now.map((p) => p.field)), undefined]) {      // undefined: over all fields and tools
    const mine = (p: Piece) => (field === undefined ? codeLike(p.text) : p.field === field && !p.inside); const old = before.filter(mine), fresh = now.filter(mine), all = [...old, ...fresh]; if (!fresh.length || all.length < 2) continue;
    for (const back of [false, true]) for (const [open, begins] of [[false, CHAINED], [true, CHAINED], [false, DISGUISED]] as const) {
      const row = all.map((p, i) => ({ text: open ? undisguised(p.text) : p.text, isNew: i >= old.length })); if (back) row.reverse();
      let line = ''; const from: number[] = []; row.forEach((p, i) => { line += p.text; for (let k = 0; k < p.text.length; k++) from.push(i); });
      for (const m of line.matchAll(begins)) { const a = from[m.index], b = from[m.index + m[0].length - 1]; let fresh1 = false; for (let i = a; i <= b; i++) fresh1 ||= row[i].isNew; if (b > a && fresh1) return b - a + 1; }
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
