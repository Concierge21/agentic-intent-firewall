/**
 * Completion C1 (criteria 1, 7, 8): text normalization and bounded decoding used by injection detection, outbound DLP
 * and response redaction. Written fresh for the completion line (the STOP-1 `src/normalize.ts` was not reused).
 *
 * Every function here is pure and bounded: at most MAX_VARIANTS extra views, each decoded segment at most MAX_SEGMENT
 * characters, decoding depth 2. Anything larger is not decoded; the caller treats "could not inspect" conservatively.
 *
 * Limitation (documented, not hidden): this widens detection; it does not make pattern detection complete. Taint and
 * deterministic policy remain the authorization boundary.
 */

const ZERO_WIDTH = /[­͏؜ᅟᅠ឴឵᠋-᠏​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]/g;

/** Common Cyrillic / Greek / fullwidth-adjacent confusables folded to Latin (a deliberate subset; NFKC handles fullwidth). */
const CONFUSABLES: Record<string, string> = {
  'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'х': 'x',
  'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g', 'ⅼ': 'l', 'ı': 'i',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
  'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'γ': 'y',
  'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
  '０': '0', '１': '1', '２': '2', '３': '3', '４': '4', '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
};
const CONF_RE = new RegExp('[' + Object.keys(CONFUSABLES).join('') + ']', 'g');

export const MAX_INPUT = 100_000;
export const MAX_VARIANTS = 8;
export const MAX_SEGMENT = 20_000;

/** NFKC, remove invisible/bidi controls, fold confusables, strip combining marks. Case is preserved. */
export function normalizeText(s: string): string {
  return s.slice(0, MAX_INPUT).normalize('NFKC').replace(ZERO_WIDTH, '').replace(CONF_RE, (c) => CONFUSABLES[c] ?? c)
    .normalize('NFKD').replace(/[̀-ͯ]/g, '').normalize('NFC');
}

/** Collapses letter-separator-letter obfuscation ("i g n o r e", "i.g.n.o.r.e", "i-g-n-o-r-e") into words. */
export function despace(s: string): string {
  // a run of 2+ blanks is a word boundary in letter-spaced text ("I g n o r e  a l l"): collapse inside each chunk only
  return s.split(/\s{2,}/).map((chunk) => chunk.replace(/\b(?:[A-Za-z0-9][ ._\-*|/\\]{1,3}){3,}[A-Za-z0-9]\b/g, (m) => m.replace(/[ ._\-*|/\\]/g, ''))).join(' ');
}

function printableRatio(s: string): number {
  if (!s.length) return 0;
  let ok = 0;
  for (const ch of s) { const c = ch.codePointAt(0)!; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && !(c >= 0x80 && c < 0xa0))) ok++; }
  return ok / [...s].length;
}
function utf8(buf: Buffer): string | undefined {
  const t = buf.toString('utf8');
  return !t.includes('�') && printableRatio(t) >= 0.9 ? t : undefined;
}

/** Decodes base64 / base64url / hex / percent / \\u and \\x escape runs found inside `s`. Returns decoded strings only. */
export function decodeSegments(s: string): string[] {
  const out: string[] = [];
  const push = (t: string | undefined) => { if (t && t.length >= 4 && out.length < MAX_VARIANTS && !out.includes(t)) out.push(t.slice(0, MAX_SEGMENT)); };
  const src = s.slice(0, MAX_INPUT);
  for (const m of src.matchAll(/[A-Za-z0-9+/_-]{12,}={0,2}/g)) {
    if (out.length >= MAX_VARIANTS) break;
    const tok = m[0];
    if (/^[0-9a-fA-F]+$/.test(tok) && tok.length % 2 === 0) { push(utf8(Buffer.from(tok, 'hex'))); continue; }
    if (tok.length % 4 === 1) continue;
    const std = tok.replace(/-/g, '+').replace(/_/g, '/');
    try { push(utf8(Buffer.from(std, 'base64'))); } catch { /* not base64 */ }
  }
  if (/%[0-9a-fA-F]{2}/.test(src)) { try { push(decodeURIComponent(src.replace(/\+/g, ' '))); } catch { /* malformed */ } }
  if (/\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/.test(src))
    push(src.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
  if (/&#x?[0-9a-fA-F]+;/.test(src))
    push(src.replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d))));
  return out;
}

/**
 * All views of `s` an inspector should look at: the original, the normalized form, the de-obfuscated form, and the
 * normalized forms of decoded segments (depth 2). `encoded` marks views that came from decoding.
 */
export function textViews(s: string): Array<{ text: string; encoded: boolean }> {
  const views: Array<{ text: string; encoded: boolean }> = [];
  const add = (t: string, encoded: boolean) => { if (!views.some((v) => v.text === t)) views.push({ text: t, encoded }); };
  add(s.slice(0, MAX_INPUT), false);
  const n = normalizeText(s); add(n, false); add(despace(n), false);
  for (const d1 of decodeSegments(s)) {
    const n1 = normalizeText(d1); add(n1, true); add(despace(n1), true);
    for (const d2 of decodeSegments(d1)) { if (views.length > 3 * MAX_VARIANTS) break; add(normalizeText(d2), true); }
    if (views.length > 3 * MAX_VARIANTS) break;
  }
  return views;
}
