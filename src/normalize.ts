/**
 * Completion C1 (criteria 1, 7, 8): text normalization and bounded decoding used by injection detection, outbound DLP
 * and response redaction. Written fresh for the completion line (the STOP-1 `src/normalize.ts` was not reused).
 *
 * Every function here is pure and bounded (MAX_INPUT characters, MAX_VARIANTS decoded pieces, MAX_DEPTH layers, MAX_WORK characters
 * in all). Finding DLP-1: reaching a limit is REPORTED (`complete: false`) and the caller must then be strict. The earlier version
 * stopped silently after 8 pieces, so eight harmless encoded words hid whatever came next.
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

export const MAX_INPUT = 1_000_000;
export const MAX_VARIANTS = 2_000;
export const MAX_DEPTH = 5;
const MAX_WORK = 4_000_000;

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
  for (const ch of s) { const c = ch.codePointAt(0)!; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127 && c !== 0xfffd && !(c >= 0x80 && c < 0xa0))) ok++; }
  return ok / [...s].length;
}
/** Mostly readable text. One invalid byte must not hide the rest, so damaged characters lower the ratio instead of rejecting everything. */
function utf8(buf: Buffer): string | undefined {
  const t = buf.toString('utf8');
  return printableRatio(t) >= 0.7 ? t : undefined;
}
/** Every readable alignment: stray characters in front shift the real text, and the wrong alignment can look readable too. */
function base64(tok: string): string[] {
  const std = tok.replace(/-/g, '+').replace(/_/g, '/'); const out: string[] = [];
  for (let o = 0; o < 4 && std.length - o >= 8; o++) { const t = utf8(Buffer.from(std.slice(o), 'base64')); if (t !== undefined) out.push(t); }
  return out;
}

/** Decodes base64 / base64url / hex / percent / \\u and \\x escape / HTML entity runs found inside `s`. Returns every decoded string. */
export function decodeSegments(s: string): string[] {
  const out = new Set<string>(); const push = (t: string | undefined) => { if (t && t.length >= 4 && t !== s) out.add(t); };
  for (const m of s.matchAll(/[A-Za-z0-9+/_-]{12,}={0,2}/g)) {
    const tok = m[0];
    if (/^[0-9a-fA-F]+$/.test(tok) && tok.length % 2 === 0) { const h = utf8(Buffer.from(tok, 'hex')); if (h !== undefined) { push(h); continue; } }
    base64(tok).forEach(push);
  }
  // line-wrapped base64 (mail attachments, PEM bodies), and text that is one encoded value with blanks in it
  for (const m of s.matchAll(/(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{16,}\s{1,4}){1,}[A-Za-z0-9+/_-]+={0,2}/g)) base64(m[0].replace(/\s/g, '')).forEach(push);
  if (/\s/.test(s) && /^[A-Za-z0-9+/_\-\s]{12,}={0,2}\s*$/.test(s)) base64(s.replace(/\s/g, '')).forEach(push);
  if (/%[0-9a-fA-F]{2}/.test(s)) push(s.replace(/\+/g, ' ').replace(/(?:%[0-9a-fA-F]{2})+/g, (x) => Buffer.from(x.replace(/%/g, ''), 'hex').toString('utf8')));   // run by run: a stray '%' elsewhere changes nothing
  if (/\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/.test(s))
    push(s.replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))));
  if (/&#x?[0-9a-fA-F]+;/.test(s)) { const cp = (n: number) => (n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : ' '); push(s.replace(/&#x([0-9a-fA-F]+);/gi, (_, h) => cp(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => cp(Number(d)))); }
  return [...out];
}

export interface TextInspection { views: Array<{ text: string; encoded: boolean }>; /** false: a limit was reached, so "nothing found" means nothing. The caller must be strict. */ complete: boolean }
/**
 * All views of `s` an inspector should look at: the original, the normalized form, the de-obfuscated form, and the same for
 * everything decoded from it, up to MAX_DEPTH layers. `encoded` marks views that came from decoding.
 */
export function inspectText(s: string): TextInspection {
  const views: TextInspection['views'] = []; const seen = new Set<string>(); let complete = s.length <= MAX_INPUT;
  const add = (t: string, encoded: boolean) => { if (!seen.has(t)) { seen.add(t); views.push({ text: t, encoded }); } };
  const src = s.slice(0, MAX_INPUT); add(src, false); const n = normalizeText(src); add(n, false); add(despace(n), false);
  let layer = [src], work = src.length, count = 0; const done = new Set<string>([src]);
  for (let d = 0; layer.length; d++) {
    const next: string[] = [];
    for (const x of layer) for (const t of decodeSegments(x)) {
      if (done.has(t)) continue; done.add(t);
      if (d >= MAX_DEPTH || ++count > MAX_VARIANTS || (work += t.length) > MAX_WORK) return { views, complete: false };
      const m = normalizeText(t); add(m, true); add(despace(m), true); next.push(t);
    }
    layer = next;
  }
  return { views, complete };
}
export const textViews = (s: string): TextInspection['views'] => inspectText(s).views;
