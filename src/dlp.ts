import net from 'node:net';
import { inspectText, normalizeText } from './normalize.ts';
export { normalizeText } from './normalize.ts';

interface Pattern { type: string; re: RegExp; validate?: (m: string) => boolean }
function ibanOk(m: string): boolean {
  const s = m.replace(/ /g, ''); if (s.length < 15 || s.length > 34) return false;
  const r = (s.slice(4) + s.slice(0, 4)).replace(/[A-Z]/g, (c) => String(c.charCodeAt(0) - 55));
  let mod = 0; for (const ch of r) mod = (mod * 10 + Number(ch)) % 97;
  return mod === 1;
}
function luhn(m: string): boolean {
  const d = m.replace(/\D/g, '');
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}
/** A bare 13-digit number starting with 1 is a millisecond timestamp (2001-2033). No 13-digit card number starts with 1. */
const EPOCH_MS = /^1\d{12}$/;
const PATTERNS: Pattern[] = [
  { type: 'PRIVATE_KEY', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { type: 'API_SECRET', re: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{30,}\b|\bxox[abp]-[A-Za-z0-9-]{10,}\b/g },
  // Completion C1: bearer-style tokens and inline password assignments are secrets
  { type: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { type: 'PASSWORD_ASSIGNMENT', re: /\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*[^\s,;'"]{6,}/gi },
  { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'CREDIT_CARD', re: /\b(?:\d[ -]?){13,19}\b/g, validate: (m) => luhn(m) && !EPOCH_MS.test(m) },
  { type: 'IBAN', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b/g, validate: ibanOk },
  { type: 'EMAIL', re: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
];
const BACKWARDS = ['PRIVATE_KEY', 'API_SECRET', 'JWT'];
const SECRET_TYPES = new Set(['PRIVATE_KEY', 'API_SECRET', 'JWT', 'PASSWORD_ASSIGNMENT']);

export interface DlpScan { counts: Record<string, number>; hasSecrets: boolean; hasPii: boolean; /** Completion C1: something sensitive was only visible after normalization or decoding */ encoded: boolean; encodedTypes: string[] }
/** Every key and string at every depth. Finding DLP-1: this used to stop at depth 8 without saying so, and a secret below it was sent out. */
function strings(v: unknown, numbers: number[] = []): string[] {
  const out: string[] = []; const todo: unknown[] = [v];          // no recursion: depth cannot exhaust the stack
  while (todo.length) {
    const x = todo.pop();
    if (typeof x === 'string') out.push(x); else if (typeof x === 'number') numbers.push(x);
    else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) { if (!Array.isArray(x)) out.push(k); todo.push(y); }
  }
  return out;
}
/** A card number sent as a JSON number. The real card prefix is required, because many ids are long numbers. */
const numberCard = (n: number): boolean => Number.isSafeInteger(n) && n > 1e12 && luhn(String(n)) && CARD_PREFIX.test(String(n)) && !EPOCH_MS.test(String(n));
function matchTypes(s: string): Record<string, number> {
  const c: Record<string, number> = {};
  for (const p of PATTERNS) for (const m of s.matchAll(p.re)) { if (p.validate && !p.validate(m[0])) continue; c[p.type] = (c[p.type] ?? 0) + 1; }
  return c;
}
/* ---------------- Session 3 (criteria 7, 8): values split across fields ----------------
 * Leaves (strings and integers) are taken in serialized order (depth-first, insertion order, nested objects and arrays
 * included). Every run of 2..SPLIT_WINDOW adjacent SHORT leaves is joined with each separator in SPLIT_SEPARATORS and
 * normalized; a sensitive type that appears in a joined view but in none of its fragments is a split finding, and every
 * fragment of the run is marked for redaction. Bounded: at most SPLIT_MAX_LEAVES leaves are analysed; beyond that the
 * payload is reported as SPLIT_SCAN_INCOMPLETE (treated as sensitive: fail closed rather than pass unseen).
 * NOT detected (documented): fragments reordered or interleaved with other leaves, more than SPLIT_WINDOW fragments (except credentials with a known prefix), other
 * separators, fragments longer than SPLIT_MAX_FRAGMENT, values reassembled by arithmetic or by the recipient's own logic. */
export const SPLIT_WINDOW = 4, SPLIT_MAX_FRAGMENT = 48, SPLIT_MAX_LEAVES = 5000;
const SPLIT_SEPARATORS = ['', ' ', '-', '.'];
type Leaf = { text: string; idx: number };
function leavesOf(v: unknown): { leaves: Leaf[]; total: number } {
  const leaves: Leaf[] = []; let total = 0;
  const walk = (x: unknown, d: number) => {
    if (d > 16) return;
    // STRING leaves only: joining integer fields produced ~30-100% false positives on benign numeric data (tables, measurements)
    // in the Session 3 benign corpus. Integer-split values are a documented limitation (and cannot carry leading zeros).
    if (typeof x === 'string') { const idx = total++; if (leaves.length < SPLIT_MAX_LEAVES) leaves.push({ text: x, idx }); return; }
    if (Array.isArray(x)) { for (const y of x) walk(y, d + 1); return; }
    if (x && typeof x === 'object') for (const y of Object.values(x)) walk(y, d + 1);
  };
  walk(v, 0); return { leaves, total };
}
const CARD_PREFIX = /^(?:3[47]|4|5[1-5]|6(?:011|5)|2(?:2[2-9][1-9]|[3-6]\d\d|7[01]\d|720))/;
function splitTypes(s: string): Record<string, number> {
  const c = matchTypes(s);
  if (c.CREDIT_CARD) {    // joined digits are cheap to produce by accident: require a real card prefix (excludes e.g. runs of years)
    const ok = [...s.matchAll(/\b(?:\d[ -]?){13,19}\b/g)].some((m) => luhn(m[0]) && CARD_PREFIX.test(m[0].replace(/\D/g, '')));
    if (!ok) delete c.CREDIT_CARD;
  }
  return c;
}
export const CHAINED = /(?:[spr]k_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9-]{10,})/g;
export interface SplitScan { types: Record<string, number>; leafIdx: Map<number, string>; incomplete: boolean }
export function splitScan(v: unknown): SplitScan {
  const { leaves, total } = leavesOf(v); const types: Record<string, number> = {}; const leafIdx = new Map<number, string>();
  const own = leaves.map((l) => (l.text.length <= SPLIT_MAX_FRAGMENT ? Object.keys(splitTypes(normalizeText(l.text))).concat(Object.keys(matchTypes(l.text))) : null));
  for (let i = 0; i < leaves.length; i++) {
    if (own[i] === null) continue;
    for (let w = 2; w <= SPLIT_WINDOW && i + w <= leaves.length; w++) {
      const run = leaves.slice(i, i + w); if (own.slice(i, i + w).some((o) => o === null)) break;
      const fragTypes = new Set(own.slice(i, i + w).flat() as string[]);
      for (const sep of SPLIT_SEPARATORS) {
        const has = (r: Leaf[]) => (r.length < 2 ? false : !!splitTypes(normalizeText(r.map((l) => l.text).join(sep)))[t0]);
        let t0 = '';
        const joined = normalizeText(run.map((l) => l.text).join(sep));
        for (const t of Object.keys(splitTypes(joined))) {
          if (fragTypes.has(t)) continue;
          t0 = t; if (has(run.slice(1)) || has(run.slice(0, -1))) continue;   // only MINIMAL runs: never mark a bystander field
          const key = 'SPLIT_' + t;
          if (!run.every((l) => leafIdx.has(l.idx))) types[key] = (types[key] ?? 0) + 1;
          for (const l of run) if (!leafIdx.has(l.idx)) leafIdx.set(l.idx, key);
        }
      }
    }
  }
  // More than SPLIT_WINDOW pieces: credentials only. Their prefix is so particular that a chain of five or more pieces is no accident.
  let line = ''; const from: number[] = []; const chain = () => {
    for (const m of line.matchAll(CHAINED)) { const hit = new Set<number>(); for (let i = m.index; i < m.index + m[0].length; i++) hit.add(from[i]); if (hit.size > SPLIT_WINDOW && ![...hit].some((i) => leafIdx.has(i))) { types.SPLIT_API_SECRET = (types.SPLIT_API_SECRET ?? 0) + 1; for (const i of hit) leafIdx.set(i, 'SPLIT_API_SECRET'); } }
    line = ''; from.length = 0; };
  for (const l of leaves) { if (l.text.length > SPLIT_MAX_FRAGMENT) { chain(); continue; } const t = normalizeText(l.text).trim(); line += t; for (let i = 0; i < t.length; i++) from.push(l.idx); } chain();
  const incomplete = total > SPLIT_MAX_LEAVES;
  if (incomplete) types.SPLIT_SCAN_INCOMPLETE = 1;
  return { types, leafIdx, incomplete };
}

export function scanValue(v: unknown): DlpScan {
  const counts: Record<string, number> = {}; const encodedTypes = new Set<string>();
  const numbers: number[] = []; let complete = true;
  for (const s of strings(v, numbers)) {
    const direct = matchTypes(s);
    for (const [t, n] of Object.entries(direct)) counts[t] = (counts[t] ?? 0) + n;
    const seen = inspectText(s); complete &&= seen.complete;
    // spelled backwards: only shapes that mean nothing the other way round (a card number or a date can be read both ways)
    for (const view of seen.views) { const back = matchTypes([...view.text].reverse().join('')); for (const t of BACKWARDS) if (back[t] && !direct[t]) { encodedTypes.add(t); counts[t] = (counts[t] ?? 0) + 1; } }
    for (const view of seen.views.slice(1)) {           // views beyond the raw string: normalized, de-obfuscated, decoded
      for (const t of Object.keys(matchTypes(view.text))) if (!direct[t]) { encodedTypes.add(t); counts[t] = (counts[t] ?? 0) + 1; }
    }
  }
  for (const n of numbers) if (numberCard(n)) counts.CREDIT_CARD = (counts.CREDIT_CARD ?? 0) + 1;
  if (!complete) counts.SCAN_INCOMPLETE = 1;               // counts as sensitive: "could not look" is never "clean"
  // Session 3: values split across fields (a split secret is a secret; a split card number is PII; incomplete = sensitive)
  const sp = splitScan(v);
  for (const [t, n] of Object.entries(sp.types)) { counts[t] = (counts[t] ?? 0) + n; encodedTypes.add(t); }
  const types = Object.keys(counts).map((t) => t.replace(/^SPLIT_/, ''));
  return { counts, hasSecrets: types.some((t) => SECRET_TYPES.has(t)), hasPii: types.some((t) => !SECRET_TYPES.has(t)), encoded: encodedTypes.size > 0, encodedTypes: [...encodedTypes] };
}
export function maskText(t: string): string {
  let out = t;
  for (const p of PATTERNS) {
    out = out.replace(p.re, (m) => {
      if (p.validate && !p.validate(m)) return m;
      return p.type === 'EMAIL' ? m.replace(/^(.).*(@.*)$/, '$1***$2') : `[${p.type}]`;
    });
  }
  return out;
}


/** Keys whose values are masked whatever their content (structure-preserving redaction). */
export const SENSITIVE_KEY = /^(?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|authorization|ssn|social[_-]?security(?:[_-]?number)?|card[_-]?number|cc[_-]?number|cvv|cvc|iban|account[_-]?number|private[_-]?key)$/i;
/** Two masked names may be equal: number them, so no value is lost. defineProperty: a name like __proto__ stays plain data. */
function put(o: Record<string, unknown>, k: string, v: unknown): void { let n = k; for (let i = 2; Object.hasOwn(o, n); i++) n = `${k}#${i}`; Object.defineProperty(o, n, { value: v, enumerable: true, writable: true, configurable: true }); }
export interface Redaction { value: unknown; counts: Record<string, number>; redacted: number }
/**
 * Completion C2 (criterion 8): structure-preserving redaction of a tool result before it reaches the agent.
 * Strings are masked pattern by pattern; a string whose sensitive content is only visible after decoding is replaced
 * entirely ([REDACTED:ENCODED_<TYPE>]); values under sensitive key names are replaced ([REDACTED:KEY]). Objects and
 * arrays keep their shape. Depth beyond 16 is replaced by [REDACTED:DEPTH] (fail closed rather than pass through).
 */
export function redactValue(v: unknown, depth = 0): Redaction {
  const counts: Record<string, number> = {}; let redacted = 0;
  const bump = (t: string) => { counts[t] = (counts[t] ?? 0) + 1; redacted++; };
  // Session 3: fragments of a value split across fields are redacted in place (same leaf order as splitScan)
  const sp = depth === 0 ? splitScan(v) : { leafIdx: new Map<number, string>(), incomplete: false, types: {} };
  let leaf = 0;
  // a field NAME can carry a value too (a map keyed by mail address or token)
  const safeKey = (k: string): string => {
    const direct = Object.keys(matchTypes(k)), seen = inspectText(k), hidden = seen.views.slice(1).flatMap((w) => Object.keys(matchTypes(w.text))).find((t) => !direct.includes(t));
    if (hidden || !seen.complete) { bump(hidden ? 'ENCODED_' + hidden : 'SCAN_INCOMPLETE'); return `[REDACTED:${hidden ? 'ENCODED_' + hidden : 'SCAN_INCOMPLETE'}]`; }
    if (!direct.length) return k; for (const t of direct) bump(t); return maskText(k);
  };
  const walk = (x: unknown, d: number, key?: string): unknown => {
    if (d > 16) { bump('DEPTH'); return '[REDACTED:DEPTH]'; }
    if (typeof x === 'string') {
      const split = sp.leafIdx.get(leaf++);
      if (split) { bump(split); return `[REDACTED:${split}]`; }
    }
    if (key !== undefined && SENSITIVE_KEY.test(key) && x !== null && x !== undefined && typeof x !== 'object') { bump('KEY'); return '[REDACTED:KEY]'; }
    if (typeof x === 'string') {
      const direct = matchTypes(x); const seen = inspectText(x);
      for (const view of seen.views.slice(1)) {
        const hidden = Object.keys(matchTypes(view.text)).filter((t) => !direct[t]);
        if (hidden.length) { bump('ENCODED_' + hidden[0]); return `[REDACTED:ENCODED_${hidden[0]}]`; }
      }
      if (!seen.complete) { bump('SCAN_INCOMPLETE'); return '[REDACTED:SCAN_INCOMPLETE]'; }
      if (!Object.keys(direct).length) return x;
      for (const [t, n] of Object.entries(direct)) { counts[t] = (counts[t] ?? 0) + n; redacted += n; }
      return maskText(x);
    }
    if (typeof x === 'number' && numberCard(x)) { bump('CREDIT_CARD'); return '[REDACTED:CREDIT_CARD]'; }
    if (Array.isArray(x)) return x.map((y) => walk(y, d + 1));
    if (x && typeof x === 'object') { const o: Record<string, unknown> = {}; for (const [k, y] of Object.entries(x)) put(o, safeKey(k), walk(y, d + 1, k)); return o; }
    return x;
  };
  return { value: walk(v, depth), counts, redacted };
}

/* ---------- SSRF guard (syntactic; see README limitation on DNS rebinding) ---------- */
export function privateV4(h: string): boolean {
  const o = h.split('.').map(Number);
  if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = o;
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) ||
    // Batch 4 (B4-F1): IETF special-purpose ranges that are never a legitimate public destination
    (a === 198 && (b === 18 || b === 19)) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
}
const v4of = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
/** Expands a canonical IPv6 literal (as produced by the WHATWG URL parser) into 8 16-bit groups; null if it is not one. */
function groups6(h: string): number[] | null {
  const s = h.split('%')[0];
  if (s.includes('.')) return null;                                    // the URL parser never leaves dotted forms
  const [l, r] = s.split('::'); if (s.split('::').length > 2) return null;
  const L = l ? l.split(':') : [], R = r !== undefined && r !== '' ? r.split(':') : [];
  const fill = s.includes('::') ? 8 - L.length - R.length : 0;
  const g = [...L, ...Array(fill).fill('0'), ...R].map((x) => parseInt(x, 16));
  return g.length === 8 && g.every((x) => Number.isInteger(x) && x >= 0 && x <= 0xffff) ? g : null;
}
/** Private, reserved, or a translation/tunnel form that embeds a private IPv4 address (B4-F1). */
export function privateV6(h: string): boolean {
  const g = groups6(h); if (!g) return true;                            // unparseable: refuse
  const zero = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
  if (zero(0, 8) || (zero(0, 7) && g[7] === 1)) return true;           // :: and ::1
  if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0 || (g[0] & 0xff00) === 0xff00) return true;   // ULA, link-local, site-local, multicast
  if (zero(0, 5) && (g[5] === 0xffff || g[5] === 0)) return true;      // IPv4-mapped and IPv4-compatible: never needed for an outbound fetch
  if (g[0] === 0x64 && g[1] === 0xff9b) return zero(2, 6) ? privateV4(v4of(g[6], g[7])) : true;   // NAT64 well-known prefix; 64:ff9b:1::/48 is local-use
  if (g[0] === 0x2002) return privateV4(v4of(g[1], g[2]));             // 6to4
  if (g[0] === 0x2001 && g[1] === 0) return true;                      // Teredo (embeds an obfuscated client address)
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;                 // documentation prefix
  return false;
}
/** Link-local, cloud metadata, multicast and "this host" addresses: refused even where the owner allows a private network. */
export function linkLocal(h: string): boolean {
  if (!h.includes(':')) { const o = h.split('.').map(Number); if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true; return o[0] === 0 || o[0] >= 224 || (o[0] === 169 && o[1] === 254) || h === '100.100.100.200'; }
  const g = groups6(h); if (!g) return true; const zero = (to: number) => g.slice(0, to).every((x) => x === 0);
  if (g.every((x) => x === 0) || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00 || (g[0] === 0xfd00 && g[1] === 0x0ec2)) return true;
  return (zero(5) && g[5] === 0xffff) || (zero(6) && g[6] !== 0) || g[0] === 0x64 || g[0] === 0x2002 || (g[0] === 0x2001 && g[1] === 0);   // forms that carry an IPv4 address
}
export function isSafeUrl(raw: string, allowHosts?: string[]): { ok: boolean; reason?: string } {
  let u: URL;
  try { u = new URL(raw); } catch { return { ok: false, reason: 'unparseable URL' }; }
  if (u.protocol !== 'https:') return { ok: false, reason: 'only https is allowed' };
  if (u.username || u.password) return { ok: false, reason: 'credentials in URL' };
  // B4-F1: a trailing dot ("localhost.", "metadata.google.internal.") is the same name to DNS; compare without it
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!host) return { ok: false, reason: 'empty host' };
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal'))
    return { ok: false, reason: 'internal hostname' };
  const ver = net.isIP(host.split('%')[0]);
  if (ver === 4 && privateV4(host)) return { ok: false, reason: 'private or reserved IPv4' };
  if (ver === 6 && privateV6(host)) return { ok: false, reason: 'private or reserved IPv6' };
  if (allowHosts && !allowHosts.some((a) => host === a || host.endsWith('.' + a)))
    return { ok: false, reason: 'host not in allowlist' };
  return { ok: true };
}

/* ------------------------------------------------------------------ Session 2 (P-15): organization DLP policy */
export interface DlpPolicy {
  /** Plain PII in a NON-outbound state-changing payload. Default 'approve' (conservative: internal is not a reason to allow). */
  piiInWrites: 'allow' | 'approve' | 'block';
  /** Plain PII in an outbound payload to an allowlisted destination. Default 'approve'. */
  piiOutbound: 'approve' | 'block';
  /** Organization-specific sensitive terms (project names, customer codes): treated as sensitive in payloads and redacted in results. */
  terms: string[];
  /** The shape of your own numbers: # is a digit, @ a letter, everything else stands for itself. 'KD-######' finds KD-104711. Treated like terms. */
  patterns?: string[];
}
/** A search word, or the shape of one. A shape has a fixed length, so matching it cannot become slow. */
export type Term = string | RegExp;
const shape = (p: string): RegExp => new RegExp(`(?<![A-Za-z0-9])${[...p].map((c) => (c === '#' ? '[0-9]' : c === '@' ? '[A-Za-z]' : c === ' ' ? '\\s' : c.replace(/[^A-Za-z0-9]/g, '\\$&'))).join('')}(?![A-Za-z0-9])`, 'i');
const shapes = new Map<string, RegExp>();
export const termsOf = (p: Pick<DlpPolicy, 'terms' | 'patterns'>): Term[] => [...p.terms, ...(p.patterns ?? []).map((x) => { let r = shapes.get(x); if (!r) { if (shapes.size > 5000) shapes.clear(); shapes.set(x, (r = shape(x))); } return r; })];
export const DEFAULT_DLP_POLICY: DlpPolicy = Object.freeze({ piiInWrites: 'approve', piiOutbound: 'approve', terms: [] }) as DlpPolicy;
export function validateDlpPolicy(raw: unknown): DlpPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('dlp policy must be an object');
  const r = raw as Record<string, unknown>;
  for (const k of Object.keys(r)) if (!['piiInWrites', 'piiOutbound', 'terms', 'patterns'].includes(k)) throw new Error(`dlp policy: unknown field '${k}'`);
  const piiInWrites = (r.piiInWrites ?? 'approve') as DlpPolicy['piiInWrites'];
  const piiOutbound = (r.piiOutbound ?? 'approve') as DlpPolicy['piiOutbound'];
  if (!['allow', 'approve', 'block'].includes(piiInWrites)) throw new Error("dlp policy: piiInWrites must be 'allow', 'approve' or 'block'");
  if (!['approve', 'block'].includes(piiOutbound)) throw new Error("dlp policy: piiOutbound must be 'approve' or 'block'");
  const terms = r.terms ?? [];
  if (!Array.isArray(terms) || terms.length > 200 || terms.some((t) => typeof t !== 'string' || t.trim().length < 3 || t.length > 100)) throw new Error('dlp policy: terms must be up to 200 strings of 3-100 characters');
  const patterns = r.patterns ?? [];
  // at least 5 characters, one of them fixed and 3 open: a shape like '####' would find every year
  if (!Array.isArray(patterns) || patterns.length > 50 || patterns.some((t) => typeof t !== 'string' || !/^[\x20-\x7e]{5,60}$/.test(t) || t !== t.trim() || !/[A-Za-z0-9]/.test(t) || (t.match(/[#@]/g) ?? []).length < 3)) throw new Error("dlp policy: patterns must be up to 50 shapes of 5-60 characters, with # for a digit and @ for a letter, at least three of these and one fixed letter or digit, for example 'KD-######'");
  return { piiInWrites, piiOutbound, terms: [...new Set((terms as string[]).map((t) => t.trim()))], ...(patterns.length ? { patterns: [...new Set(patterns as string[])] } : {}) };
}
/** Org terms found in any string of `v`, on normalized/decoded views, case-insensitively. Returns the count only (never the values). */
export function countTerms(v: unknown, terms: Term[]): number {
  if (!terms.length) return 0;
  const lower = terms.map((t) => (typeof t === 'string' ? normalizeTerm(t) : t));
  let n = 0;
  for (const s of strings(v)) for (const view of inspectText(s).views) { const t = normalizeTerm(view.text); for (const term of lower) if (typeof term === 'string' ? t.includes(term) : term.test(t)) { n++; } }
  return n;
}
function normalizeTerm(s: string): string { return s.toLowerCase().replace(/\s+/g, ' '); }
/** Masks org terms (case-insensitive) inside strings, structure preserved. */
export function redactTerms(v: unknown, terms: Term[]): { value: unknown; redacted: number } {
  if (!terms.length) return { value: v, redacted: 0 };
  let redacted = 0;
  const res = terms.map((t) => typeof t !== 'string' ? new RegExp(t.source, 'gi') : new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+'), 'gi'));
  const walk = (x: unknown, d: number): unknown => {
    if (d > 16) return '[REDACTED:DEPTH]';
    if (typeof x === 'string') {
      let out = x; for (const re of res) out = out.replace(re, () => { redacted++; return '[REDACTED:ORG_TERM]'; });
      if (out === x && countTerms(x, terms)) { redacted++; return '[REDACTED:ENCODED_ORG_TERM]'; }
      return out;
    }
    if (Array.isArray(x)) return x.map((y) => walk(y, d + 1));
    if (x && typeof x === 'object') { const o: Record<string, unknown> = {}; for (const [k, y] of Object.entries(x)) { const hit = countTerms(k, terms); if (hit) redacted++; put(o, hit ? '[REDACTED:ORG_TERM]' : k, walk(y, d + 1)); } return o; }
    return x;
  };
  return { value: walk(v, 0), redacted };
}
