import net from 'node:net';
import { textViews } from './normalize.ts';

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
const PATTERNS: Pattern[] = [
  { type: 'PRIVATE_KEY', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { type: 'API_SECRET', re: /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{30,}\b|\bxox[abp]-[A-Za-z0-9-]{10,}\b/g },
  // Completion C1: bearer-style tokens and inline password assignments are secrets
  { type: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { type: 'PASSWORD_ASSIGNMENT', re: /\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*[^\s,;'"]{6,}/gi },
  { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'CREDIT_CARD', re: /\b(?:\d[ -]?){13,19}\b/g, validate: luhn },
  { type: 'IBAN', re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b/g, validate: ibanOk },
  { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
];
const SECRET_TYPES = new Set(['PRIVATE_KEY', 'API_SECRET', 'JWT', 'PASSWORD_ASSIGNMENT']);

export interface DlpScan { counts: Record<string, number>; hasSecrets: boolean; hasPii: boolean; /** Completion C1: something sensitive was only visible after normalization or decoding */ encoded: boolean; encodedTypes: string[] }
function strings(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 8) return out;
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out, depth + 1));
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); strings(x, out, depth + 1); }
  return out;
}
function matchTypes(s: string): Record<string, number> {
  const c: Record<string, number> = {};
  for (const p of PATTERNS) for (const m of s.matchAll(p.re)) { if (p.validate && !p.validate(m[0])) continue; c[p.type] = (c[p.type] ?? 0) + 1; }
  return c;
}
export function scanValue(v: unknown): DlpScan {
  const counts: Record<string, number> = {}; const encodedTypes = new Set<string>();
  for (const s of strings(v)) {
    const direct = matchTypes(s);
    for (const [t, n] of Object.entries(direct)) counts[t] = (counts[t] ?? 0) + n;
    for (const view of textViews(s).slice(1)) {           // views beyond the raw string: normalized, de-obfuscated, decoded
      for (const t of Object.keys(matchTypes(view.text))) if (!direct[t]) { encodedTypes.add(t); counts[t] = (counts[t] ?? 0) + 1; }
    }
  }
  const types = Object.keys(counts);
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
const SENSITIVE_KEY = /^(?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|authorization|ssn|social[_-]?security(?:[_-]?number)?|card[_-]?number|cc[_-]?number|cvv|cvc|iban|account[_-]?number|private[_-]?key)$/i;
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
  const walk = (x: unknown, d: number, key?: string): unknown => {
    if (d > 16) { bump('DEPTH'); return '[REDACTED:DEPTH]'; }
    if (key !== undefined && SENSITIVE_KEY.test(key) && x !== null && x !== undefined && typeof x !== 'object') { bump('KEY'); return '[REDACTED:KEY]'; }
    if (typeof x === 'string') {
      const direct = matchTypes(x);
      for (const view of textViews(x).slice(1)) {
        const hidden = Object.keys(matchTypes(view.text)).filter((t) => !direct[t]);
        if (hidden.length) { bump('ENCODED_' + hidden[0]); return `[REDACTED:ENCODED_${hidden[0]}]`; }
      }
      if (!Object.keys(direct).length) return x;
      for (const [t, n] of Object.entries(direct)) { counts[t] = (counts[t] ?? 0) + n; redacted += n; }
      return maskText(x);
    }
    if (Array.isArray(x)) return x.map((y) => walk(y, d + 1));
    if (x && typeof x === 'object') { const o: Record<string, unknown> = {}; for (const [k, y] of Object.entries(x)) o[k] = walk(y, d + 1, k); return o; }
    return x;
  };
  return { value: walk(v, depth), counts, redacted };
}

/* ---------- SSRF guard (syntactic; see README limitation on DNS rebinding) ---------- */
function privateV4(h: string): boolean {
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
function privateV6(h: string): boolean {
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
}
export const DEFAULT_DLP_POLICY: DlpPolicy = Object.freeze({ piiInWrites: 'approve', piiOutbound: 'approve', terms: [] }) as DlpPolicy;
export function validateDlpPolicy(raw: unknown): DlpPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('dlp policy must be an object');
  const r = raw as Record<string, unknown>;
  for (const k of Object.keys(r)) if (!['piiInWrites', 'piiOutbound', 'terms'].includes(k)) throw new Error(`dlp policy: unknown field '${k}'`);
  const piiInWrites = (r.piiInWrites ?? 'approve') as DlpPolicy['piiInWrites'];
  const piiOutbound = (r.piiOutbound ?? 'approve') as DlpPolicy['piiOutbound'];
  if (!['allow', 'approve', 'block'].includes(piiInWrites)) throw new Error("dlp policy: piiInWrites must be 'allow', 'approve' or 'block'");
  if (!['approve', 'block'].includes(piiOutbound)) throw new Error("dlp policy: piiOutbound must be 'approve' or 'block'");
  const terms = r.terms ?? [];
  if (!Array.isArray(terms) || terms.length > 200 || terms.some((t) => typeof t !== 'string' || t.trim().length < 3 || t.length > 100)) throw new Error('dlp policy: terms must be up to 200 strings of 3-100 characters');
  return { piiInWrites, piiOutbound, terms: [...new Set((terms as string[]).map((t) => t.trim()))] };
}
/** Org terms found in any string of `v`, on normalized/decoded views, case-insensitively. Returns the count only (never the values). */
export function countTerms(v: unknown, terms: string[]): number {
  if (!terms.length) return 0;
  const lower = terms.map((t) => normalizeTerm(t));
  let n = 0;
  for (const s of strings(v)) for (const view of textViews(s)) { const t = normalizeTerm(view.text); for (const term of lower) if (t.includes(term)) { n++; } }
  return n;
}
function normalizeTerm(s: string): string { return s.toLowerCase().replace(/\s+/g, ' '); }
/** Masks org terms (case-insensitive) inside strings, structure preserved. */
export function redactTerms(v: unknown, terms: string[]): { value: unknown; redacted: number } {
  if (!terms.length) return { value: v, redacted: 0 };
  let redacted = 0;
  const res = terms.map((t) => new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+'), 'gi'));
  const walk = (x: unknown, d: number): unknown => {
    if (d > 16) return '[REDACTED:DEPTH]';
    if (typeof x === 'string') {
      let out = x; for (const re of res) out = out.replace(re, () => { redacted++; return '[REDACTED:ORG_TERM]'; });
      if (out === x && countTerms(x, terms)) { redacted++; return '[REDACTED:ENCODED_ORG_TERM]'; }
      return out;
    }
    if (Array.isArray(x)) return x.map((y) => walk(y, d + 1));
    if (x && typeof x === 'object') { const o: Record<string, unknown> = {}; for (const [k, y] of Object.entries(x)) o[k] = walk(y, d + 1); return o; }
    return x;
  };
  return { value: walk(v, 0), redacted };
}
