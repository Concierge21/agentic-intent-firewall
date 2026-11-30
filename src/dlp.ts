import net from 'node:net';

interface Pattern { type: string; re: RegExp; validate?: (m: string) => boolean }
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
  { type: 'SSN', re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: 'CREDIT_CARD', re: /\b(?:\d[ -]?){13,19}\b/g, validate: luhn },
  { type: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
];
const SECRET_TYPES = new Set(['PRIVATE_KEY', 'API_SECRET']);

export interface DlpScan { counts: Record<string, number>; hasSecrets: boolean; hasPii: boolean }

function strings(v: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 8) return out;
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out, depth + 1));
  else if (v && typeof v === 'object') Object.values(v).forEach((x) => strings(x, out, depth + 1));
  return out;
}
export function scanValue(v: unknown): DlpScan {
  const counts: Record<string, number> = {};
  for (const s of strings(v)) {
    for (const p of PATTERNS) {
      for (const m of s.matchAll(p.re)) {
        if (p.validate && !p.validate(m[0])) continue;
        counts[p.type] = (counts[p.type] ?? 0) + 1;
      }
    }
  }
  const types = Object.keys(counts);
  return { counts, hasSecrets: types.some((t) => SECRET_TYPES.has(t)), hasPii: types.some((t) => !SECRET_TYPES.has(t)) };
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
