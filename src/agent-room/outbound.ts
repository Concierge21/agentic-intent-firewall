/**
 * Agent room: what may leave to a listed host. The body of a request must be JSON that AIF can read.
 *  - refused: values AIF keeps secret and the owner's confidential files, in any readable form or piece; functions with which the PROVIDER would contact
 *    somebody else (hosted web tools, remote tool servers, contents by address); anything that cannot be inspected;
 *  - replaced by a mark: other credentials, personal data, the organization's terms, and long unreadable data the host did not send itself.
 * What stays possible: an agent can put knowledge into its own words, or cut it into small encoded pieces. No inspection of content prevents that.
 * So the second half of the protection is WHO receives it: the sign-in is AIF's (filter.ts), so nothing reaches somebody else's account.
 */
import { createHash, randomBytes } from 'node:crypto';
import { SENSITIVE_KEY, redactTerms, redactValue } from '../dlp.ts';
import type { Term } from '../dlp.ts';
import { inspectText } from '../normalize.ts';

export class OutboundRefused extends Error { code: string; constructor(code: string, m: string) { super(m); this.code = code; } }
const strip = (s: string) => s.replace(/[^\p{L}\p{N}]/gu, '');
export interface SealedKnown { salt: string; widths: number[]; maybe: string; digests: string[] }
/** 13 bits, only to decide quickly where an exact comparison is worth it. */
const rough = (s: string, from: number, n: number): number => { let h = 0x811c9dc5; for (let i = from; i < from + n; i++) { h = Math.imul(h ^ s.charCodeAt(i), 0x5bd1e995); h ^= h >>> 13; } return (h ^ (h >>> 16)) & 8191; };
/** Finds verbatim pieces of known texts. Short values: every piece of 12 characters, also backwards. Long files: pieces of 24. */
export class Known {
  private short = new Set<string>(); private long = new Set<string>();
  secret(v: string): void { const s = strip(v); if (s.length < 8) return; const w = Math.min(12, s.length); for (const t of [s, [...s].reverse().join('')]) for (let i = 0; i + w <= t.length; i++) this.short.add(t.slice(i, i + w)); this.widths.add(w); }
  private widths = new Set<number>();
  file(v: string): void { const s = strip(v); if (s.length < 24) return this.secret(s); for (let i = 0; i + 24 <= s.length; i += 6) this.long.add(s.slice(i, i + 24)); }
  private sealed?: { salt: string; widths: number[]; maybe: Uint8Array; digests: Set<string> };
  /** The same values in a form that recognises them and does not contain them: for a process that must not hold AIF's keys. */
  seal(): SealedKnown { const salt = randomBytes(16).toString('hex'), maybe = new Uint8Array(1024), digests: string[] = []; for (const p of this.short) { const m = rough(p, 0, p.length); maybe[m >> 3] |= 1 << (m & 7); digests.push(hash(salt + p)); } return { salt, widths: [...this.widths], maybe: Buffer.from(maybe).toString('base64'), digests: digests.sort() }; }
  recognise(k: SealedKnown): void { if (k.digests.length) this.sealed = { salt: k.salt, widths: k.widths, maybe: Buffer.from(k.maybe, 'base64'), digests: new Set(k.digests) }; }
  get empty(): boolean { return !this.short.size && !this.long.size && !this.sealed; }
  in(text: string): 'secret' | 'file' | undefined {
    if (this.empty) return undefined; const s = strip(text);
    for (const w of this.widths) for (let i = 0; i + w <= s.length; i++) if (this.short.has(s.slice(i, i + w))) return 'secret';
    const z = this.sealed; if (z) for (const w of z.widths) for (let i = 0; i + w <= s.length; i++) { const m = rough(s, i, w); if (z.maybe[m >> 3] & (1 << (m & 7)) && z.digests.has(hash(z.salt + s.slice(i, i + w)))) return 'secret'; }
    if (this.long.size) for (let i = 0; i + 24 <= s.length; i++) if (this.long.has(s.slice(i, i + 24))) return 'file'; return undefined;
  }
}
/** Text that carries bytes instead of words: one long run, or lines of an encoded block. */
const OPAQUE = /[A-Za-z0-9+/_=-]{200,}|(?:[A-Za-z0-9+/=]{40,}[\r\n]+){4,}[A-Za-z0-9+/=]*/g;
/** A dividing line: the same few characters again and again, which carry nothing. */
const REPEATS = /^(.{1,8}?)\1+.{0,7}$/;
const hash = (s: string) => createHash('sha256').update(s).digest('base64');
/** Which terms a text was found clean with; another list means looking again. */
const marks = new WeakMap<Term[], string>(); const mark = (t: Term[]): string => { let m = marks.get(t); if (!m) marks.set(t, (m = hash(t.map(String).join('\n')))); return m; };
/** Unreadable data the host itself sent (signatures, encrypted parts) must be sent back unchanged. */
export class Echo {
  private seen = new Map<number, Set<string>>(); private n = 0;
  learn(text: string): void { for (const m of text.matchAll(/[A-Za-z0-9+/_=-]{64,}/g)) { if (this.n >= 50_000) return; let s = this.seen.get(m[0].length); if (!s) this.seen.set(m[0].length, (s = new Set())); s.add(hash(m[0])); this.n++; } }
  has(run: string): boolean { let at = 0; while (at < run.length) { let k = 0; for (const [len, s] of this.seen) if (len > k && at + len <= run.length && s.has(hash(run.slice(at, at + len)))) k = len; if (!k) return false; at += k; } return run.length > 0; }
}
export interface Findings { redacted: Record<string, number> }
const HOSTED = /^(web_?search|web_?fetch|code_execution|code_interpreter|mcp|file_search|image_generation|url_context|google_search|computer_use_preview|shell$|container)/i, TOP = ['mcp_servers', 'web_search_options', 'plugins', 'connectors', 'webhook', 'callback_url', 'context_servers'];
const MEDIA = /^(image|document|file|image_url|input_image|input_file|input_audio|container_upload|audio|video)$/, far = (v: unknown): boolean => (typeof v === 'string' ? /^\s*(https?|ftp|gs|s3|wss?):/i.test(v) : !!v && typeof v === 'object' && Object.values(v).some(far));
/** Requests with which the provider itself would open a connection to a place of the agent's choice. */
export function reachesFurther(b: any): string | undefined {
  if (!b || typeof b !== 'object') return undefined; for (const k of TOP) if (b[k] !== undefined && !(Array.isArray(b[k]) && !b[k].length)) return k;
  if (Array.isArray(b.tools)) for (const t of b.tools) { if (typeof t?.type === 'string' && HOSTED.test(t.type)) return `hosted tool ${t.type.slice(0, 40)}`; if (t && typeof t === 'object' && (t.server_url || t.server_label || t.google_search || t.url_context || t.code_execution || t.googleSearch || t.urlContext || t.codeExecution)) return 'hosted tool'; }
  const walk = (x: any, d: number): string | undefined => {
    if (!x || typeof x !== 'object' || d > 24) return undefined; if (Array.isArray(x)) { for (const y of x) { const r = walk(y, d + 1); if (r) return r; } return undefined; }
    if (typeof x.type === 'string' && MEDIA.test(x.type) && Object.entries(x).some(([k, v]) => k !== 'text' && k !== 'title' && k !== 'context' && far(v))) return 'content by address'; for (const k of ['image_url', 'file_url', 'fileUri', 'file_uri']) if (far(x[k])) return 'content by address';
    if (x.type === 'tool_use' || x.type === 'function_call' || x.type === 'function') return undefined;                  // arguments of the agent's own tools are plain data
    for (const v of Object.values(x)) { const r = walk(v, d + 1); if (r) return r; } return undefined;
  };
  for (const k of ['messages', 'input', 'system', 'contents', 'prompt']) { const r = walk(b[k], 0); if (r) return r; } return undefined;
}
/** One JSON value on its way out. Strings that were clean once are not inspected again: a conversation repeats itself at every request. */
export class Inspector {
  private clean = new Set<string>(); readonly known = new Known(); readonly echo = new Echo();
  private one(s: string, terms: Term[], f: Findings): string {
    if (s.length < 4) return s; const h = hash(mark(terms) + ':' + s); if (this.clean.has(h)) return s; const bump = (t: string, n = 1) => { f.redacted[t] = (f.redacted[t] ?? 0) + n; };
    const own = (x: string) => { for (const v of inspectText(x).views) { const k = this.known.in(v.text); if (k) throw new OutboundRefused(k === 'secret' ? 'AIF_SECRET' : 'CONFIDENTIAL_FILE', k === 'secret' ? 'the request carries a value that only AIF may know' : 'the request carries text of a file the owner marked confidential'); } };
    let out = s.replace(OPAQUE, (m) => { if (REPEATS.test(m) || this.echo.has(m.replace(/[\r\n]/g, ''))) return m; own(m.slice(0, 65_536).replace(/[\r\n]/g, '')); bump('UNREADABLE'); return '[REMOVED BY AIF: unreadable data]'; });
    // what the host sent itself is neither ours nor the agent's: look at everything else
    const rest = out.replace(OPAQUE, ' '); own(rest);
    const r = redactValue(rest), t = redactTerms(r.value, terms); for (const [k, n] of Object.entries(r.counts)) bump(k, n); if (t.redacted) bump('ORG_TERM', t.redacted);
    if (r.redacted || t.redacted) out = t.value as string; else if (out === s) { if (this.clean.size > 100_000) this.clean.clear(); this.clean.add(h); }
    return out;
  }
  text(s: string, terms: Term[]): { text: string; found: Findings } { const f: Findings = { redacted: {} }; return { text: this.one(s, terms, f), found: f }; }
  json(v: unknown, terms: Term[]): { value: unknown; found: Findings } {
    const f: Findings = { redacted: {} }; const pieces = new Map<string, string[]>();                      // short texts, joined per field name: a value cut into many fields
    const walk = (x: unknown, d: number, at = ''): unknown => {
      if (d > 60) throw new OutboundRefused('TOO_DEEP', 'the request is nested too deeply to inspect');
      if (typeof x === 'string') { if (x.length < 64) { const l = pieces.get(at); if (l) l.push(x); else pieces.set(at, [x]); } return this.one(x, terms, f); }
      if (typeof x === 'number') { const r = redactValue(x); if (r.redacted) f.redacted.CREDIT_CARD = (f.redacted.CREDIT_CARD ?? 0) + 1; return r.redacted ? 0 : x; }
      if (Array.isArray(x)) return x.map((y) => walk(y, d + 1, at));
      if (x && typeof x === 'object') { const o: Record<string, unknown> = {}; for (const [k, y] of Object.entries(x)) { const n = this.one(k, terms, f); if (Object.hasOwn(o, n)) throw new OutboundRefused('AMBIGUOUS', 'two names became the same after inspection'); Object.defineProperty(o, n, { value: SENSITIVE_KEY.test(k) && (typeof y === 'string' || typeof y === 'number') && y !== '' ? ((f.redacted.KEY = (f.redacted.KEY ?? 0) + 1), '[REDACTED:KEY]') : walk(y, d + 1, k), enumerable: true, writable: true, configurable: true }); } return o; }
      return x;
    };
    const value = walk(v, 0); for (const l of pieces.values()) if (l.length > 1 && this.known.in(l.join('')) === 'secret') throw new OutboundRefused('AIF_SECRET', 'the request carries a value that only AIF may know, in pieces'); return { value, found: f };
  }
}
