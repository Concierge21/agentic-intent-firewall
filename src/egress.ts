/**
 * Session 3 (criterion 9): an EGRESS CLIENT that validates the connection it actually makes, for adapters whose destination is
 * chosen by (or derived from) agent input. Closes the gaps of the syntactic check (isSafeUrl):
 *  - DNS: the hostname is resolved by AIF; EVERY answer must be a public address (one private answer = refused: mixed
 *    answers are a rebinding technique); IPv4-mapped / NAT64 / 6to4 / Teredo forms embedding private v4 are refused.
 *  - Rebinding / TOCTOU: the connection is PINNED to the validated address (custom lookup), so a second, different resolution
 *    can never be used for the connection itself. TLS still verifies the certificate against the hostname (SNI = hostname).
 *  - Redirects: never followed automatically; each hop's Location is re-validated (allowlist + DNS + pin), at most maxRedirects.
 *  - Allowlist: the host must be allowed by the caller's org allowlist (exact name or a "*.domain" suffix); deny by default.
 * Bounded: timeout, response size cap. What it cannot do: protect a destination that is public but malicious and allowlisted,
 * or connections made by adapters that do not use it.
 */
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { privateV4, privateV6 } from './dlp.ts';
import { AdapterRejected } from './adapters.ts';
import { withPermit } from './netguard.ts';
import type { Adapter, AdapterContext } from './adapters.ts';

export type Resolver = (host: string) => Promise<Array<{ address: string; family: 4 | 6 }>>;
export interface EgressOptions {
  allowHosts: string[]; resolver?: Resolver; maxRedirects?: number; timeoutMs?: number; maxBytes?: number;
  /** Address policy (default: public addresses only). Tests may narrow or widen it explicitly; production never needs to. */
  addressAllowed?: (address: string, family: 4 | 6) => boolean;
}
export class EgressRefused extends Error { code: string; afterConnect = false; constructor(code: string, msg: string) { super(msg); this.code = code; } }
export interface EgressResponse { status: number; headers: Record<string, string>; body: string; finalUrl: string; connectedTo: string[] }

const defaultResolver: Resolver = async (h) => (await dns.promises.lookup(h, { all: true, verbatim: true })) as any;
export const publicAddress = (a: string, f: 4 | 6) => (f === 4 ? !privateV4(a) : !privateV6(a));
export function hostAllowed(host: string, allow: string[]): boolean {
  const h = host.toLowerCase().replace(/\.+$/, '');
  return allow.some((p) => { const q = p.toLowerCase(); return q.startsWith('*.') ? h.endsWith(q.slice(1)) && h.length > q.length - 1 : h === q; });
}

/** Validates one hop and returns the pinned address to connect to. */
export async function validateDestination(raw: string, o: EgressOptions): Promise<{ url: URL; address: string; family: 4 | 6 }> {
  let url: URL; try { url = new URL(raw); } catch { throw new EgressRefused('EGRESS_BAD_URL', 'unparseable URL'); }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new EgressRefused('EGRESS_SCHEME', `scheme ${url.protocol} is not allowed`);
  if (url.username || url.password) throw new EgressRefused('EGRESS_CREDENTIALS_IN_URL', 'credentials in URL');
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostAllowed(host, o.allowHosts)) throw new EgressRefused('EGRESS_NOT_ALLOWLISTED', `destination ${host} is not on the allowlist`);
  const allowed = o.addressAllowed ?? publicAddress;
  let answers: Array<{ address: string; family: 4 | 6 }>;
  const lit = net.isIP(host);
  if (lit) answers = [{ address: host, family: lit as 4 | 6 }];
  else { try { answers = await (o.resolver ?? defaultResolver)(host); } catch (e) { throw new EgressRefused('EGRESS_DNS_FAILED', `cannot resolve ${host}: ${(e as Error).message}`); } }
  if (!answers.length) throw new EgressRefused('EGRESS_DNS_FAILED', `no address for ${host}`);
  const bad = answers.filter((a) => !allowed(a.address, a.family));
  if (bad.length) throw new EgressRefused('EGRESS_PRIVATE_ADDRESS', `${host} resolves to a non-public address (${bad.map((b) => b.address).join(', ')}); refused`);
  return { url, address: answers[0].address, family: answers[0].family };
}

export async function egressFetch(raw: string, init: { method?: string; headers?: Record<string, string>; body?: string; signal?: AbortSignal }, o: EgressOptions): Promise<EgressResponse> {
  const max = o.maxRedirects ?? 3; const connectedTo: string[] = []; let current = raw; let method = init.method ?? 'GET'; let body = init.body;
  for (let hop = 0; ; hop++) {
    let v: Awaited<ReturnType<typeof validateDestination>>;
    try { v = await validateDestination(current, o); } catch (e) { if (e instanceof EgressRefused) e.afterConnect = hop > 0; throw e; }
    const { url, address, family } = v;
    connectedTo.push(address);
    const res = await new Promise<{ status: number; headers: Record<string, string>; body: string }>((ok, err) => {
      const lib = url.protocol === 'https:' ? https : http;
      const req = withPermit(url.hostname, Number(url.port || (url.protocol === 'https:' ? 443 : 80)), () => lib.request(url, {
        method, headers: { ...(init.headers ?? {}), ...(body ? { 'content-length': String(Buffer.byteLength(body)) } : {}) },
        lookup: (_h: string, lo: any, cb: (e: Error | null, a: any, f?: number) => void) => (lo?.all ? cb(null, [{ address, family }]) : cb(null, address, family)),   // PINNED
        servername: url.protocol === 'https:' ? url.hostname : undefined, signal: init.signal, timeout: o.timeoutMs ?? 10_000,
      } as any, (r) => {
        let n = 0; const chunks: Buffer[] = [];
        r.on('data', (c: Buffer) => { n += c.length; if (n > (o.maxBytes ?? 1_000_000)) { req.destroy(new EgressRefused('EGRESS_RESPONSE_TOO_LARGE', 'response too large')); return; } chunks.push(c); });
        r.on('end', () => ok({ status: r.statusCode ?? 0, headers: Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k, String(v)])), body: Buffer.concat(chunks).toString('utf8') }));
        r.on('error', err);
      }));
      req.on('timeout', () => req.destroy(new Error('egress timeout'))); req.on('error', err);
      if (body) req.write(body); req.end();
    });
    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      if (hop >= max) throw new EgressRefused('EGRESS_TOO_MANY_REDIRECTS', `more than ${max} redirects`);
      current = new URL(res.headers.location, url).toString();          // the next hop is validated from scratch
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) { method = 'GET'; body = undefined; }
      continue;
    }
    return { ...res, finalUrl: url.toString(), connectedTo };
  }
}

/** A network-tool adapter (e.g. fetch_url) whose connections go ONLY through egressFetch with the org's allowlist. */
export class EgressFetchAdapter implements Adapter {
  name: string; mode = 'live' as const; private allowFor: (orgId: string) => string[]; private o: Omit<EgressOptions, 'allowHosts'>;
  constructor(name: string, allowFor: (orgId: string) => string[], o: Omit<EgressOptions, 'allowHosts'> = {}) { this.name = name; this.allowFor = allowFor; this.o = o; }
  async execute(_tool: string, args: Record<string, unknown>, ctx: AdapterContext): Promise<unknown> {
    try {
      const r = await egressFetch(String(args.url ?? ''), { signal: ctx.signal }, { ...this.o, allowHosts: this.allowFor(ctx.orgId) });
      return { status: r.status, finalUrl: r.finalUrl, body: r.body.slice(0, 20_000) };
    } catch (e) {
      // refused before any connection: provably nothing happened. After a redirect hop: an earlier hop WAS contacted.
      if (e instanceof EgressRefused && !e.afterConnect) throw new AdapterRejected(`${e.code}: ${e.message}`);
      throw e;
    }
  }
  validateResult(r: unknown): boolean { return r !== null && typeof r === 'object'; }
}
