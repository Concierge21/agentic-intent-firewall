/**
 * Agent room: the only way out. The agent asks for a tunnel to a listed host; AIF opens the encryption (certs.ts), so every single request is checked
 * against the owner's rules for that host, inspected (outbound.ts), signed in by AIF, and only then sent, over a new encrypted connection.
 * A listed host is no free pass: exact requests, JSON only, limited size and pace, no sign-in and no headers of the agent's choice.
 */
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import zlib from 'node:zlib';
import type { Duplex } from 'node:stream';
import { linkLocal, termsOf } from '../dlp.ts';
import { publicAddress, validateDestination } from '../egress.ts';
import type { Resolver } from '../egress.ts';
import { AifError } from '../types.ts';
import { roomCa } from './certs.ts';
import type { HostRule } from './config.ts';
import { Inspector, OutboundRefused, reachesFurther } from './outbound.ts';

export interface Leaving { host: string; method: string; path: string; bytes: number; redacted: Record<string, number>; refused?: string }
export interface FilterOptions {
  hosts: HostRule[]; upstream?: string; resolver?: Resolver;
  /** Asked before every request; returns the organization's terms. It throws when the agent may not act any more. */
  permit: () => Promise<{ terms: string[]; patterns?: string[] }>;
  /** Told about every request, sent or refused. A request is sent only after this has been written down. */
  record: (l: Leaving) => Promise<void>; max?: number;
}
const PASS = new Set(['accept', 'content-type', 'anthropic-version', 'anthropic-beta', 'openai-beta']);
const QUERY_SIGNIN = /key|token|secret|auth|sign|passw|credential/i;
const deny = (code: string, m: string): never => { throw new OutboundRefused(code, m); };
/** 'POST /v1/messages' or 'GET /v1/models/*': '*' stands for one part of the path. */
export function ruleAllows(rules: string[], method: string, path: string): boolean {
  const have = path.split('/'); return rules.some((r) => { const [m, p] = r.split(' '); const want = p.split('/'); return m === method && want.length === have.length && want.every((w, i) => (w === '*' ? /^[A-Za-z0-9._:-]{1,100}$/.test(have[i]) && !/^\.+$/.test(have[i]) : w === have[i])); });
}
export function createFilter(o: FilterOptions): { server: http.Server; ca: string; inspector: Inspector } {
  const ca = roomCa(), inspector = new Inspector(); const where = new WeakMap<object, HostRule>(); const pace = new Map<HostRule, number[]>();
  const target = (raw: string): HostRule | undefined => { const m = /^([A-Za-z0-9.-]{1,253}):(\d{1,5})$/.exec(raw); return m ? o.hosts.find((h) => h.host === m[1].toLowerCase().replace(/\.+$/, '') && h.port === Number(m[2])) : undefined; };
  /** A socket to the host itself: pinned address, or through the owner's proxy. */
  const dial = async (h: HostRule): Promise<net.Socket> => {
    const connect = (host: string, port: number) => new Promise<net.Socket>((ok, no) => { const s = net.connect({ host, port }); const t = setTimeout(() => s.destroy(new Error('timeout')), 15_000); s.once('error', (e) => { clearTimeout(t); no(e); }); s.once('connect', () => { clearTimeout(t); ok(s); }); });
    if (!o.upstream) { const allowed = (a: string, f: 4 | 6) => (h.allowPrivateNetwork ? !linkLocal(a) : publicAddress(a, f)); return connect((await validateDestination(`https://${h.host}:${h.port}/`, { allowHosts: [h.host], resolver: h.address ? async () => [{ address: h.address!, family: net.isIP(h.address!) as 4 | 6 }] : o.resolver, addressAllowed: allowed })).address, h.port); }
    const u = new URL(o.upstream);
    return new Promise((ok, no) => { const r = http.request({ host: u.hostname, port: u.port || 80, method: 'CONNECT', path: `${h.host}:${h.port}`, timeout: 15_000, headers: { host: `${h.host}:${h.port}`, ...(u.username ? { 'proxy-authorization': 'Basic ' + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString('base64') } : {}) } });
      r.on('connect', (a, s, head) => { if (a.statusCode !== 200) { s.destroy(); return no(new Error(`the proxy answered ${a.statusCode}`)); } if (head.length) s.unshift(head); ok(s); }); r.on('response', () => { r.destroy(); no(new Error('the proxy refused')); }); r.on('timeout', () => r.destroy(new Error('timeout'))); r.on('error', no); r.end(); });
  };
  const read = (q: http.IncomingMessage, max: number) => new Promise<Buffer>((ok, no) => { const b: Buffer[] = []; let n = 0; q.on('data', (d: Buffer) => { n += d.length; if (n > max) { no(new OutboundRefused('TOO_LARGE', `more than ${max} bytes`)); q.pause(); return; } b.push(d); }); q.on('end', () => ok(Buffer.concat(b))); q.on('error', no); });
  const unpack = (b: Buffer, enc: string | undefined, max: number): Buffer => { if (!enc || enc === 'identity') return b; const f = { gzip: zlib.gunzipSync, br: zlib.brotliDecompressSync, deflate: zlib.inflateSync, zstd: (zlib as any).zstdDecompressSync }[enc]; try { if (f) return f(b, { maxOutputLength: max }); } catch { /* below */ } return deny('UNREADABLE', 'the request cannot be unpacked'); };

  const inner = http.createServer({ maxHeaderSize: 32 * 1024 }, (q, r) => void (async () => {
    const h = where.get(q.socket)!; const raw = q.url ?? ''; const l: Leaving = { host: h.host, method: q.method ?? '', path: raw.split('?')[0].slice(0, 120), bytes: 0, redacted: {} }; let told = false;
    try {
      const terms = termsOf(await o.permit());
      const said = String(q.headers.host ?? '').toLowerCase(); if (said !== h.host && said !== `${h.host}:${h.port}`) deny('OTHER_HOST', 'the request names another host than the connection');
      const [p, query] = [raw.split('?')[0], raw.includes('?') ? raw.slice(raw.indexOf('?') + 1) : '']; if (!/^\/[A-Za-z0-9._~:/-]*$/.test(p) || p.includes('//') || !ruleAllows(h.requests, l.method, p)) deny('NOT_LISTED', `'${l.method} ${l.path}' is not one of the listed requests`);
      const now = Date.now(), times = (pace.get(h) ?? []).filter((t) => t > now - 60_000); if (times.length >= h.maxRequestsPerMinute) deny('TOO_MANY', `more than ${h.maxRequestsPerMinute} requests in a minute`); times.push(now); pace.set(h, times);
      if (query.length > 500) deny('TOO_LARGE', 'the query is too long'); for (const [k, v] of new URLSearchParams(query)) if (QUERY_SIGNIN.test(k)) deny('OWN_SIGN_IN', 'a sign-in in the address is not allowed'); else { const c = inspector.json({ [k]: v }, terms); if (Object.keys(c.found.redacted).length) deny('SENSITIVE', 'the address carries sensitive data'); }
      const headers: Record<string, string> = {}; for (const [k, v] of Object.entries(q.headers)) if ((PASS.has(k) || h.headers.includes(k)) && typeof v === 'string') { if (v.length > 500 || !/^[\x20-\x7e]*$/.test(v) || Object.keys(inspector.text(v, terms).found.redacted).length) deny('SENSITIVE', `the header ${k} carries too much or sensitive data`); headers[k] = v; }
      let body = unpack(await read(q, h.maxRequestBytes), q.headers['content-encoding'], h.maxRequestBytes);
      if (body.length) {
        if (!/^application\/json\b/i.test(String(q.headers['content-type'] ?? ''))) deny('UNREADABLE', 'only JSON can be inspected'); let v: unknown; try { v = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body)); } catch { deny('UNREADABLE', 'the request is not valid JSON'); }
        const further = reachesFurther(v); if (further) deny('REACHES_FURTHER', `the provider would contact others for the agent (${further})`);
        const c = inspector.json(v, terms); l.redacted = c.found.redacted; body = Buffer.from(JSON.stringify(c.value));                                   // written anew: nothing hides in duplicate names or odd spelling
      }
      l.bytes = body.length; if (h.credential) headers[h.credential.header] = h.credential.prefix + h.credential.value; told = true; await o.record(l);
      // no "agent" here: with one, Node would look the name up again and connect by itself
      const s = await dial(h); const up = https.request({ host: h.host, port: h.port, method: l.method, path: raw, servername: h.host, headers: { ...headers, host: h.port === 443 ? h.host : `${h.host}:${h.port}`, 'user-agent': 'aif-agent-room', 'accept-encoding': 'identity', ...(body.length || l.method !== 'GET' ? { 'content-length': String(body.length) } : {}) }, createConnection: () => tls.connect({ socket: s, servername: h.host, ca: h.ca, ALPNProtocols: ['http/1.1'] }) } as https.RequestOptions);
      up.on('error', () => { if (!r.headersSent) answer(r, 502, 'UNREACHABLE', `${h.host} could not be reached`); else r.destroy(); }); r.on('close', () => up.destroy());
      up.on('response', (a) => {
        const keep: Record<string, string | string[]> = {}; for (const [k, v] of Object.entries(a.headers)) if (v !== undefined && !/^(connection|keep-alive|proxy-.*|transfer-encoding|upgrade|alt-svc|set-cookie|strict-transport-security)$/.test(k)) keep[k] = v;
        r.writeHead(a.statusCode ?? 502, keep); let tail = ''; a.on('data', (d: Buffer) => { tail += d.toString('latin1'); if (tail.length > 65_536) { const cut = tail.lastIndexOf('"'); if (cut > 0) { inspector.echo.learn(tail.slice(0, cut)); tail = tail.slice(cut); } else if (tail.length > 8_000_000) tail = ''; } if (!r.write(d)) { a.pause(); r.once('drain', () => a.resume()); } });
        a.on('end', () => { inspector.echo.learn(tail); r.end(); }); a.on('error', () => r.destroy());
      });
      up.end(body);
    } catch (e) {
      const x = e instanceof OutboundRefused ? e : e instanceof AifError && /^(FORBIDDEN|UNAUTHENTICATED|NOT_FOUND|ORG_SUSPENDED|(AGENT|SESSION|PRINCIPAL|CREDENTIAL)_\w+)$/.test(e.code) ? new OutboundRefused('NOT_PERMITTED', e.message) : undefined; if (!told) await o.record({ ...l, refused: x?.code ?? 'ERROR' }).catch(() => {});
      answer(r, x ? 403 : 502, x?.code ?? 'FAILED_CLOSED', x?.message ?? 'AIF did not send the request'); q.resume();
    }
  })());
  const answer = (r: http.ServerResponse, status: number, code: string, message: string) => { if (r.headersSent || r.destroyed) { r.destroy(); return; } r.writeHead(status, { 'content-type': 'application/json', connection: 'close' }).end(JSON.stringify({ type: 'error', error: { type: 'permission_error', code: 'AIF_' + code, message: `AIF: ${message}` } })); };
  inner.on('upgrade', (_q, s: Duplex) => s.destroy()); inner.on('clientError', (_e, s: Duplex) => s.destroy()); inner.requestTimeout = 120_000;

  const s = http.createServer((q, r) => { void o.record({ host: String(q.url).slice(0, 200), method: q.method ?? '', path: '', bytes: 0, redacted: {}, refused: 'NOT_ENCRYPTED' }).catch(() => {}); q.resume(); r.writeHead(403).end('AIF: only https to listed hosts\n'); });
  s.on('connect', (q, c, head) => {
    c.on('error', () => c.destroy()); const h = target(q.url ?? '');
    if (!h) { void o.record({ host: String(q.url).slice(0, 200), method: 'CONNECT', path: '', bytes: 0, redacted: {}, refused: 'NOT_LISTED' }).catch(() => {}); c.end('HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n'); return; }
    c.write('HTTP/1.1 200 OK\r\n\r\n'); if (head.length) c.unshift(head); const t = new tls.TLSSocket(c as net.Socket, { isServer: true, secureContext: tls.createSecureContext({ ...ca.forHost(h.host), minVersion: 'TLSv1.2' }), ALPNProtocols: ['http/1.1'] }); t.on('error', () => t.destroy()); where.set(t, h); inner.emit('connection', t);
  });
  s.maxConnections = o.max ?? 128; return { server: s, ca: ca.ca, inspector };
}
