/**
 * The front door. Two listeners, both on 127.0.0.1, told apart by the PORT a request arrives on, never by its headers:
 *   local    what the owner opens in the browser of this computer
 *   remote   what a tunnel program connects to; it exists only while remote access is on
 * Behind both is the unchanged dashboard server (fixed API allowlist, one write route) and behind that the unchanged AIF API,
 * which authenticates every administrator and makes every decision. The gate can only take access away: it has no AIF
 * credentials, adds none, and never answers for AIF when AIF is not there.
 */
import http from 'node:http';
import { isIP } from 'node:net';
import { withPermit } from '../netguard.ts';
import fs from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { TokenBuckets } from '../http/ratelimit.ts';
import type { Devices, Device } from './devices.ts';
import type { HostLogs } from './logs.ts';

export type Side = 'local' | 'remote';
export interface ApiCall { side: Side; method: string; path: string; body: any; owner: boolean; control: boolean; device?: Device; ip: string; setCookie: (c: string) => void }
export type ApiReply = { status: number; data?: unknown; error?: { code: string; message: string } };
export interface RemoteAccess { origin: string; clientIpHeader: string; identityHeader?: string; allowedLogins: string[] }
export interface GateOptions {
  publicDir: string; gateToken: string; instanceSecret: string; devices: Devices; logs: HostLogs;
  dashboardPort: () => number | null;                 // null: the dashboard or AIF is not available right now
  unavailable: () => string;                          // honest reason shown instead of a page
  api: (c: ApiCall) => Promise<ApiReply>;
  isOwner: (cookie: string | undefined) => boolean; isControl: (header: unknown) => boolean;
  rate?: { ipPerMinute?: number; globalPerMinute?: number; pairPerMinute?: number; pairPerIpPerMinute?: number };
}
const HEADERS: Record<string, string> = {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'cross-origin-opener-policy': 'same-origin',
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};
const HSTS = { 'strict-transport-security': 'max-age=31536000' };
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
/** Reachable through the tunnel by a device that is not paired. Nothing else is. */
const UNPAIRED: Record<string, string> = { '/host/pair': 'pair.html', '/pair.js': 'pair.js', '/styles.css': 'styles.css' };
export const DEVICE_COOKIE = '__Host-aif_device', OWNER_COOKIE = 'aif_owner';
const cookieOf = (req: http.IncomingMessage, name: string): string | undefined => { for (const p of String(req.headers.cookie ?? '').split(';')) { const i = p.indexOf('='); if (i > 0 && p.slice(0, i).trim() === name) return p.slice(i + 1).trim(); } return undefined; };
const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const pingAnswer = (secret: string, nonce: string): string => createHmac('sha256', secret).update('aif-host-ping|' + nonce).digest('hex');

export class Gate {
  private o: GateOptions; private local?: http.Server; private remoteSrv?: http.Server; private access: RemoteAccess | null = null;
  private ipB: TokenBuckets; private allB: TokenBuckets; private pairB: TokenBuckets; private pairIpB: TokenBuckets;
  constructor(o: GateOptions) {
    this.o = o; const r = o.rate ?? {};
    this.ipB = new TokenBuckets({ perMinute: r.ipPerMinute ?? 300, burst: Math.ceil((r.ipPerMinute ?? 300) / 3) }); this.allB = new TokenBuckets({ perMinute: r.globalPerMinute ?? 1200, burst: Math.ceil((r.globalPerMinute ?? 1200) / 3) }); this.pairB = new TokenBuckets({ perMinute: r.pairPerMinute ?? 30, burst: r.pairPerMinute ?? 30 }); this.pairIpB = new TokenBuckets({ perMinute: r.pairPerIpPerMinute ?? 6, burst: r.pairPerIpPerMinute ?? 6 });
  }
  private server(side: Side): http.Server {
    const s = http.createServer({ maxHeaderSize: 16 * 1024, headersTimeout: 10_000, requestTimeout: 30_000 }, (q, r) => { void (side === 'local' ? this.onLocal(q, r) : this.onRemote(q, r)).catch(() => { if (!r.headersSent) this.fail(r, 500, 'INTERNAL', 'the front door had a problem with this request', side); else r.destroy(); }); });
    s.maxConnections = side === 'local' ? 200 : 100; s.on('upgrade', (_q, sock) => sock.destroy()); return s;
  }
  private listen(s: http.Server, port: number): Promise<number> { return new Promise((ok, no) => { s.once('error', no); s.listen(port, '127.0.0.1', () => { s.off('error', no); ok((s.address() as any).port); }); }); }
  async openLocal(port: number, tries = 10): Promise<number> {
    for (let i = 0; ; i++) { const s = this.server('local'); try { const p = await this.listen(s, port + i); this.local = s; return p; } catch (e) { if ((e as any).code !== 'EADDRINUSE' || i + 1 >= tries || port === 0) throw e; } }
  }
  localPort(): number { return (this.local?.address() as any)?.port ?? 0; }

  /** Starts listening for the tunnel. Requests are refused until allowRemote() names the one address they must be for. */
  async openRemote(port: number): Promise<number> { this.closeRemote(); const s = this.server('remote'); const p = await this.listen(s, port); this.remoteSrv = s; return p; }
  allowRemote(a: RemoteAccess): void { if (!this.remoteSrv) throw new Error('remote listener is not open'); this.access = a; }
  /** Immediate: access is refused from this line on, open connections are cut, the port is closed. Does not depend on the tunnel program. */
  closeRemote(): void { this.access = null; const s = this.remoteSrv; this.remoteSrv = undefined; if (s) { s.close(); s.closeAllConnections(); } }
  remoteOpen(): boolean { return !!this.access; }
  async close(): Promise<void> { this.closeRemote(); const s = this.local; this.local = undefined; if (s) await new Promise<void>((r) => { s.close(() => r()); s.closeAllConnections(); }); }

  /* ---------------- requests ---------------- */
  private head(side: Side, extra: Record<string, string> = {}): Record<string, string> { return { ...HEADERS, ...(side === 'remote' ? HSTS : {}), ...extra }; }
  private json(r: http.ServerResponse, status: number, body: unknown, side: Side, extra: Record<string, string> = {}): number { r.writeHead(status, this.head(side, { 'content-type': 'application/json; charset=utf-8', ...extra })).end(JSON.stringify(body)); return status; }
  private fail(r: http.ServerResponse, status: number, code: string, message: string, side: Side, extra: Record<string, string> = {}): number { return this.json(r, status, { ok: false, error: { code, message } }, side, extra); }
  private file(r: http.ServerResponse, name: string, side: Side): number { const b = fs.readFileSync(path.join(this.o.publicDir, name)); r.writeHead(200, this.head(side, { 'content-type': TYPES[path.extname(name)] })).end(b); return 200; }

  private async onLocal(q: http.IncomingMessage, r: http.ServerResponse): Promise<void> {
    const port = this.localPort(); const host = String(q.headers.host ?? '');
    // Another web site cannot reach AIF by pointing its own name at 127.0.0.1 (DNS rebinding)...
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) { this.fail(r, 421, 'WRONG_HOST', `open AIF at http://127.0.0.1:${port}`, 'local'); return; }
    // ...and a tunnel pointed at this port by mistake is not treated as the owner.
    if (Object.keys(q.headers).some((h) => /^(x-forwarded-|forwarded$|cf-|tailscale-|x-real-ip$|via$)/.test(h))) { this.o.logs.security('forwarded-request-on-local-port', { ip: q.socket.remoteAddress ?? '' }); this.fail(r, 403, 'LOCAL_ONLY', 'this address is for this computer only', 'local'); return; }
    const p = pathOf(q); if (p === null) { this.fail(r, 400, 'BAD_REQUEST', 'invalid address', 'local'); return; }
    if (p === '/host' ) { r.writeHead(302, this.head('local', { location: '/host/' })).end(); return; }
    if (p === '/host/' && q.method === 'GET') { this.file(r, 'host.html', 'local'); return; }
    const staticJs = /^\/(styles\.css|[a-z-]+\.js)$/.exec(p); if (staticJs && q.method === 'GET' && fs.existsSync(path.join(this.o.publicDir, staticJs[1]))) { this.file(r, staticJs[1], 'local'); return; }   // the status page must load when the dashboard server is down
    if (p.startsWith('/host/api/')) { await this.hostApi(q, r, p, { side: 'local', ip: '127.0.0.1', owner: this.o.isOwner(cookieOf(q, OWNER_COOKIE)), control: this.o.isControl(q.headers['x-aif-control']) }, `http://${host}`); return; }
    await this.forward(q, r, '127.0.0.1', host, `http://${host}`, 'local');
  }

  private async onRemote(q: http.IncomingMessage, r: http.ServerResponse): Promise<void> {
    const t0 = Date.now(); const a = this.access; const now = Date.now();
    if (!a) { q.socket.destroy(); return; }
    const raw = String(q.headers[a.clientIpHeader] ?? '').split(',').pop()!.trim(); const ip = isIP(raw) ? raw : 'unknown';
    const p = pathOf(q); let device: Device | undefined;
    r.on('close', () => this.o.logs.access({ method: q.method ?? '', path: p ?? '(invalid)', status: r.statusCode, ip, device: device?.id, ms: Date.now() - t0 }));
    const wait = this.allB.take('all', now) || this.ipB.take(ip, now);
    if (wait) { this.fail(r, 429, 'RATE_LIMITED', 'too many requests', 'remote', { 'retry-after': String(Math.ceil(wait / 1000)) }); return; }
    const want = new URL(a.origin); const h = String(q.headers.host ?? '').toLowerCase();
    if (h !== want.host && h !== want.hostname) { this.fail(r, 421, 'WRONG_HOST', 'unknown address', 'remote'); return; }
    if (p === null) { this.fail(r, 400, 'BAD_REQUEST', 'invalid address', 'remote'); return; }
    if (q.method === 'GET' && p === '/host/ping') { const n = new URL(q.url!, 'http://x').searchParams.get('n') ?? ''; if (!/^[0-9a-f]{32}$/.test(n)) { this.fail(r, 400, 'BAD_REQUEST', 'nonce', 'remote'); return; } this.json(r, 200, { ok: true, answer: pingAnswer(this.o.instanceSecret, n) }, 'remote'); return; }
    // A private-network name list, if the owner set one. An extra restriction only: the pairing below is still required.
    if (a.allowedLogins.length) { const who = a.identityHeader ? String(q.headers[a.identityHeader] ?? '') : ''; if (!a.allowedLogins.includes(who)) { this.o.logs.security('login-not-on-list', { ip }); this.fail(r, 403, 'NOT_ALLOWED', 'this account is not on the list of allowed accounts', 'remote'); return; } }
    if (q.method === 'GET' && UNPAIRED[p]) { this.file(r, UNPAIRED[p], 'remote'); return; }
    if (p === '/host/api/pair') { await this.pair(q, r, ip, a); return; }
    device = this.o.devices.check(cookieOf(q, DEVICE_COOKIE), ip) ?? undefined;
    if (!device) {
      if (q.method === 'GET' && String(q.headers.accept ?? '').includes('text/html')) { r.writeHead(302, this.head('remote', { location: '/host/pair' })).end(); return; }
      this.fail(r, 401, 'DEVICE_NOT_PAIRED', 'this device is not paired with AIF, or its access has ended', 'remote'); return;
    }
    if (p.startsWith('/host/api/')) { await this.hostApi(q, r, p, { side: 'remote', ip, owner: false, control: false, device }, a.origin); return; }
    if (p === '/host' || p === '/host/') { r.writeHead(302, this.head('remote', { location: '/' })).end(); return; }
    await this.forward(q, r, ip, want.host, a.origin, 'remote');
  }

  private async pair(q: http.IncomingMessage, r: http.ServerResponse, ip: string, a: RemoteAccess): Promise<void> {
    const w = this.pairIpB.take(ip, Date.now()) || this.pairB.take('pair', Date.now()); if (w) { this.fail(r, 429, 'RATE_LIMITED', 'too many attempts; wait a minute', 'remote', { 'retry-after': String(Math.ceil(w / 1000)) }); return; }
    const b = await this.body(q, r, a.origin, 'remote'); if (b === undefined) return;
    const x = this.o.devices.pair(b?.code, ip);
    if ('error' in x) { this.o.logs.security('pairing-refused', { ip, reason: x.error }); if (x.error === 'BURNT') this.o.logs.note('warn', 'A pairing code was cancelled after too many wrong attempts'); this.fail(r, 403, 'PAIRING_REFUSED', 'That code is wrong, used or expired. Create a new one on the host computer', 'remote'); return; }   // one answer for every reason
    this.o.logs.security('device-paired', { ip, device: x.device.id }); this.o.logs.note('info', `Device "${x.device.name}" was paired`);
    this.json(r, 200, { ok: true, data: { expiresAt: x.device.expiresAt } }, 'remote', { 'set-cookie': `${DEVICE_COOKIE}=${x.token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(this.o.devices.ttlMs / 1000)}` });
  }

  /** Reads a JSON body for a state-changing request: same origin, JSON, at most 16 KiB. Answers and returns undefined otherwise. */
  private async body(q: http.IncomingMessage, r: http.ServerResponse, origin: string, side: Side, control = false): Promise<any> {
    if (q.method !== 'POST') { this.fail(r, 405, 'METHOD_NOT_ALLOWED', 'use POST', side); return; }
    const sfs = q.headers['sec-fetch-site'];
    if (!control && (q.headers.origin !== origin || (sfs !== undefined && sfs !== 'same-origin'))) { this.fail(r, 403, 'CROSS_ORIGIN_REFUSED', 'requests from other sites are refused', side); return; }
    if (!/^application\/json(\s*;|$)/i.test(String(q.headers['content-type'] ?? ''))) { this.fail(r, 415, 'UNSUPPORTED_MEDIA_TYPE', 'send JSON', side); return; }
    const c: Buffer[] = []; let n = 0; for await (const d of q) { n += (d as Buffer).length; if (n > 16_384) { this.fail(r, 413, 'PAYLOAD_TOO_LARGE', 'too much data', side, { connection: 'close' }); return; } c.push(d as Buffer); }
    try { const v = JSON.parse(Buffer.concat(c).toString('utf8') || '{}'); if (v && typeof v === 'object' && !Array.isArray(v)) return v; } catch { /* below */ }
    this.fail(r, 400, 'BAD_REQUEST', 'send a JSON object', side);
  }
  private async hostApi(q: http.IncomingMessage, r: http.ServerResponse, p: string, who: Pick<ApiCall, 'side' | 'ip' | 'owner' | 'control' | 'device'>, origin: string): Promise<void> {
    let body: any = {}; const cookies: string[] = [];
    if (q.method !== 'GET') { body = await this.body(q, r, origin, who.side, who.control); if (body === undefined) return; }
    const x = await this.o.api({ ...who, method: q.method ?? '', path: p.slice('/host/api'.length), body, setCookie: (c) => cookies.push(c) });
    if (x.error) this.fail(r, x.status, x.error.code, x.error.message, who.side); else this.json(r, x.status, { ok: true, data: x.data }, who.side, cookies.length ? { 'set-cookie': cookies[0] } : {});
  }

  /** To the dashboard server. Only named headers are passed on; what the tunnel or the browser claims about addresses is not. */
  private async forward(q: http.IncomingMessage, r: http.ServerResponse, ip: string, host: string, origin: string, side: Side): Promise<void> {
    const port = this.o.dashboardPort();
    if (port === null) {
      const why = this.o.unavailable();
      if (q.method === 'GET' && String(q.headers.accept ?? '').includes('text/html')) { r.writeHead(503, this.head(side, { 'content-type': TYPES['.html'], 'retry-after': '5' })).end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AIF is not available</title><link rel="stylesheet" href="/styles.css"><body><main class="host-wrap"><h1>AIF is not available right now</h1><p>${esc(why)}</p>${side === 'local' ? '<p><a href="/host/">Open the host status page</a></p>' : '<p>Try again in a moment.</p>'}</main></body></html>`); return; }
      this.fail(r, 503, 'AIF_UNAVAILABLE', why, side); return;
    }
    const pass: Record<string, string> = { host, 'x-aif-gate': this.o.gateToken, 'x-aif-client-ip': ip };
    for (const h of ['accept', 'content-type', 'content-length', 'authorization', 'sec-fetch-site'] as const) if (typeof q.headers[h] === 'string') pass[h] = q.headers[h] as string;
    if (q.headers['transfer-encoding']) pass['transfer-encoding'] = 'chunked';
    if (q.headers.origin !== undefined) { if (q.headers.origin !== origin) { this.fail(r, 403, 'CROSS_ORIGIN_REFUSED', 'requests from other sites are refused', side); return; } pass.origin = q.headers.origin; }
    await new Promise<void>((done) => {
      const up = withPermit('127.0.0.1', port, () => http.request({ host: '127.0.0.1', port, path: q.url, method: q.method, headers: pass, timeout: 25_000 }, (u) => {
        const c: Buffer[] = []; u.on('data', (d) => c.push(d)); u.on('error', () => { if (!r.headersSent) this.fail(r, 502, 'AIF_UNAVAILABLE', 'the connection to AIF was lost', side); done(); });
        u.on('end', () => {
          if (r.destroyed) { done(); return; }
          let b: Buffer = Buffer.concat(c); if (u.statusCode === 200 && pathOf(q) === '/dashboard-config.json') { try { b = Buffer.from(JSON.stringify({ ...JSON.parse(b.toString()), host: side })); } catch { /* unchanged */ } }
          const h: Record<string, string> = {}; for (const k of ['content-type', 'retry-after', 'allow']) if (typeof u.headers[k] === 'string') h[k] = u.headers[k] as string;
          r.writeHead(u.statusCode ?? 502, this.head(side, h)).end(q.method === 'HEAD' ? undefined : b); done();
        });
      }));
      up.on('timeout', () => up.destroy()); up.on('error', () => { if (!r.headersSent && !r.destroyed) this.fail(r, 502, 'AIF_UNAVAILABLE', 'AIF did not answer', side); done(); });
      r.on('close', () => { if (!r.writableEnded) { up.destroy(); done(); } }); q.pipe(up);
    });
  }
}
function pathOf(q: http.IncomingMessage): string | null { const raw = (q.url ?? '/').split('?')[0]; if (!raw.startsWith('/') || raw.startsWith('//')) return null; try { const p = decodeURIComponent(raw); return p.includes('\0') || p.includes('\\') || p.split('/').includes('..') ? null : p; } catch { return null; } }
