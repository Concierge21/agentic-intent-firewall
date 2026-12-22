/** Test world for the host runtime: a real Host Manager with real child processes, a private home folder and the stand-in tunnel. */
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import http from 'node:http'; import https from 'node:https'; import net from 'node:net';
import { execFileSync } from 'node:child_process'; import { randomBytes } from 'node:crypto'; import { fileURLToPath } from 'node:url';
import { HostManager } from '../../src/host/manager.ts'; import type { HostOptions } from '../../src/host/manager.ts';
import { ensureDirs, pathsFor, writePrivate } from '../../src/host/config.ts';
export const FAST = { probeMs: 200, probeTimeoutMs: 1500, failuresBeforeRestart: 2, backoffMs: [100, 200], stopGraceMs: 15_000 };
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export async function until(f: () => unknown, ms = 30_000, what = f.toString()): Promise<void> { const end = Date.now() + ms; for (;;) { try { if (await f()) return; } catch { /* again */ } if (Date.now() > end) throw new Error('timed out: ' + what); await sleep(40); } }
export const lanAddress = () => Object.values(os.networkInterfaces()).flat().find((a) => a && !a.internal && a.family === 'IPv4')?.address ?? '127.0.0.1';
export const freePort = (h = '127.0.0.1') => new Promise<number>((r) => { const s = net.createServer().listen(0, h, () => { const p = (s.address() as any).port; s.close(() => r(p)); }); });
const HERE = path.dirname(fileURLToPath(import.meta.url));
export interface Res { status: number; body: string; json: any; headers: http.IncomingHttpHeaders }
export function send(o: { port: number; host?: string; tls?: boolean; method?: string; path: string; headers?: Record<string, string>; body?: unknown; address?: string }): Promise<Res> {
  return new Promise((ok, no) => { const b = o.body === undefined ? undefined : typeof o.body === 'string' ? o.body : JSON.stringify(o.body);
    const r = (o.tls ? https : http).request({ host: o.address ?? '127.0.0.1', port: o.port, path: o.path, method: o.method ?? 'GET', agent: false, rejectUnauthorized: false, headers: { ...(o.host ? { host: o.host } : {}), ...(b !== undefined ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(b)) } : {}), ...o.headers } } as any, (x) => { let t = ''; x.on('data', (d) => (t += d)); x.on('end', () => { let j: any; try { j = JSON.parse(t); } catch { /* text */ } ok({ status: x.statusCode!, body: t, json: j, headers: x.headers }); }); });
    r.on('error', no); r.setTimeout(20_000, () => r.destroy(new Error('no answer'))); r.end(b); });
}
export class World {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-host-')); p = pathsFor(this.home); tdir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-tun-')); h!: HostManager; password = 'Pw-' + randomBytes(12).toString('hex'); opened: string[] = []; cookie = ''; internet = true; tport = 0; addr = lanAddress();
  constructor(cfg: Record<string, unknown> = {}) { ensureDirs(this.p); this.config({ port: 0, connectivity: { enabled: true, probes: [] }, ...cfg }); }
  config(c: Record<string, unknown>): void { if (c.port === 0) c.port = 20_000 + Math.floor(Math.random() * 20_000); writePrivate(this.p.config, JSON.stringify(c)); }
  async start(o: Partial<HostOptions> = {}): Promise<HostManager> {
    this.opened = []; this.cookie = '';
    this.h = new HostManager({ paths: this.p, echo: false, timing: FAST, openBrowser: (u) => this.opened.push(u), internetProbe: async () => this.internet, internetEveryMs: 150, remoteProbeMs: 200, probeRemote: async (u) => { if (!this.internet) throw new Error('offline'); const x = new URL(u); const r = await send({ address: this.addr, port: this.tport, tls: true, host: x.host, path: x.pathname + x.search }); return r.json; }, ...o });
    await this.h.start(); return this.h;
  }
  async owner(): Promise<string> { if (this.cookie) return this.cookie; await until(() => this.opened.length > 0); const code = /#open=([^&]+)/.exec(this.opened[0])![1]; const r = await this.local('POST', '/host/api/session', { code }, { cookie: '' }); if (r.status !== 200) throw new Error(r.body); return (this.cookie = String(r.headers['set-cookie']).split(';')[0]); }
  local(method: string, p: string, body?: unknown, headers: Record<string, string> = {}): Promise<Res> { const port = this.h.gate.localPort(); return send({ port, method, path: p, body, headers: { ...(method === 'POST' ? { origin: `http://127.0.0.1:${port}` } : {}), cookie: this.cookie, ...headers } }); }
  async setup(o: Partial<HostOptions> = {}): Promise<void> { await this.start(o); await this.owner(); const r = await this.local('POST', '/host/api/setup', { orgName: 'Test Agency', userId: 'owner', password: this.password }); if (r.status !== 200) throw new Error(r.body); await this.ready(); }
  async ready(): Promise<void> { await until(() => this.h.ready() && this.h.phase === 'running', 60_000, 'AIF ready'); }
  login(via: (m: string, p: string, b?: unknown, h?: Record<string, string>) => Promise<Res> = (m, p, b, h) => this.local(m, p, b, h), password = this.password): Promise<Res> { return via('POST', '/v1/auth/login', { orgId: 'test-agency', userId: 'owner', password }); }
  /** Installs the stand-in under both names, first on PATH. */
  async fakeTunnels(): Promise<void> {
    const bin = path.join(this.tdir, 'bin'); fs.mkdirSync(bin); for (const n of ['cloudflared', 'tailscale']) { fs.copyFileSync(path.join(HERE, 'fake-tunnel.mjs'), path.join(bin, n)); fs.chmodSync(path.join(bin, n), 0o755); } fs.writeFileSync(path.join(bin, 'package.json'), '{"type":"module"}');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=aif-test-only', '-addext', 'subjectAltName=DNS:*.trycloudflare.com,DNS:owner-pc.tail0000.ts.net,DNS:aif.example.com', '-keyout', path.join(this.tdir, 'key.pem'), '-out', path.join(this.tdir, 'cert.pem')], { stdio: 'ignore' });
    this.tport = await freePort(this.addr); fs.writeFileSync(path.join(this.tdir, 'port'), String(this.tport)); fs.writeFileSync(path.join(this.tdir, 'address'), this.addr);
    process.env.AIF_TEST_TUNNEL_DIR = this.tdir; process.env.PATH = bin + path.delimiter + process.env.PATH;
  }
  flag(n: string, v: string | null): void { const f = path.join(this.tdir, n); if (v === null) fs.rmSync(f, { force: true }); else fs.writeFileSync(f, v); }
  calls(): any[] { try { return fs.readFileSync(path.join(this.tdir, 'calls.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)); } catch { return []; } }
  async remoteOn(provider = 'cloudflare-quick'): Promise<void> { const r = await this.local('POST', '/host/api/remote/on', { provider, hours: 1, understood: true }); if (r.status !== 202) throw new Error(r.body); await until(() => this.h.remote.state === 'online', 20_000, 'remote online'); }
  /** What another device would send: over TLS to the machine's network address, through the tunnel process. */
  out(method: string, p: string, body?: unknown, headers: Record<string, string> = {}, host?: string): Promise<Res> { const o = new URL(this.h.remote.url || 'https://calm-test-tunnel-1.trycloudflare.com'); return send({ address: this.addr, port: this.tport, tls: true, host: host ?? o.host, method, path: p, body, headers: { ...(method === 'POST' ? { origin: o.origin } : {}), ...headers } }); }
  private seq = 0;
  async pair(name = 'Phone'): Promise<string> { const own = !fs.existsSync(path.join(this.tdir, 'client-ip')); if (own) this.flag('client-ip', `192.0.2.${100 + (this.seq++ % 100)}`); try { return await this.pairNow(name); } finally { if (own) this.flag('client-ip', null); } }
  private async pairNow(name: string): Promise<string> { const c = await this.local('POST', '/host/api/pair/new', { name }); const r = await this.out('POST', '/host/api/pair', { code: c.json.data.code }); if (r.status !== 200) throw new Error(r.body); return String(r.headers['set-cookie']).split(';')[0]; }
  recovery(): string { return fs.readFileSync(this.p.at('recovery.log'), 'utf8'); }
  async end(): Promise<void> { if (this.h) await this.h.shutdown('test over').catch(() => {}); for (const d of [this.home, this.tdir]) fs.rmSync(d, { recursive: true, force: true }); }
}
export const alive = (pid: number | undefined) => { if (!pid) return false; try { process.kill(pid, 0); return fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1][0] !== 'Z'; } catch { return false; } };
