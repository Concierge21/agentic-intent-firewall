/**
 * Agent room: the only way out. A small proxy on a Unix socket that opens tunnels (HTTP CONNECT) to the hosts the owner listed, nothing else.
 * Without a proxy of your network the name is resolved here, must give public addresses only, and that address is used.
 * It cannot look into the encrypted tunnel: a listed host can receive whatever the agent sends it.
 */
import http from 'node:http';
import net from 'node:net';
import { EgressRefused, hostAllowed, validateDestination } from '../egress.ts';
import type { Resolver } from '../egress.ts';

export interface FilterOptions { hosts: string[]; upstream?: string; resolver?: Resolver; addressAllowed?: (a: string, f: 4 | 6) => boolean; refused?: (target: string, why: string) => void; max?: number }
export function createFilter(o: FilterOptions): http.Server {
  const rules = o.hosts.map((h) => { const i = h.lastIndexOf(':'); return i < 0 ? { host: h, port: 443 } : { host: h.slice(0, i), port: Number(h.slice(i + 1)) }; });
  const open = async (host: string, port: number): Promise<net.Socket> => {
    if (net.isIP(host) || !rules.some((r) => r.port === port && hostAllowed(host, [r.host]))) throw new EgressRefused('NOT_LISTED', 'this address is not listed for the agent');
    const connect = (h: string, p: number) => new Promise<net.Socket>((ok, no) => { const s = net.connect({ host: h, port: p }); const t = setTimeout(() => s.destroy(new Error('timeout')), 15_000); s.once('error', (e) => { clearTimeout(t); no(e); }); s.once('connect', () => { clearTimeout(t); ok(s); }); });
    if (!o.upstream) { const v = await validateDestination(`https://${host}:${port}/`, { allowHosts: [host], resolver: o.resolver, addressAllowed: o.addressAllowed }); return connect(v.address, port); }
    const u = new URL(o.upstream);
    return new Promise((ok, no) => { const r = http.request({ host: u.hostname, port: u.port || 80, method: 'CONNECT', path: `${host}:${port}`, timeout: 15_000, headers: { host: `${host}:${port}`, ...(u.username ? { 'proxy-authorization': 'Basic ' + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString('base64') } : {}) } });
      r.on('connect', (a, s, head) => { if (a.statusCode !== 200) { s.destroy(); return no(new Error(`the proxy answered ${a.statusCode}`)); } if (head.length) s.unshift(head); ok(s); }); r.on('response', () => { r.destroy(); no(new Error('the proxy refused')); }); r.on('timeout', () => r.destroy(new Error('timeout'))); r.on('error', no); r.end(); });
  };
  const s = http.createServer((q, r) => { o.refused?.(String(q.url).slice(0, 200), 'only encrypted connections to listed hosts are possible'); q.resume(); r.writeHead(403).end('AIF: only https to listed hosts\n'); });
  s.on('connect', (q, c, head) => {
    c.on('error', () => c.destroy()); const m = /^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]+\]):(\d{1,5})$/.exec(q.url ?? ''); const host = (m?.[1] ?? '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    open(host, Number(m?.[2])).then((up) => { if (c.destroyed) { up.destroy(); return; } up.on('error', () => c.destroy()); up.on('close', () => c.destroy()); c.on('close', () => up.destroy()); c.write('HTTP/1.1 200 OK\r\n\r\n'); if (head.length) up.write(head); up.pipe(c); c.pipe(up); },
      (e) => { const no = e instanceof EgressRefused; if (no) o.refused?.(String(q.url).slice(0, 200), e.message); c.end(`HTTP/1.1 ${no ? '403 Forbidden' : '502 Bad Gateway'}\r\ncontent-length: 0\r\n\r\n`); });
  });
  s.maxConnections = o.max ?? 128; return s;
}
