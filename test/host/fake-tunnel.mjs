#!/usr/bin/env node
/**
 * TEST STAND-IN for the tunnel programs; installed by the tests as "cloudflared" and "tailscale". It is NOT either program.
 * It is a separate process that accepts HTTPS on this machine's network address (not loopback) and forwards to the loopback
 * port given on the command line, adding the client-address header the real service documents and dropping forged copies.
 * Test switches come from $AIF_TEST_TUNNEL_DIR: port, name, "broken" (accepts but does not forward), "silent" (never says an address).
 */
import https from 'node:https'; import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
const D = process.env.AIF_TEST_TUNNEL_DIR; const f = (n) => { try { return fs.readFileSync(path.join(D, n), 'utf8').trim(); } catch { return ''; } };
const args = process.argv.slice(2); const ts = path.basename(process.argv[1]) === 'tailscale';
fs.appendFileSync(path.join(D, 'calls.log'), JSON.stringify({ prog: path.basename(process.argv[1]), args, pid: process.pid, home: process.env.HOME, aifEnv: Object.keys(process.env).filter((k) => /^AIF_(?!TEST_|CHILD_)/.test(k)) }) + '\n');
if (ts && args[0] === 'status') { console.log(JSON.stringify({ BackendState: f('ts-state') || 'Running', Self: { DNSName: 'owner-pc.tail0000.ts.net.' } })); process.exit(0); }
const target = Number(/127\.0\.0\.1:(\d+)/.exec(args.join(' '))?.[1] ?? f('named-target'));
const n = Number(f('starts') || 0) + 1; fs.writeFileSync(path.join(D, 'starts'), String(n));
const srv = https.createServer({ key: f('key.pem'), cert: f('cert.pem') }, (q, r) => {
  if (fs.existsSync(path.join(D, 'broken'))) { r.writeHead(502).end('bad gateway'); return; }
  const h = { ...q.headers }; for (const k of Object.keys(h)) if (/^(cf-|x-forwarded-|tailscale-)/.test(k)) delete h[k];
  const ip = (f('client-ip') || q.socket.remoteAddress || '').replace(/^::ffff:/, ''); h['x-forwarded-for'] = ip; h['x-forwarded-proto'] = 'https';
  if (ts) { if (args[0] === 'serve') h['tailscale-user-login'] = f('ts-login') || 'owner@tailnet.example'; } else h['cf-connecting-ip'] = ip;
  const u = http.request({ host: '127.0.0.1', port: target, path: q.url, method: q.method, headers: h }, (x) => { r.writeHead(x.statusCode, x.headers); x.pipe(r); });
  u.on('error', () => { if (!r.headersSent) r.writeHead(502); r.end('origin unreachable'); }); q.pipe(u);
});
srv.listen(Number(f('port')), f('address'), () => {
  if (fs.existsSync(path.join(D, 'silent'))) return;
  if (ts) console.log(`Available within your tailnet:\n\nhttps://owner-pc.tail0000.ts.net:8443/\n|-- proxy http://127.0.0.1:${target}\n\nPress Ctrl+C to exit.`);
  else if (args.includes('run')) console.error('2026-12-22T00:00:00Z INF Registered tunnel connection connIndex=0');
  else console.error(`2026-12-22T00:00:00Z INF Requesting new quick Tunnel on trycloudflare.com... (https://api.trycloudflare.com)\n2026-12-22T00:00:01Z INF |  https://calm-test-tunnel-${n}.trycloudflare.com                    |`);
});
process.on('SIGTERM', () => process.exit(0));
