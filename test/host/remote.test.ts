/**
 * Host runtime v1, required checks 5-10 for remote access. The tunnel is a STAND-IN process (test/host/fake-tunnel.mjs) on this
 * machine's network address with real TLS; "another device" is another client on the same machine. A real provider and a physically
 * separate device are NOT covered here: see docs/host/VERIFICATION.md.
 */
import { test, after, before } from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import https from 'node:https'; import http from 'node:http';
import { World, alive, freePort, send, sleep, until } from './world.ts';
const w = new World(); before(async () => { await w.fakeTunnels(); await w.setup(); }); after(async () => { await w.end(); });
const off = () => w.local('POST', '/host/api/remote/off', {}); const st = async () => (await w.local('GET', '/host/api/status')).json.data;

test('remote access starts off, needs a confirmed choice, and says what is missing', async () => {
  const s = await st(); assert.equal(s.remote.state, 'off'); assert.equal(w.calls().length, 0, 'no tunnel program runs by itself');
  assert.equal((await w.local('POST', '/host/api/remote/on', { provider: 'cloudflare-quick', hours: 1 })).json.error.code, 'CONFIRM'); assert.equal((await w.local('POST', '/host/api/remote/on', { provider: 'evil', understood: true })).status, 400); assert.equal((await w.local('POST', '/host/api/remote/on', { provider: 'cloudflare-quick', hours: 9999, understood: true })).status, 400);
  assert.match((await w.local('POST', '/host/api/remote/on', { provider: 'cloudflare-named', hours: 1, understood: true })).json.error.message, /host name/); assert.equal(w.h.gate.remoteOpen(), false);
  assert.equal((await w.local('POST', '/host/api/pair/new', { name: 'x' })).json.error.code, 'REMOTE_OFF');
});
test('6: an address appears, is checked end to end, and a paired and signed-in client can work', async () => {
  await w.remoteOn(); const s = await st(); assert.match(s.remote.url, /^https:\/\/calm-test-tunnel-\d+\.trycloudflare\.com$/); assert.equal(s.remote.permanence, 'temporary'); assert.equal(s.remote.mode, 'public'); assert.equal(s.remote.usable, true); assert.ok(Date.now() - s.remote.verifiedAt < 5000);
  const cookie = await w.pair(); const h = { cookie }; const l = await w.login((m, p, b, x) => w.out(m, p, b, { ...h, ...x })); assert.equal(l.status, 200, l.body); const auth = { ...h, authorization: 'Bearer ' + l.json.data.token };
  assert.equal((await w.out('GET', '/v1/monitor/decisions', undefined, auth)).status, 200); const page = await w.out('GET', '/', undefined, h); assert.equal(page.status, 200); assert.match(page.body, /AIF Command Center/); assert.match(String(page.headers['strict-transport-security']), /max-age/); assert.deepEqual((await w.out('GET', '/dashboard-config.json', undefined, h)).json, { liveBackend: true, host: 'remote' });
  const c = w.calls().filter((x) => x.prog === 'cloudflared').pop(); assert.deepEqual(c.args.slice(0, 3), ['tunnel', '--no-autoupdate', '--url']); assert.deepEqual(c.aifEnv, [], 'the tunnel program receives no AIF settings'); assert.ok(c.home.startsWith(w.home), 'it does not read the owner\'s own tunnel configuration');
});
test('7: everything is refused to a device that is not paired, and pairing alone gives no AIF rights', async () => {
  for (const p of ['/', '/index.html', '/app.js', '/v1/health', '/v1/auth/session', '/v1/monitor/decisions', '/v1/agent/submit', '/host/', '/host/api/status', '/host/api/launch', '/host/api/health', '/dashboard-config.json', '/host.html', '/data/aif.db', '/%2e%2e/data/aif.db', '/host/api/pair/../status']) { const r = await w.out('GET', p); assert.ok([400, 401, 404].includes(r.status), `${p} -> ${r.status}`); assert.doesNotMatch(r.body, /Command Center|"data"/); }
  assert.equal((await w.login((m, p, b, x) => w.out(m, p, b, x))).status, 401, 'even the correct AIF password is useless without pairing'); assert.equal((await w.out('GET', '/', undefined, { accept: 'text/html' })).headers.location, '/host/pair');
  assert.equal((await w.out('GET', '/host/pair')).status, 200); assert.equal((await w.out('GET', '/', undefined, { cookie: '__Host-aif_device=dev_0123456789abcdef.' + 'A'.repeat(43) })).status, 401);
  const h = { cookie: await w.pair('Tablet') }; assert.equal((await w.out('GET', '/v1/monitor/decisions', undefined, h)).status, 401, 'AIF still asks for its own sign-in'); assert.equal((await w.out('POST', '/v1/agent/submit', {}, h)).status, 405, 'agent and administration routes are not forwarded'); assert.equal((await w.out('POST', '/v1/admin/users', {}, h)).status, 405);
  assert.equal((await w.login((m, p, b, x) => w.out(m, p, b, { ...h, ...x }), 'wrong')).status, 401);
});
test('7: a paired device can never widen access; only switch it off', async () => {
  const h = { cookie: await w.pair('Laptop') }; for (const p of ['/remote/on', '/pair/new', '/settings', '/shutdown', '/restart', '/setup', '/session', '/device/revoke']) assert.equal((await w.out('POST', '/host/api' + p, { provider: 'tailscale-funnel', understood: true, name: 'x' }, h)).json.error.code, 'HOST_ONLY', p);
  assert.equal((await w.out('POST', '/host/api/shutdown', {}, { ...h, 'x-aif-control': JSON.parse(fs.readFileSync(w.p.at('control.json'), 'utf8')).secret })).json.error.code, 'HOST_ONLY', 'the local control secret does not work through the tunnel');
  const s = (await w.out('GET', '/host/api/status', undefined, h)).json.data; assert.deepEqual(Object.keys(s).sort(), ['headline', 'now', 'overall', 'remote', 'view'], 'no paths, devices or logs'); assert.equal((await w.out('POST', '/host/api/remote/off', {}, { ...h, origin: 'https://evil.example' })).status, 403);
  assert.equal((await w.out('POST', '/v1/auth/logout', {}, { ...h, origin: 'https://evil.example' })).status, 403);
});
test('7: wrong address, forged headers, guessed codes and floods are refused', async () => {
  assert.equal((await w.out('GET', '/host/pair', undefined, {}, 'other.example')).status, 421); w.flag('client-ip', '198.51.100.7');
  const c = (await w.local('POST', '/host/api/pair/new', { name: 'Guess' })).json.data; const g: number[] = []; for (let i = 0; i < 9; i++) g.push((await w.out('POST', '/host/api/pair', { code: 'WRONGCODE' + i }, { 'cf-connecting-ip': `203.0.113.${i}` })).status); assert.deepEqual(g.slice(0, 6), Array(6).fill(403)); assert.deepEqual(g.slice(6), [429, 429, 429], 'forged client addresses do not reset the limit');
  w.flag('client-ip', '198.51.100.8'); assert.equal((await w.out('POST', '/host/api/pair', { code: c.code.toLowerCase().replace(/(.{5})/, '$1 ') })).status, 200, 'an attacker elsewhere did not lock the owner out'); assert.equal((await w.out('POST', '/host/api/pair', { code: c.code })).status, 403, 'a code works once');
  w.flag('client-ip', '198.51.100.9'); const many: number[] = [], t0 = Date.now();
  // in waves below the gate's 100 connections: all at once, the connection limit can drop the excess before the request limit answers
  for (let i = 0; i < 4; i++) many.push(...await Promise.all(Array.from({ length: 40 }, () => w.out('GET', '/host/pair').then((r) => r.status))));
  const passed = many.filter((x) => x === 200).length, allowed = 100 + Math.ceil((Date.now() - t0) / 200); assert.ok(many.includes(429)); assert.ok(passed <= allowed, `${passed} passed, at most ${allowed} may`); assert.deepEqual(many.filter((x) => x !== 200 && x !== 429), []);
  w.flag('client-ip', '198.51.100.10'); assert.equal((await w.out('GET', '/host/pair')).status, 200);
  const log = fs.readFileSync(w.p.at('access.log'), 'utf8'); assert.match(log, /198\.51\.100\.7/); assert.doesNotMatch(log, /203\.0\.113/); assert.doesNotMatch(log, new RegExp(c.code)); assert.doesNotMatch(log, new RegExp(w.password)); assert.doesNotMatch(log, /Bearer|dev_[0-9a-f]{16}\./); w.flag('client-ip', null);
});
test('AIF sees the real client address, so its own sign-in limits and audit stay correct', async () => {
  w.flag('client-ip', '198.51.100.77'); const h = { cookie: await w.pair('Audit') }; await w.login((m, p, b, x) => w.out(m, p, b, { ...h, ...x }), 'nope'); const l = await w.login((m, p, b, x) => w.out(m, p, b, { ...h, ...x })); w.flag('client-ip', null);
  const a = await w.out('GET', '/v1/audit?limit=20', undefined, { ...h, authorization: 'Bearer ' + l.json.data.token }); assert.match(a.body, /198\.51\.100\.77/);
});
test('removing one device ends its access at once and leaves the others', async () => {
  const a = { cookie: await w.pair('A') }, b = { cookie: await w.pair('B') }; const id = (await st()).devices.find((d: any) => d.name === 'A').id; assert.equal((await w.local('POST', '/host/api/device/revoke', { id })).status, 200); assert.equal((await w.out('GET', '/v1/health', undefined, a)).status, 401); assert.equal((await w.out('GET', '/v1/health', undefined, b)).status, 200);
});
test('6+9: the address is not called usable while the engine behind it is down', async () => {
  const h = { cookie: await w.pair('Down') }; process.kill(w.h.backend.pid!, 'SIGKILL'); await until(() => !w.h.ready(), 5000); const s = await st(); assert.equal(s.remote.usable, false); assert.match(s.remote.detail, /AIF is not available behind it/); const r = await w.out('GET', '/', undefined, { ...h, accept: 'text/html' }); assert.equal(r.status, 503); assert.doesNotMatch(r.body, /\/host\/"/); await w.ready(); await until(async () => (await st()).remote.usable);
});
test('9: a tunnel that stops forwarding, dies, or changes address is detected and recovered', async () => {
  w.flag('broken', '1'); await until(() => w.h.remote.state === 'unreachable', 10_000); assert.equal((await st()).remote.usable, false); w.flag('broken', null); await until(() => w.h.remote.state === 'online', 10_000);
  const url = w.h.remote.url; const pid = w.calls().pop().pid; process.kill(pid, 'SIGKILL'); await until(() => w.h.remote.state !== 'online', 5000); await until(() => w.h.remote.state === 'online', 15_000); assert.notEqual(w.h.remote.url, url, 'the temporary address changed and the screen shows the new one'); assert.equal(alive(pid), false); assert.match(w.recovery(), /temporary address changed/);
  assert.equal((await w.out('GET', '/host/pair', undefined, {}, new URL(url).host)).status, 421, 'the old address is no longer accepted');
});
test('5: internet lost and back while remote access is on', async () => {
  w.internet = false; await until(() => w.h.remote.state === 'waiting-for-internet', 5000); assert.equal((await st()).remote.usable, false); assert.equal((await w.login()).status, 200, 'local use goes on'); w.internet = true; await until(() => w.h.remote.state === 'online', 10_000);
});
test('the off switch: immediate, cuts open connections, ends every device session, stops the tunnel program', async () => {
  const cookie = await w.pair('Kill'); const pid = w.calls().pop().pid; const port = Number(/127\.0\.0\.1:(\d+)/.exec(w.calls().pop().args.join(' '))![1]); const o = new URL(w.h.remote.url);
  // a request that is still sending when access is switched off
  const cut = new Promise<string>((r) => { const q = https.request({ host: w.addr, port: w.tport, path: '/v1/auth/login', method: 'POST', rejectUnauthorized: false, headers: { host: o.host, origin: o.origin, cookie, 'content-type': 'application/json', 'content-length': '500' } }, (x) => { x.resume(); x.on('end', () => r('answered ' + x.statusCode)); }); q.on('error', () => r('cut')); q.write('{'); }); await sleep(200);
  const t0 = Date.now(); const p = off(); await until(() => !w.h.gate.remoteOpen(), 1000); assert.ok(Date.now() - t0 < 500); assert.equal((await p).status, 200); assert.match(await cut, /cut|answered 502/);
  await assert.rejects(send({ port, path: '/host/pair' }), 'the port is closed'); await until(() => !alive(pid), 5000); await assert.rejects(w.out('GET', '/host/pair', undefined, {}, o.host)); const s = await st(); assert.equal(s.remote.state, 'off'); assert.equal(s.devices.filter((d: any) => d.active).length, 0);
  await w.remoteOn(); assert.equal((await w.out('GET', '/v1/health', undefined, { cookie })).status, 401, 'an old session does not come back'); const h = { cookie: await w.pair('FarOff') }; assert.equal((await w.out('POST', '/host/api/remote/off', {}, h)).status, 202); await until(() => w.h.remote.state === 'off', 3000);
});
test('remote access ends by itself after the chosen time', async () => { await w.remoteOn(); w.h.remote.expiresAt = Date.now() - 1; await until(() => w.h.remote.state === 'off', 4000); assert.match(w.recovery(), /time you set for remote access is over/); });
test('B: private mode uses "tailscale serve", keeps its address, and can be limited to named accounts', async () => {
  await w.local('POST', '/host/api/settings', { remote: { allowedLogins: ['owner@tailnet.example'] } }); await w.remoteOn('tailscale-serve'); const s = await st(); assert.equal(s.remote.mode, 'private'); assert.equal(s.remote.permanence, 'permanent'); assert.equal(s.remote.url, 'https://owner-pc.tail0000.ts.net:8443'); assert.deepEqual(w.calls().pop().args.slice(0, 2), ['serve', '--https=8443']); const h = { cookie: await w.pair('Mine') }; assert.equal((await w.out('GET', '/v1/health', undefined, h)).status, 200);
  w.flag('ts-login', 'guest@tailnet.example'); assert.equal((await w.out('GET', '/host/pair')).json.error.code, 'NOT_ALLOWED'); assert.equal((await w.out('GET', '/v1/health', undefined, { ...h, 'tailscale-user-login': 'owner@tailnet.example' })).status, 403, 'a forged name does not help'); w.flag('ts-login', null); await off(); w.flag('ts-state', 'NeedsLogin'); assert.match((await w.local('POST', '/host/api/remote/on', { provider: 'tailscale-serve', hours: 1, understood: true })).json.error.message, /not connected/); w.flag('ts-state', null); await w.local('POST', '/host/api/settings', { remote: { allowedLogins: [] } });
  await w.remoteOn('tailscale-funnel'); assert.equal((await st()).remote.mode, 'public'); assert.equal(w.calls().pop().args[0], 'funnel'); await off();
});
test('C: own domain: the tunnel token is never on a command line, in the status or in a log', async () => {
  const token = 'eyJ' + Buffer.from(String(Math.random()).repeat(6)).toString('base64url'); const port = await freePort(); fs.writeFileSync(w.p.tunnelToken, token, { mode: 0o644 }); w.flag('named-target', String(port)); assert.equal((await w.local('POST', '/host/api/settings', { remotePort: port, remote: { hostname: 'aif.example.com' } })).status, 200);
  await w.remoteOn('cloudflare-named'); const s = await st(); assert.equal(s.remote.url, 'https://aif.example.com'); assert.equal(s.remote.permanence, 'permanent'); const c = w.calls().pop(); assert.ok(!JSON.stringify(c).includes(token)); assert.ok(c.args.includes('--token-file')); assert.ok(!JSON.stringify(s).includes(token)); assert.equal(fs.statSync(w.p.tunnelToken).mode & 0o077, 0); for (const f of ['recovery.log', 'access.log']) assert.ok(!fs.readFileSync(w.p.at(f), 'utf8').includes(token)); await off();
});
test('8: with remote access on, every AIF port is still loopback-only; the tunnel program is what faces the network', async () => {
  await w.remoteOn(); const lines = fs.readFileSync('/proc/net/tcp', 'utf8').split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((c) => c[3] === '0A'); const portOf = (n: number) => lines.filter((c) => parseInt(c[1].split(':')[1], 16) === n).map((c) => c[1].split(':')[0]);
  for (const p of [w.h.gate.localPort(), Number(w.h.backend.readyValue), Number(w.h.dashboard.readyValue), Number(/127\.0\.0\.1:(\d+)/.exec(w.calls().pop().args.join(' '))![1])]) { assert.deepEqual(portOf(p), ['0100007F']); if (w.addr !== '127.0.0.1') await assert.rejects(send({ address: w.addr, port: p, path: '/' })); }
});
test('after a restart remote access stays off unless the owner chose otherwise; then it comes back by itself', async () => {
  await w.h.shutdown('test'); fs.writeFileSync(w.p.at('remote-wanted'), 'cloudflare-quick'); await w.start(); await w.ready(); await w.owner(); await sleep(300); assert.equal(w.h.remote.state, 'off', 'even if a leftover note says it was on'); assert.equal(fs.existsSync(w.p.at('remote-wanted')), false); await w.local('POST', '/host/api/settings', { remotePort: 0, remote: { resumeAfterRestart: true } }); await w.remoteOn(); const n = w.calls().length; await w.h.shutdown('test'); await until(() => !alive(w.calls().pop().pid), 5000); await w.start(); await w.ready(); await until(() => w.h.remote.state === 'online', 20_000); assert.equal(w.calls().length, n + 1, 'exactly one new tunnel program'); await w.owner(); await off();
});
test('6: alerts wait while offline and arrive once afterwards; the host journal verifies', async () => {
  const got: any[] = []; const srv = http.createServer((q, r) => { let b = ''; q.on('data', (d) => (b += d)); q.on('end', () => { got.push(JSON.parse(b)); r.end('ok'); }); }).listen(0, '127.0.0.1'); await until(() => srv.listening); assert.equal((await w.local('POST', '/host/api/settings', { alerts: { webhookUrl: `http://127.0.0.1:${(srv.address() as any).port}/x` } })).status, 200);
  await w.remoteOn(); await until(() => got.length === 1); w.internet = false; await until(() => w.h.net.state === 'offline'); await off(); await sleep(300); assert.equal(got.length, 1); assert.equal((await st()).queue.queued, 1); w.internet = true; await until(() => got.length === 2); await sleep(300); assert.deepEqual(got.map((g) => g.type), ['aif.remote.on', 'aif.remote.off']); assert.equal(new Set(got.map((g) => g.deliveryId)).size, 2); srv.close(); srv.closeAllConnections();
  assert.equal(w.h.logs.journal.verify().ok, true);
});
