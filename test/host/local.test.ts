/** Host runtime v1, required checks 1-5, 8 (local part) and 10: real processes, real files, this computer only. */
import { test, after } from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import path from 'node:path'; import net from 'node:net'; import { spawn, spawnSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { World, alive, freePort, send, sleep, until } from './world.ts'; import { AlreadyRunning, HostManager } from '../../src/host/manager.ts'; import { stepAt, totp } from '../../src/auth/second-factor.ts';
const ROOT = fileURLToPath(new URL('../../', import.meta.url)); const MAIN = path.join(ROOT, 'src/host/main.ts'); const worlds: World[] = []; const mk = (c?: any) => { const w = new World(c); worlds.push(w); return w; };
after(async () => { for (const w of worlds) await w.end(); });
/** Every process that belongs to this home folder. */
const family = (w: World) => fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d)).filter((d) => { try { return fs.readFileSync(`/proc/${d}/cmdline`, 'utf8').includes(w.home) && alive(Number(d)); } catch { return false; } }).map(Number);
const cli = (w: World, args: string[], env: Record<string, string> = {}) => { const k = spawn('sh', [path.join(ROOT, 'launch/start-aif.command'), ...args], { env: { ...process.env, AIF_HOME: w.home, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); let out = ''; k.stdout.on('data', (d) => (out += d)); k.stderr.on('data', (d) => (out += d)); return { k, out: () => out }; };

test('1+2+3: the launcher starts engine and dashboard, checks them, and only then opens the browser at 127.0.0.1', async () => {
  const w = mk(); await w.setup(); await w.h.shutdown('test'); assert.equal(family(w).length, 0);
  const rec = path.join(w.tdir, 'browser.log'); const fake = path.join(w.tdir, 'browser.mjs');
  fs.writeFileSync(fake, `#!${process.execPath}\nimport fs from 'node:fs'; const u=process.argv[2]; const o=new URL(u).origin; const h=await fetch(o+'/v1/health').then(async r=>({s:r.status,b:await r.json()})).catch(e=>({s:0,b:String(e)})); fs.writeFileSync(${JSON.stringify(rec)}, JSON.stringify({u,h}));`); fs.chmodSync(fake, 0o755);
  const c = cli(w, [], { AIF_BROWSER: fake });
  try {
    await until(() => fs.existsSync(rec) && fs.readFileSync(rec, 'utf8').length > 5, 60_000); const r = JSON.parse(fs.readFileSync(rec, 'utf8'));
    assert.match(r.u, /^http:\/\/127\.0\.0\.1:\d+\/host\/#open=/); assert.equal(r.h.s, 200, 'AIF already answered when the browser was opened'); assert.equal(r.h.b.data.status, 'ok');
    const again = cli(w, ['--no-open']); await new Promise((d) => again.k.on('exit', d)); assert.match(again.out(), /already running/); assert.match(again.out(), /#open=/, 'a second start opens the running copy');
    const st = spawnSync(process.execPath, ['--no-warnings', MAIN, 'status', '--home', w.home], { encoding: 'utf8' }); assert.equal(st.status, 0); assert.match(st.stdout, /AIF is running on this computer/);
  } finally { c.k.kill('SIGTERM'); }
  assert.equal(await new Promise((d) => (c.k.exitCode !== null ? d(c.k.exitCode) : c.k.on('exit', d))), 0); assert.match(c.out(), /Your data is saved/); assert.equal(fs.existsSync(w.p.at('running')), false); await until(() => family(w).length === 0, 5000);
  assert.equal(spawnSync(process.execPath, ['--no-warnings', MAIN, 'status', '--home', w.home]).status, 4);
});

test('3: AIF starts and signs in with NO network at all (separate network namespace with loopback only)', { skip: spawnSync('unshare', ['-rn', 'true']).status !== 0 && 'network namespaces are not available here' }, async () => {
  const w = mk(); await w.setup(); const pw = w.password; await w.h.shutdown('test');
  const script = path.join(w.tdir, 'inside.mjs');
  fs.writeFileSync(script, `import {spawn} from 'node:child_process'; import os from 'node:os'; import net from 'node:net';
    const k=spawn(process.execPath,['--no-warnings',${JSON.stringify(MAIN)},'--home',${JSON.stringify(w.home)},'--no-open']); let o=''; k.stdout.on('data',d=>o+=d); k.stderr.on('data',d=>o+=d);
    const end=Date.now()+60000; while(!/#open=/.test(o)){ if(Date.now()>end) break; await new Promise(r=>setTimeout(r,100)); }
    const b=/http:\\/\\/127\\.0\\.0\\.1:\\d+/.exec(o)[0]; const l=await fetch(b+'/v1/auth/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({orgId:'test-agency',userId:'owner',password:process.env.PW})}); const j=await l.json();
    const m=await fetch(b+'/v1/monitor/decisions',{headers:{authorization:'Bearer '+j.data?.token}});
    const outside=await new Promise(r=>{const s=net.connect(443,'1.1.1.1');s.on('connect',()=>r('reached'));s.on('error',e=>r(e.code));});
    await new Promise(r=>setTimeout(r,1500)); k.kill('SIGTERM'); await new Promise(r=>k.on('exit',r));
    console.log(JSON.stringify({ifs:Object.keys(os.networkInterfaces()),login:l.status,monitor:m.status,outside,log:o}));`);
  const up = "import fcntl,socket,struct,os,sys\ns=socket.socket();r=struct.pack('16sh',b'lo',0x41);fcntl.ioctl(s,0x8914,r)\nos.execvp(sys.argv[1],sys.argv[1:])";
  const r = spawnSync('unshare', ['-rn', 'python3', '-c', up, process.execPath, script], { encoding: 'utf8', env: { ...process.env, PW: pw }, timeout: 90_000 }); const j = JSON.parse(r.stdout.trim().split('\n').pop()!);
  assert.deepEqual(j.ifs, ['lo']); assert.equal(j.outside, 'ENETUNREACH'); assert.equal(j.login, 200); assert.equal(j.monitor, 200); assert.match(j.log, /No internet connection\. AIF keeps working/);
});

test('4+10: the Host Manager is killed, then everything is killed at once (as in a power loss) -> full database check, data kept, exactly one of each process', async () => {
  const w = mk(); await w.setup(); await w.h.shutdown('test');
  const a = cli(w, ['--no-open']); await until(() => /#open=/.test(a.out()), 60_000);
  const pids = family(w); const wrappers = pids.filter((p) => fs.readFileSync(`/proc/${p}/cmdline`, 'utf8').includes('child.ts')); assert.equal(wrappers.length, 2, 'one engine, one dashboard');
  const info = JSON.parse(fs.readFileSync(w.p.at('control.json'), 'utf8')); process.kill(info.pid, 'SIGKILL');
  await until(() => family(w).length === 0, 20_000, 'the engine and dashboard end by themselves when the Host Manager is gone'); assert.equal(fs.existsSync(w.p.at('running')), true);
  const b = cli(w, ['--no-open']); try {
    await until(() => /#open=/.test(b.out()), 60_000); assert.match(b.out(), /not shut down normally last time/); assert.match(b.out(), /Database checked \(full\)/);
    const port = Number(/127\.0\.0\.1:(\d+)/.exec(b.out())![1]); const l = await send({ port, method: 'POST', path: '/v1/auth/login', body: { orgId: 'test-agency', userId: 'owner', password: w.password } }); assert.equal(l.status, 200, 'the account created before the crash still works');
    const v = await send({ port, path: '/v1/audit/verify', headers: { authorization: 'Bearer ' + l.json.data.token } }); assert.equal(v.json.data.ok, true);
    assert.equal(family(w).filter((p) => fs.readFileSync(`/proc/${p}/cmdline`, 'utf8').includes('child.ts')).length, 2);
    const hostPid = JSON.parse(fs.readFileSync(w.p.at('control.json'), 'utf8')).pid; for (const p of [hostPid, ...family(w)]) try { process.kill(p, 'SIGKILL'); } catch { /* ended with its parent */ }
    await until(() => family(w).length === 0 && !alive(hostPid), 20_000); await w.start(); await w.ready(); assert.match(w.recovery(), /Database checked \(full\)[^]*Database checked \(full\)/); assert.equal((await w.login()).status, 200);
  } finally { if (b.k.exitCode === null && b.k.signalCode === null) { b.k.kill('SIGTERM'); await new Promise((d) => b.k.on('exit', d)); } }
});

test('4: a crashed or frozen engine is noticed, never reported as online, and restarted once', async () => {
  const w = mk(); await w.setup(); const first = w.h.backend.pid!;
  process.kill(first, 'SIGKILL'); await until(() => w.h.backend.state !== 'healthy', 5000); assert.equal(w.h.overall(), 'unavailable'); assert.match(w.h.headline(), /AIF engine/);
  const page = await w.local('GET', '/', undefined, { accept: 'text/html' }); assert.equal(page.status, 503); assert.match(page.body, /not available right now/); assert.equal((await w.local('GET', '/v1/health')).status, 503); assert.equal((await w.local('GET', '/host/api/status')).json.data.overall, 'unavailable');
  await w.ready(); assert.notEqual(w.h.backend.pid, first); assert.equal((await w.login()).status, 200, 'the dashboard still finds the engine');
  const second = w.h.backend.pid!; process.kill(second, 'SIGSTOP'); await until(() => !w.h.ready(), 10_000, 'a frozen engine is noticed'); await w.ready(); assert.equal(alive(second), false, 'the frozen copy was ended'); assert.notEqual(w.h.backend.pid, second);
  assert.match(w.recovery(), /AIF engine: stopped unexpectedly/); assert.match(w.recovery(), /AIF engine: stopped answering/); assert.match(w.recovery(), /running again/);
});

test('4: an engine that keeps dying is given up on with a clear state; the owner can start it again', async () => {
  const w = mk(); await w.setup({ timing: { probeMs: 200, failuresBeforeRestart: 2, backoffMs: [50], maxRestarts: 2, stopGraceMs: 15_000 } });
  for (let i = 0; i < 3; i++) { const p = w.h.backend.pid; if (p) process.kill(p, 'SIGKILL'); if (i < 2) await until(() => w.h.backend.state === 'healthy' && w.h.backend.pid !== p, 20_000); else await until(() => w.h.backend.state === 'failed', 5000); }
  assert.match(w.h.backend.detail, /Stopped trying after 2 restarts/); assert.equal(w.h.overall(), 'unavailable'); await sleep(400); assert.equal(w.h.backend.pid, undefined);
  assert.equal((await w.local('POST', '/host/api/restart', {})).status, 202); await until(() => w.h.phase !== 'running', 5000).catch(() => {}); await w.ready();
});

test('4: a damaged, missing or older database is never started, and the reason is shown', async () => {
  const w = mk(); await w.setup(); await w.h.shutdown('test'); const good = fs.readFileSync(w.p.db);
  // an older copy put back in place (rollback): take a copy, let AIF move on, put the copy back
  await w.start(); await w.ready(); await w.login(); await w.h.shutdown('test'); const newer = fs.readFileSync(w.p.db); fs.writeFileSync(w.p.db, good);
  await w.start(); await until(() => w.h.phase === 'blocked'); assert.equal(w.h.backend.pid, undefined); assert.match(w.h.headline(), /cannot be proven current/); assert.equal(w.h.overall(), 'unavailable'); await w.owner(); const s = await w.local('GET', '/host/api/status'); assert.equal(s.json.data.database.state, 'unsafe'); assert.match(w.opened[0], /\/host\/#open=[^&]+$/, 'the browser opens the status page, not the app');
  const page = await w.local('GET', '/', undefined, { accept: 'text/html' }); assert.equal(page.status, 503); assert.match(page.body, /cannot be proven current/); await w.h.shutdown('test');
  const bad = Buffer.from(newer); bad.fill(0x5a, 4096 * 2, 4096 * 12); fs.writeFileSync(w.p.db, bad); await w.start(); await until(() => w.h.phase === 'blocked'); assert.match(w.h.db.detail, /damaged|malformed/); await w.h.shutdown('test');
  fs.rmSync(w.p.db); await w.start(); await until(() => w.h.phase === 'blocked'); assert.match(w.h.db.detail, /missing/); assert.equal(fs.existsSync(w.p.db), false, 'no empty database was created in its place'); await w.h.shutdown('test');
  fs.writeFileSync(w.p.db, newer); await w.start(); await w.ready();
});

test('10: one copy per computer; a busy port is avoided; nothing but the front door accepts direct use', async () => {
  const port = await freePort(); const other = net.createServer().listen(port, '127.0.0.1'); await until(() => other.listening);
  const w = mk({ port }); await w.setup(); other.close(); assert.notEqual(w.h.gate.localPort(), port); assert.match(w.recovery(), new RegExp(`Port ${port} is used by another program`));
  await assert.rejects(new HostManager({ paths: w.p, echo: false }).start(), AlreadyRunning); assert.equal(w.h.ready(), true, 'the running copy was not disturbed');
  const direct = await send({ port: Number(w.h.dashboard.readyValue), path: '/' }); assert.equal(direct.status, 403); assert.equal(direct.json.error.code, 'GATE_ONLY');
});

test('5: internet lost and back: AIF keeps working, the change is shown and logged', async () => {
  const w = mk(); await w.setup(); await until(() => w.h.net.state === 'online'); w.internet = false; await until(() => w.h.net.state === 'offline');
  assert.equal(w.h.overall(), 'online'); assert.equal((await w.login()).status, 200); const s = (await w.local('GET', '/host/api/status')).json.data; assert.equal(s.internet.state, 'offline');
  w.internet = true; await until(() => w.h.net.state === 'online'); assert.match(w.recovery(), /internet connection is back/);
});

test('8: the database and the engine have no network address of their own; only loopback ports exist', async () => {
  const w = mk(); await w.setup(); const pids = [process.pid, ...family(w)]; const inodes = new Set<string>();
  const kids = (p: number): number[] => { try { return fs.readFileSync(`/proc/${p}/task/${p}/children`, 'utf8').trim().split(' ').filter(Boolean).map(Number).flatMap((c) => [c, ...kids(c)]); } catch { return []; } };
  for (const p of new Set([...pids, ...kids(process.pid)])) try { for (const f of fs.readdirSync(`/proc/${p}/fd`)) { const l = fs.readlinkSync(`/proc/${p}/fd/${f}`); const m = /^socket:\[(\d+)\]$/.exec(l); if (m) inodes.add(m[1]); } } catch { /* gone */ }
  const listening = ['tcp', 'tcp6'].filter((t) => fs.existsSync(`/proc/net/${t}`)).flatMap((t) => fs.readFileSync(`/proc/net/${t}`, 'utf8').split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((c) => c[3] === '0A' && inodes.has(c[9])).map((c) => c[1].split(':')[0]));
  assert.ok(listening.length >= 3, 'front door, engine and dashboard were found'); assert.deepEqual([...new Set(listening)], ['0100007F'], 'every listening port is on 127.0.0.1');
  for (const p of ['/data/aif.db', '/../data/aif.db', '/..%2f..%2f..%2fdata%2faif.db', '/host/../../data/aif.db', '/host/api/../../data/aif.db']) assert.ok([400, 401, 404].includes((await w.local('GET', p)).status), p);
  if (process.platform !== 'win32') for (const f of [w.p.db, w.p.signingKey, w.p.at('control.json'), w.p.at('access.log')].filter((x) => fs.existsSync(x))) assert.equal(fs.statSync(f).mode & 0o077, 0, f);
});

test('4: backup while running, restore (blocked until reviewed), password reset: through the launcher program', async () => {
  const w = mk(); await w.setup(); const run = (args: string[], input = '') => spawnSync(process.execPath, ['--no-warnings', MAIN, ...args, '--home', w.home], { encoding: 'utf8', input }); const b = path.join(w.tdir, 'copy.db');
  assert.equal(run(['backup', b]).status, 0); assert.equal(run(['restore', b]).status, 1, 'refused while AIF runs'); assert.equal((await w.login()).status, 200); await w.h.shutdown('test');
  const r = run(['restore', b]); assert.equal(r.status, 0, r.stderr + r.stdout); await w.start(); await w.ready(); await w.owner(); const l = await w.login(); assert.equal(l.status, 200); const log = await w.local('GET', '/v1/audit?limit=20', undefined, { authorization: 'Bearer ' + l.json.data.token }); assert.match(log.body, /admin\.restore\.lockdown/, 'restored data starts locked down'); await w.h.shutdown('test');
  const pw = 'New-' + w.password; assert.equal(run(['reset-password'], 'short\n').status, 1); assert.equal(run(['reset-password'], pw + '\n').status, 0); await w.start(); await w.ready(); assert.equal((await w.login()).status, 401); assert.equal((await w.login(undefined, pw)).status, 200);
});

test('second factor on the host: the setting reaches the engine, a sign-in needs the code, and reset-second-factor helps after a lost phone', async () => {
  const w = mk({ requireSecondFactor: true }); await w.setup(); const l = await w.login(); assert.equal(l.status, 200); const auth = { authorization: 'Bearer ' + l.json.data.token }; const own = { confirmPassword: w.password };
  assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).json.data.secondFactor.required, true); const s = await w.local('POST', '/v1/auth/second-factor/start', own, auth); assert.equal(s.status, 200, s.body);
  const c = await w.local('POST', '/v1/auth/second-factor/confirm', { code: totp(s.json.data.secret, stepAt(Date.now())) }, auth); assert.equal(c.status, 200, c.body); assert.equal((await w.login()).status, 401, 'the password alone no longer signs in');
  await w.h.shutdown('test'); const r = spawnSync(process.execPath, ['--no-warnings', MAIN, 'reset-second-factor', '--home', w.home], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr + r.stdout); assert.match(r.stdout, /second factor of owner is off/);
  await w.start(); await w.ready(); assert.equal((await w.login()).status, 200); assert.equal((await w.local('GET', '/v1/auth/session', undefined, auth)).status, 401, 'earlier sign-ins ended');
});

test('the host controls need the launcher\'s one-time link, the right origin and the right address', async () => {
  const w = mk(); await w.setup(); const port = w.h.gate.localPort(); const code = /#open=([^&]+)/.exec(w.opened[0])![1]; const none = { cookie: '' };
  assert.equal((await w.local('POST', '/host/api/session', { code }, none)).status, 401, 'the link works once');
  for (const [m, p] of [['GET', '/status'], ['POST', '/shutdown'], ['POST', '/remote/on'], ['POST', '/setup'], ['GET', '/launch']]) assert.equal((await w.local(m, '/host/api' + p, m === 'POST' ? {} : undefined, none)).status, 401, p);
  assert.deepEqual(Object.keys((await w.local('GET', '/host/api/health', undefined, none)).json.data).sort(), ['instance', 'overall']);
  assert.equal((await w.local('POST', '/host/api/shutdown', {}, { origin: 'https://evil.example' })).status, 403); assert.equal((await w.local('POST', '/host/api/shutdown', {}, { origin: '' })).status, 403); assert.equal((await w.local('POST', '/host/api/shutdown', {}, { 'sec-fetch-site': 'cross-site' })).status, 403);
  assert.equal((await send({ port, host: 'evil.example', path: '/host/api/health' })).status, 421, 'DNS rebinding'); assert.equal((await w.local('GET', '/host/api/status', undefined, { 'cf-connecting-ip': '203.0.113.9' })).status, 403, 'a tunnel pointed at the local port'); assert.equal((await w.local('GET', '/', undefined, { 'x-forwarded-for': '203.0.113.9' })).status, 403);
  assert.equal((await w.local('POST', '/host/api/setup', { orgName: 'Other', userId: 'intruder', password: 'x'.repeat(20) })).status, 409, 'setup cannot run twice'); assert.equal(w.h.ready(), true);
  const cc = String((await w.local('POST', '/host/api/session', { code: new URL(w.h.launchUrl('/')).hash.slice(6).split('&')[0] }, none)).headers['set-cookie']); assert.match(cc, /HttpOnly; SameSite=Strict/);
});
