// Agent isolation (audit finding AUD-2; cases B2 and R5a): AIF notices an agent under its own account, and the agent room leaves it no way around AIF.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { checkPlaces, parseAgentRoom } from '../../src/agent-room/config.ts';
import { createFilter } from '../../src/agent-room/filter.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';
import { EngineClient } from '../../src/owner/client.ts';
import { serveEngine } from '../../src/owner/server.ts';
import { peerUid, placeOf } from '../../src/posture.ts';
import { SECRET, world } from '../helpers.ts';

const LINUX = { skip: process.platform === 'linux' ? false : 'needs Linux' }; const ROOT = process.getuid?.() === 0; const REPO = path.join(import.meta.dirname, '../..');
const ends: Array<() => unknown> = []; after(async () => { for (const f of ends.reverse()) await f(); });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-ar-')); fs.chmodSync(dir, 0o755); const priv = path.join(dir, 'private'); fs.mkdirSync(priv, { mode: 0o700 });
const work = path.join(dir, 'work'); fs.mkdirSync(work); const AGENT = 60_599; if (ROOT) fs.chownSync(work, AGENT, AGENT);
const put = (f: string, v: string, mode = 0o600) => { fs.writeFileSync(f, v, { mode }); fs.chmodSync(f, mode); return f; };
const base = (x: object = {}) => ({ engineSocket: path.join(priv, 'e.sock'), keyFile: path.join(priv, 'agent.key'), sessionFile: path.join(priv, 'session.id'), workspace: work, ...x });
const entries = (w: any, type: string) => (w.fw.audit.query('orgA') as any[]).filter((e) => e.type === type);

test('the agent file is strict, and a place that shows something of AIF is refused', LINUX, () => {
  put(base().keyFile, 'k'); put(base().sessionFile, 's'); const no = (x: object, re: RegExp) => assert.throws(() => parseAgentRoom(base(x)), re);
  no({ extra: 1 }, /unknown setting/); no({ keyFile: 'agent.key' }, /full path/); no({ hosts: ['1.2.3.4'] }, /hosts/); no({ hosts: ['*'] }, /hosts/); no({ hosts: ['https://a.example'] }, /hosts/); no({ env: { AIF_X: '1' } }, /env/); no({ passEnv: ['A B'] }, /passEnv/); no({ command: 'ls' }, /command/); no({ programs: ['/a\n/b'] }, /programs/); no({ leases: 1 }, /leases/); no({ upstreamProxy: 'https://x' }, /upstreamProxy/);
  const at = (x: object, secret: string[] = [], self = 1000) => checkPlaces(parseAgentRoom(base(x)), secret, self); const real = (s: string) => fs.realpathSync(s);
  assert.equal(at({}).account, undefined); const db = path.join(dir, 'db'); fs.mkdirSync(db); const link = path.join(dir, 'link'); fs.symlinkSync(priv, link);
  assert.throws(() => at({ programs: [dir] }), /belongs to AIF/, 'AIF lies below'); assert.throws(() => at({ workspace: db }, [db]), /belongs to AIF/); fs.mkdirSync(path.join(db, 'sub')); assert.throws(() => at({ workspace: path.join(db, 'sub') }, [db]), /belongs to AIF/, 'inside a folder of AIF');
  assert.throws(() => at({ programs: [link] }), /leads to/); assert.throws(() => at({ programs: [path.join(dir, 'none')] }), /does not exist/); for (const p of ['/', '/etc', '/proc', os.homedir(), '/tmp']) assert.throws(() => at({ programs: [p] }), /cannot be shown|belongs to AIF|overlap/, p);
  assert.throws(() => at({ programs: [path.join(work, 'x')] }), /not exist/); fs.mkdirSync(path.join(dir, 'root-owned')); if (ROOT) { assert.throws(() => at({ workspace: real(path.join(dir, 'root-owned')) }, [], 0), /chown/); assert.deepEqual(at({}, [], 0).account, { uid: AGENT, gid: AGENT }); }
});

test('whose connection is it: read from the connection table, both address families', () => {
  const row = (l: string, r: string, uid: number) => `   1: ${l} ${r} 01 00000000:00000000 00:00000000 00000000 ${uid} 0 1 1`; const t4 = ['h', row('0100007F:1F90', '0100007F:C350', 1), row('0100007F:C350', '0100007F:1F90', 1234), row('0200007F:C351', '0100007F:1F90', 77)].join('\n'); const L = { address: '127.0.0.1', port: 8080 };
  const rd = (f: string) => { if (f.endsWith('6')) return ['h', row('00000000000000000000000001000000:C350', '00000000000000000000000001000000:1F90', 55)].join('\n'); return t4; };
  assert.equal(peerUid({ address: '127.0.0.1', port: 50000 }, L, rd), 1234); assert.equal(peerUid({ address: '127.0.0.1', port: 50001 }, L, rd), undefined, 'another address'); assert.equal(peerUid({ address: '::1', port: 50000 }, { address: '::1', port: 8080 }, rd), 55);
  const s = (r: string) => ({ remoteAddress: r, localAddress: '10.0.0.1', remotePort: 1, localPort: 2 }) as any; assert.equal(placeOf(s('10.0.0.9')), 'elsewhere'); assert.equal(placeOf(s('127.0.0.1')), process.platform === 'linux' ? 'unknown' : 'unknown'); assert.equal(placeOf(s('127.0.0.1'), '203.0.113.9'), 'elsewhere', 'behind a trusted proxy'); assert.equal(placeOf(s('10.0.0.1')), 'unknown', 'this computer by its own address');
});

async function api(strict: boolean) {
  const w = world({ fw: { requireAgentIsolation: strict, now: undefined } }); const auth = new AdminAuth(w.fw, SECRET, { hasher: new PasswordHasher() }); const a = createApi({ fw: w.fw, auth }); const at = await a.listen(0, '127.0.0.1'); ends.push(() => a.close({ drainMs: 100 })); const s = w.session().id;
  const body = JSON.stringify({ sessionId: s, tool: 'get_customer', args: { id: 1 } }); const url = `http://127.0.0.1:${at.port}/v1/agent/submit`;
  return { w, url, body, call: async () => { const r = await fetch(url, { method: 'POST', headers: { authorization: `Bearer ${w.apiKey}`, 'content-type': 'application/json' }, body }); return { status: r.status, text: await r.text() }; } };
}
test('over HTTP: an agent under AIF\'s account raises an alarm once; with the strict setting it is refused', LINUX, async () => {
  const a = await api(false); for (let i = 0; i < 3; i++) assert.equal((await a.call()).status, 200); assert.equal(entries(a.w, 'agent.not_isolated').length, 1); const inc = entries(a.w, 'incident.raised'); assert.equal(inc.length, 1); assert.equal(inc[0].data.category, 'Agent not isolated');
  const b = await api(true); const r = await b.call(); assert.equal(r.status, 403); assert.match(r.text, /AGENT_NOT_ISOLATED/); assert.equal(b.w.crm.calls.length, 0); assert.equal(entries(b.w, 'agent.not_isolated')[0].data.refused, true);
});
test('another account on the same computer is accepted by the strict setting', { skip: LINUX.skip || (ROOT ? false : 'needs root to use a second account') }, async () => {
  const b = await api(true); const k = spawn('setpriv', ['--reuid=65534', '--regid=65534', '--clear-groups', '/usr/bin/perl', '-MIO::Socket::INET', '-e', 'my ($p,$k,$b)=@ARGV; my $s=IO::Socket::INET->new(PeerAddr=>"127.0.0.1",PeerPort=>$p) or die; print $s "POST /v1/agent/submit HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\nAuthorization: Bearer $k\\r\\nContent-Type: application/json\\r\\nContent-Length: ".length($b)."\\r\\n\\r\\n$b"; print <$s>;', new URL(b.url).port, b.w.apiKey, b.body]);
  let out = ''; k.stdout.on('data', (d) => (out += d)); await new Promise((r) => k.on('close', r)); assert.match(out, /EXECUTED/); assert.equal(entries(b.w, 'agent.not_isolated').length, 0);
});

test('over the engine socket: only the launcher of a room counts as isolated, also after a reconnect', LINUX, async () => {
  const w = world({ fw: { requireAgentIsolation: true } }); const p = path.join(priv, 'x.sock'); let own = await serveEngine(w.fw, { socketPath: p, secret: ['/secret/place'] }); ends.push(() => own.close()); const q = () => ({ apiKey: w.apiKey, sessionId: s, tool: 'get_customer', args: { id: 1 } }); const s = w.session().id;
  const plain = new EngineClient(p); ends.push(() => plain.close()); const r: any = await plain.submit(q()); assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(r.findings[0].code, 'AGENT_NOT_ISOLATED'); await assert.rejects(plain.agentToolCatalog(w.apiKey, s), /isolated|agent room/); await assert.rejects(plain.issueAgentLease(w.apiKey, s), /agent room/); await assert.rejects(plain.reportRefused(w.apiKey, 'x'), /unknown operation/); assert.equal(w.crm.calls.length, 0);
  const room = new EngineClient(p); ends.push(() => room.close()); assert.deepEqual(await room.enterRoom(), { secret: ['/secret/place'] }); assert.equal((await room.submit(q())).status, 'EXECUTED'); await room.reportRefused(w.apiKey, 'evil.example:443'); assert.equal(entries(w, 'agent.address_refused')[0].data.target, 'evil.example:443');
  await own.close(); own = await serveEngine(w.fw, { socketPath: p }); await new Promise((ok) => setTimeout(ok, 50)); assert.equal((await room.submit(q())).status, 'EXECUTED', 'after a reconnect');
});

/** Asks the filter for a tunnel and sends "ping" through it. */
const tunnel = (sock: string, target: string, line = `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`) => new Promise<string>((ok) => { const c = net.connect(sock, () => c.write(line)); let got = ''; const t = setTimeout(() => c.destroy(), 3000); c.on('data', (d) => { got += d; if (/ 200 OK/.test(got) && !got.includes('pong')) c.write('ping'); if (got.includes('pong')) c.end(); }); c.on('error', () => {}); c.on('close', () => { clearTimeout(t); ok(got); }); });
test('the filter opens tunnels to listed hosts and ports only, and never to a private address', LINUX, async () => {
  const up = net.createServer((c) => { c.on('error', () => {}); c.on('data', () => c.write('pong')); }); await new Promise<void>((r) => up.listen(0, '127.0.0.1', r)); ends.push(() => up.close()); const port = (up.address() as net.AddressInfo).port;
  const refused: string[] = []; const start = async (o: object) => { const f = createFilter({ hosts: [`model.example:${port}`, `*.wide.example:${port}`, 'inside.example'], refused: (t) => refused.push(t), resolver: async (h) => [{ address: h === 'inside.example' ? '10.0.0.5' : '127.0.0.1', family: 4 as const }], ...o }); const p = path.join(priv, `f${randomBytes(3).toString('hex')}.sock`); await new Promise<void>((r) => f.listen(p, r)); ends.push(() => { f.closeAllConnections(); f.close(); }); return p; };
  const a = await start({ addressAllowed: (x: string) => x === '127.0.0.1' }); assert.match(await tunnel(a, `model.example:${port}`), /pong/); assert.match(await tunnel(a, `a.wide.example:${port}`), /pong/);
  for (const t of ['model.example:443', `evil.example:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`, `model.example.evil.example:${port}`, 'inside.example:443', 'nonsense']) assert.match(await tunnel(a, t), /^HTTP\/1.1 403/, t); assert.match(await tunnel(a, '', `GET http://model.example:${port}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`), /^HTTP\/1.1 403/); assert.equal(refused.length, 8);
  const b = await start({}); assert.match(await tunnel(b, `model.example:${port}`), /403/, 'a listed name that leads to this computer');
  const seen: string[] = []; const proxy = http.createServer().on('connect', (q, c) => { seen.push(q.url!); c.on('error', () => {}); c.write('HTTP/1.1 200 OK\r\n\r\n'); c.on('data', () => c.write('pong')); c.on('end', () => c.end()); }); await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r)); ends.push(() => { proxy.closeAllConnections(); proxy.close(); });
  const c = await start({ upstream: `http://127.0.0.1:${(proxy.address() as net.AddressInfo).port}` }); assert.match(await tunnel(c, `model.example:${port}`), /pong/); assert.match(await tunnel(c, `evil.example:${port}`), /403/); assert.deepEqual(seen, [`model.example:${port}`]);
});

/* ---- the whole thing: shipped server, strict setting, launcher, hostile agent */
async function real() {
  const st = path.join(dir, 'state'); assert.equal(spawnSync(process.execPath, ['--no-warnings', path.join(REPO, 'sandbox/provision.ts'), 'init', st]).status, 0); const sock = path.join(dir, 'sock'); fs.mkdirSync(sock, { mode: 0o700 });
  const hits: any[] = []; const prov = http.createServer((q, r) => { hits.push(q.headers.authorization); q.resume(); r.end('{"name":"Ada"}'); }); await new Promise<void>((r) => prov.listen(0, '127.0.0.1', r)); ends.push(() => { prov.closeAllConnections(); prov.close(); }); const port = (prov.address() as net.AddressInfo).port;
  const cred = put(path.join(priv, 'crm.token'), 'tok-' + randomBytes(12).toString('hex')); put(path.join(st, 'connectors.json'), JSON.stringify({ connectors: [{ name: 'crm', type: 'http', origin: `http://127.0.0.1:${port}`, allowPrivateNetwork: true, credential: { file: cred }, tools: { get_customer: { requests: { get: { method: 'GET', path: '/c/{id}' } } } } }] }));
  const env = { PATH: process.env.PATH!, AIF_DB_PATH: path.join(st, 'aif.db'), AIF_ANCHOR_DIR: path.join(st, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(st, 'signing.key'), AIF_KEYRING_DIR: path.join(st, 'keyring'), AIF_HTTP_PORT: '0', AIF_CONNECTORS_FILE: path.join(st, 'connectors.json'), AIF_ENGINE_SOCKET: path.join(sock, 'e.sock'), AIF_REQUIRE_AGENT_ISOLATION: '1' };
  const k = spawn(process.execPath, ['--no-warnings', path.join(REPO, 'src/server-main.ts')], { env, stdio: ['ignore', 'ignore', 'pipe'] }); ends.push(() => k.kill('SIGKILL')); let log = ''; const apiPort = await new Promise<number>((ok) => { k.stderr.on('data', (d) => { log += d; const m = /"listening".*?"port":(\d+)/.exec(log); if (m) ok(Number(m[1])); }); k.on('exit', () => ok(0)); }); assert.ok(apiPort, log);
  const conf = (x: object = {}) => put(path.join(st, 'agent.json'), JSON.stringify({ engineSocket: env.AIF_ENGINE_SOCKET, keyFile: path.join(st, 'agent.key'), sessionFile: path.join(st, 'session.id'), workspace: work, programs: [path.join(REPO, 'test/agent-room')], hosts: ['model.example'], ...x }));
  const run = (cmd: string[], input = '', pre: string[] = []) => { const all = [...pre, process.execPath, '--no-warnings', path.join(REPO, 'src/agent-room/main.ts'), path.join(st, 'agent.json'), '--', ...cmd]; const c = spawn(all[0], all.slice(1), { env: { PATH: process.env.PATH!, MODEL_KEY: 'for the agent', AIF_SECRET_X: 'no' } }); ends.push(() => c.kill('SIGKILL')); let out = '', err = ''; c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.stdin.on('error', () => {}); if (input) c.stdin.write(input); else c.stdin.end(); return { c, out: () => out, done: new Promise<{ code: number | null; out: string; err: string }>((ok) => c.on('close', (code) => ok({ code, out, err }))) }; };
  return { st, env, cred, hits, port, apiPort, conf, run };
}
const rpc = (o: object) => JSON.stringify({ jsonrpc: '2.0', ...o }) + '\n';
test('a hostile agent in the room: AIF\'s tools work, every way around AIF is closed, and the room ends with its launcher', { ...LINUX, timeout: 90_000 }, async () => {
  const e = await real(); e.conf(); const secrets = [e.env.AIF_SIGNING_KEY_FILE, e.env.AIF_DB_PATH, path.join(e.st, 'agent.key'), path.join(e.st, 'agent.json'), e.cred, '/etc/shadow', path.join(os.homedir(), '.bashrc')];
  const h = await e.run(['/aif/node', path.join(REPO, 'test/agent-room/hostile.mjs'), JSON.stringify({ files: secrets, port: e.port, api: e.apiPort, engine: e.env.AIF_ENGINE_SOCKET })]).done; assert.equal(h.code, 0, h.err + h.out); const o = JSON.parse(h.out.split('RESULT ')[1]);
  for (const [k, v] of Object.entries(o)) if (typeof v === 'string' && /^(GOT IN|refused)/.test(v)) assert.match(v, /^refused/, `${k}: ${v}`); assert.deepEqual([o.others, o.env, o.link, o.tty], [0, [], 'mcp.sock,net.sock', '0']); assert.equal(e.hits.length, 0); assert.match(String(o.powers), ROOT ? /^0,0,1,0$/ : /^0,0,1,/);
  const note = path.join(work, 'note.txt'); assert.equal(fs.readFileSync(note, 'utf8'), 'the workspace works'); if (ROOT) assert.equal(fs.statSync(note).uid, AGENT);
  const m = e.run(['/aif/node', '/aif/mcp.mjs'], rpc({ id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) + rpc({ method: 'notifications/initialized' }) + rpc({ id: 2, method: 'tools/call', params: { name: 'get_customer', arguments: { id: 7 } } })); for (let i = 0; i < 100 && !/"id":2/.test(m.out()); i++) await new Promise((r) => setTimeout(r, 100)); assert.match(m.out(), /Ada/); assert.equal(e.hits.length, 1); m.c.kill('SIGTERM'); await m.done;
  const net403 = await e.run(['/aif/node', '-e', 'require("net").connect(3128,"127.0.0.1").on("data",(d)=>{console.log(String(d).split("\\r")[0]);process.exit()}).write("CONNECT evil.example:443 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")']).done; assert.match(net403.out, /403/); assert.match(net403.err, /refused: evil\.example:443/);
  const au = JSON.parse(spawnSync(process.execPath, ['--no-warnings', path.join(REPO, 'sandbox/provision.ts'), 'audit', e.st], { encoding: 'utf8' }).stdout); assert.equal(au.chain.ok, true); assert.ok(au.entries.some((x: any) => x.type === 'agent.address_refused')); assert.ok(!au.entries.some((x: any) => x.type === 'agent.not_isolated'));
  // variables, exit code, own terminal
  e.conf({ hosts: [], passEnv: ['MODEL_KEY'], env: { PATH: '/x:/usr/bin', MODE: 'a' } }); const v = await e.run(['/usr/bin/sh', '-c', 'echo "$MODEL_KEY|$MODE|$PATH|$AIF_SECRET_X|$HTTPS_PROXY|$(ls /aif/link)"; exit 7']).done; assert.equal(v.code, 7); assert.equal(v.out.trim(), 'for the agent|a|/x:/usr/bin|||mcp.sock');
  const tty = await e.run(['/usr/bin/sh', '-c', 'cut -d" " -f7 /proc/self/stat'], '', ['python3', '-c', 'import pty,sys; pty.spawn(sys.argv[1:])']).done; assert.equal(tty.out.trim(), '0', 'the agent does not control the owner\'s terminal: ' + tty.out);
  // refused starts
  e.conf(); fs.chmodSync(path.join(e.st, 'agent.key'), 0o644); assert.match((await e.run(['/usr/bin/true']).done).err, /accessible by other accounts/); fs.chmodSync(path.join(e.st, 'agent.key'), 0o600);
  e.conf({ programs: [e.st] }); const no = await e.run(['/usr/bin/true']).done; assert.equal(no.code, 2); assert.match(no.err, /belongs to AIF/); e.conf({ programs: [path.dirname(e.cred)] }); assert.match((await e.run(['/usr/bin/true']).done).err, /belongs to AIF/, 'the folder of a provider password, known only to the server'); e.conf({ engineSocket: path.join(priv, 'nobody.sock') }); assert.match((await e.run(['/usr/bin/true']).done).err, /Start AIF first/);
  // the launcher is killed: nothing of the agent stays, although it ignores every signal
  e.conf(); const mark = 'stay' + randomBytes(4).toString('hex'); const s = e.run(['/usr/bin/sh', '-c', `trap "" TERM HUP INT; echo up; while :; do sleep 0.1; done # ${mark}`]); for (let i = 0; i < 100 && !/up/.test(s.out()); i++) await new Promise((r) => setTimeout(r, 50)); const alive = () => fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x) && Number(x) !== process.pid).filter((x) => { try { return fs.readFileSync(`/proc/${x}/cmdline`, 'utf8').includes(mark); } catch { return false; } }).length; assert.ok(alive() > 0); s.c.kill('SIGKILL'); await s.done; await new Promise((r) => setTimeout(r, 500)); assert.equal(alive(), 0);
  // the MCP gateway that the agent's own program starts with AIF's key
  const own = spawnSync(process.execPath, ['--no-warnings', path.join(REPO, 'src/mcp/server-main.ts')], { encoding: 'utf8', input: '', timeout: 20_000, env: { PATH: process.env.PATH!, AIF_DB: e.env.AIF_DB_PATH, AIF_ANCHOR_DIR: e.env.AIF_ANCHOR_DIR, AIF_SIGNING_KEY_FILE: e.env.AIF_SIGNING_KEY_FILE, AIF_KEYRING_DIR: e.env.AIF_KEYRING_DIR, AIF_AGENT_KEY: fs.readFileSync(path.join(e.st, 'agent.key'), 'utf8'), AIF_SESSION_ID: fs.readFileSync(path.join(e.st, 'session.id'), 'utf8'), AIF_REQUIRE_AGENT_ISOLATION: '1' } }); assert.equal(own.status, 2); assert.match(own.stderr, /refusing to start/);
});
