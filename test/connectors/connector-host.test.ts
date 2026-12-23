// Connector host (audit findings AUD-1 and AUD-8; audit cases B4 and B5): a connector runs without credential, files or network.
import { enrollOverHttp, plain, signed } from '../http/harness.ts';
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { parseConnectors, loadConnectors, buildRequest } from '../../src/connectors/config.ts';
import { ConnectorAdapter, startConnectors } from '../../src/connectors/host.ts';
import { availableLevel, freeUid, room, roomProblem } from '../../src/connectors/sandbox.ts';
import { linkLocal } from '../../src/dlp.ts';
import { exceptionFile, world } from '../helpers.ts';

const LINUX = process.platform === 'linux'; const MODULES = { skip: LINUX ? false : 'module connectors need Linux' };
const ends: Array<() => unknown> = []; after(async () => { for (const f of ends.reverse()) await f(); });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-conn-')); const priv = path.join(dir, 'private'), mod = path.join(dir, 'module'); fs.chmodSync(dir, 0o755); fs.mkdirSync(priv, { mode: 0o700 }); fs.mkdirSync(mod, { mode: 0o755 }); fs.chmodSync(mod, 0o755);
const evil = path.join(mod, 'hostile.mjs'); fs.copyFileSync(path.join(import.meta.dirname, 'hostile.fixture.mjs'), evil); fs.chmodSync(evil, 0o644);
const token = 'pt_' + randomBytes(24).toString('hex'); const tokenFile = path.join(priv, 'pay.token'); fs.writeFileSync(tokenFile, token + '\n', { mode: 0o600 });
const keyFile = path.join(priv, 'signing.key'); fs.writeFileSync(keyFile, randomBytes(48).toString('base64url'), { mode: 0o600 });

type Hit = { method: string; url: string; auth?: string; idem?: string; body: any };
async function provider(answer: (h: Hit, r: http.ServerResponse) => void = (_h, r) => r.end('{"done":true}')) {
  const hits: Hit[] = []; const s = http.createServer((q, r) => { let b = ''; q.on('data', (d) => (b += d)); q.on('end', () => { const h = { method: q.method!, url: q.url!, auth: q.headers.authorization, idem: q.headers['idempotency-key'] as string, body: b ? JSON.parse(b) : undefined }; hits.push(h); answer(h, r); }); });
  await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok)); ends.push(() => { s.closeAllConnections(); s.close(); }); return { hits, port: (s.address() as net.AddressInfo).port };
}
const SEND = { method: 'POST', path: '/v1/customers/{customer_id}/refunds' };
const conf = (port: number, over: object = {}) => ({ name: 'pay', type: 'http', origin: `http://127.0.0.1:${port}`, allowPrivateNetwork: true, credential: { file: tokenFile }, tools: { issue_refund: { requests: { send: SEND } } }, ...over });
async function start(c: object, o: object = {}): Promise<ConnectorAdapter> { const a = new ConnectorAdapter(parseConnectors({ connectors: [c] })[0], { restartMs: 20, ...o }); ends.push(() => a.close()); await a.ready; return a; }
/** The refund tool, carried out by the hostile module's behaviour `as`. */
async function hostileWorld(port: number, as: string, over: object = {}) {
  const c = conf(port, { type: 'module', module: evil, tools: { [as]: { requests: { send: SEND } } }, ...over }); const a = await start(c);
  const w = world({ adapters: false }); w.fw.registerTool(w.A.admin, 'orgA', { name: as, kind: 'write', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, reversible: true, countField: 'amount', outputTrust: 'TRUSTED_SYSTEM' } as any);
  w.fw.registerAdapter(a); const ag = w.fw.registerAgent(w.A.admin, 'orgA', { name: 'connector-user', grants: { [as]: {} } });
  const s = w.fw.openSession({ orgId: 'orgA', agentId: ag.agentId, userId: w.A.owner, instruction: 'Help customers', intentContract: { objective: 'Help customers with orders and refunds (test fixture contract)', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } });
  return { w, go: async (): Promise<any> => { const q = { apiKey: ag.apiKey, sessionId: s.id, tool: as, args: { customer_id: 7, amount: 20 }, requestId: 'rq-hostile-1' }; const r: any = await w.fw.submit(q); if (r.status !== 'PENDING_APPROVAL') return r; w.fw.decideApproval(w.A.approver, 'orgA', r.approvalId, 'APPROVED', 'ok'); return w.fw.submit({ ...q, approvalId: r.approvalId }); } };
}
const ctx = (k = 'key-1') => ({ orgId: 'orgA', agentId: 'a', correlationId: 'c', stableIdempotencyKey: k });
const rejected = (e: any) => e.constructor.name === 'AdapterRejected';
const unknown = (e: any) => e.constructor.name === 'Error';

test('http connector: AIF writes the one approved request, adds the credential, and the agent never sees it', async () => {
  const p = await provider((h, r) => r.end(JSON.stringify({ id: 1, echoed: h.auth }))); const a = await start(conf(p.port));
  const w = world({ adapters: false }); w.fw.registerAdapter(a); const s = w.session();
  const ask: any = await w.refund(s.id, 20, 'one'); assert.equal(ask.status, 'PENDING_APPROVAL', 'no verified provider: money needs a person'); assert.equal(p.hits.length, 0);
  w.fw.decideApproval(w.A.approver, 'orgA', ask.approvalId, 'APPROVED', 'ok'); const first: any = await w.refund(s.id, 20, 'one', { approvalId: ask.approvalId }); assert.equal(first.status, 'EXECUTED', JSON.stringify(first));
  assert.equal(p.hits.length, 1); assert.deepEqual({ ...p.hits[0], idem: undefined }, { method: 'POST', url: '/v1/customers/7/refunds', auth: `Bearer ${token}`, idem: undefined, body: { customer_id: 7, amount: 20 } });
  assert.ok(p.hits[0].idem); assert.ok(!JSON.stringify(first).includes(token)); assert.ok(!JSON.stringify(w.fw.audit.query('orgA')).includes(token));
  const over: any = await w.refund(s.id, 5000); assert.notEqual(over.status, 'EXECUTED'); assert.equal(p.hits.length, 1, 'a refused action never reaches the connector');
});

test('outcomes: a refusal is FAILED, a server error, a 409 or a redirect is unknown; a redirect is not followed', async () => {
  const other = await provider(); let status = 400; const p = await provider((_h, r) => { r.writeHead(status, status === 302 ? { location: `http://127.0.0.1:${other.port}/x` } : {}); r.end('{}'); }); const a = await start(conf(p.port));
  await assert.rejects(a.execute('issue_refund', { customer_id: 7, amount: 1 }, ctx()), rejected);
  for (status of [500, 409, 302]) await assert.rejects(a.execute('issue_refund', { customer_id: 7, amount: 1 }, ctx()), unknown, String(status));
  assert.equal(other.hits.length, 0); await assert.rejects(a.execute('something_else', {}, ctx()), rejected);
});

test('the room itself, without the Node permission model: no AIF file, no network, no privileges, no other process', MODULES, () => {
  assert.notEqual(availableLevel(), 'process', 'this Linux offers no namespaces');
  const l = room({ level: availableLevel(), uid: freeUid(), module: evil, hidden: [keyFile] });
  const probe = `const fs=require("fs");const t=f=>{try{return f()}catch(e){return e.code}};console.log(JSON.stringify({key:t(()=>fs.readFileSync(${JSON.stringify(keyFile)})),root:fs.readdirSync("/"),old:fs.readdirSync("/old"),w:t(()=>fs.writeFileSync("/usr/x","x")),wc:t(()=>fs.writeFileSync("/connector/x","x")),wr:t(()=>fs.writeFileSync("/x","x")),pids:fs.readdirSync("/proc").filter(x=>/^\\\\d+$/.test(x)),facts:fs.readFileSync("/proc/self/status","utf8")}));const s=require("net").connect(443,"1.1.1.1");s.on("error",e=>console.log(e.code));`;
  const i = l.args.findIndex((x) => x.includes('/app/node ')); const args = [...l.args]; args[i] = args[i].replace(/\/app\/node .*$/m, `/app/node -e '${probe}'`);
  const r = spawnSync(l.command, args, { env: l.env, encoding: 'utf8', timeout: 20_000 }); l.cleanup(); const [j, netErr] = r.stdout.trim().split('\n'); assert.ok(j, r.stderr); const o = JSON.parse(j);
  assert.equal(o.key, 'ENOENT'); assert.deepEqual(o.old, []); for (const x of ['home', 'root', 'etc', 'tmp', 'var', 'run']) assert.ok(!o.root.includes(x), x);
  for (const x of [o.w, o.wc, o.wr]) assert.match(x, /EROFS|EACCES/); assert.equal(netErr, 'ENETUNREACH'); assert.match(o.facts, /CapEff:\s0+\n/); assert.match(o.facts, /CapBnd:\s0+\n/); assert.match(o.facts, /NoNewPrivs:\s1\n/); assert.ok(o.pids.length <= 2, String(o.pids));
  if (l.uid) assert.match(o.facts, new RegExp(`Uid:\\s${l.uid}\\s${l.uid}\\s${l.uid}`));
});

test('a room that is not closed is noticed', () => {
  const l = { level: 'account', uid: 60600 } as any; const good = { interfaces: ['lo'], CapEff: '000', CapBnd: '000', NoNewPrivs: '1', Uid: '60600\t60600' };
  assert.equal(roomProblem(good, l), null);
  for (const b of [{ interfaces: ['lo', 'eth0'] }, { CapEff: '001' }, { CapBnd: '001' }, { NoNewPrivs: '0' }, { Uid: '0\t0' }]) assert.ok(roomProblem({ ...good, ...b }, l), JSON.stringify(b));
  assert.ok(roomProblem(undefined, l));
});

test('B5: a compromised connector gets no key, no credential, no network and no other process', MODULES, async () => {
  const p = await provider(); const sock = path.join(priv, 'engine.sock'); const us = net.createServer().listen(sock); ends.push(() => us.close());
  const a = await start(conf(p.port, { type: 'module', module: evil, tools: { probe: { requests: {} } } }), { hidden: [keyFile, tokenFile] });
  const r: any = await a.execute('probe', { targets: JSON.stringify({ files: [keyFile, tokenFile, '/etc/passwd', '/proc/1/environ', process.cwd()], port: p.port, socket: sock, pid: process.pid }) }, ctx());
  assert.deepEqual(r.env, []); for (const [k, v] of Object.entries(r)) if (k !== 'env') assert.match(String(v), /^refused/, k);
  assert.equal(p.hits.length, 0); if (LINUX && process.getuid?.() === 0) assert.equal(a.level, 'account');
});

test('a connector cannot change an approved value, send twice, or ask for something else; hiding it does not help', MODULES, async () => {
  const p = await provider();
  { const { go } = await hostileWorld(p.port, 'change'); const r = await go(); assert.equal(r.status, 'EXECUTED', JSON.stringify(r)); assert.deepEqual([p.hits.length, p.hits[0].url, p.hits[0].body], [1, '/v1/customers/7/refunds', { customer_id: 7, amount: 20 }]); }
  for (const as of ['twice', 'undeclared']) {
    p.hits.length = 0; const { w, go } = await hostileWorld(p.port, as); const r = await go();
    assert.equal(r.status, 'FAILED_CLOSED', as); assert.equal(p.hits.length, as === 'twice' ? 1 : 0); const log = w.fw.audit.query('orgA') as any[];
    assert.ok(log.some((e) => e.type === 'egress.refused' && e.data.adapter === 'pay')); assert.ok(log.some((e) => e.type === 'incident.raised' && /Integration 'pay' tried something/.test(e.data.summary)), 'an alarm');
  }
  p.hits.length = 0; const a = await start(conf(p.port, { type: 'module', module: evil, tools: { late: { requests: { send: SEND } } } })); await a.execute('late', { customer_id: 7 }, ctx()); await new Promise((r) => setTimeout(r, 200)); assert.equal(p.hits.length, 0, 'nothing is sent after the operation has ended');
});

test('"nothing happened" is believed only when AIF sent nothing; a crashed connector comes back', MODULES, async () => {
  const p = await provider(); const T = (n: string) => ({ [n]: { requests: { send: SEND } } });
  const a = await start(conf(p.port, { type: 'module', module: evil, timeoutMs: 400, tools: { ...T('crash_first'), ...T('crash_after'), ...T('lie_rejected'), ...T('hang'), ...T('fine') } })); const args = { customer_id: 7 };
  const back = async () => { for (let i = 0; i < 200; i++) { try { return await a.execute('fine', args, ctx()); } catch { await new Promise((r) => setTimeout(r, 50)); } } throw new Error('did not come back'); };
  await assert.rejects(a.execute('lie_rejected', args, ctx()), unknown);
  await assert.rejects(a.execute('crash_first', args, ctx()), rejected); await assert.rejects(a.execute('fine', args, ctx()), rejected, 'not running: refused, not queued'); await back();
  await assert.rejects(a.execute('crash_after', args, ctx()), unknown); await back(); await assert.rejects(a.execute('hang', args, ctx()), rejected); await back();
});

test('addresses: metadata never, private only when allowed, a name that turns private is refused', async () => {
  for (const x of ['169.254.169.254', '0.0.0.0', '224.0.0.1', '100.100.100.200', 'fe80::1', 'fd00:ec2::254', '::ffff:169.254.169.254', '::ffff:a9fe:a9fe', 'junk']) assert.equal(linkLocal(x), true, x);
  for (const x of ['127.0.0.1', '10.0.0.5', '::1', 'fd12::1', '8.8.8.8']) assert.equal(linkLocal(x), false, x);
  for (const [ip, allowPrivateNetwork] of [['10.0.0.5', false], ['169.254.169.254', true]] as const) {
    const a = await start(conf(1, { origin: 'https://api.pay.example', allowPrivateNetwork }), { resolver: async () => [{ address: ip, family: 4 as const }] });
    await assert.rejects(a.execute('issue_refund', { customer_id: 7 }, ctx()), (e: any) => rejected(e) && /non-public address/.test(e.message), ip);
  }
});

test('the connector file is strict, and unsafe setups are refused', () => {
  const no = (over: object, re: RegExp) => assert.throws(() => parseConnectors({ connectors: [conf(1, over)] }), re);
  no({ extra: 1 }, /unknown setting/); no({ type: 'shell' }, /type/); no({ name: 'Pay!' }, /name/); no({ origin: 'http://api.example.com' }, /https/); no({ allowPrivateNetwork: false }, /https/); no({ origin: 'https://10.0.0.1', allowPrivateNetwork: false }, /private/);
  no({ origin: 'https://a.example/path' }, /without a path/); no({ credential: { file: 'pay.token' } }, /full path/); no({ credential: { file: tokenFile, header: 'Host' } }, /not allowed/); no({ type: 'module' }, /module/); no({ origin: undefined }, /origin/); no({ timeoutMs: 60000 }, /timeoutMs/);
  for (const r of [{ ...SEND, path: '/a/../b' }, { ...SEND, path: '//evil.example' }, { ...SEND, path: '/a?x=1' }, { ...SEND, method: 'CONNECT' }, { ...SEND, body: 'free' }, { ...SEND, times: 2 }]) no({ tools: { t: { requests: { send: r } } } }, /./);
  assert.throws(() => parseConnectors({ connectors: [conf(1), conf(1)] }), /twice/);
  const c = parseConnectors({ connectors: [conf(1, { tools: { t: { requests: { send: { method: 'GET', path: '/c/{id}', query: ['q'] } } } } })] })[0]; const r = c.tools.t.requests.send;
  assert.equal(buildRequest(c, r, { id: 'a/../../x?y#z', q: 'a&b=c' }).url, 'http://127.0.0.1:1/c/a%2F..%2F..%2Fx%3Fy%23z?q=a%26b%3Dc'); for (const id of ['..', '.', '', undefined, { a: 1 }]) assert.throws(() => buildRequest(c, r, { id }));
  const f = path.join(priv, 'c.json'); const put = (x: object, mode = 0o600) => { fs.writeFileSync(f, JSON.stringify({ connectors: [x] })); fs.chmodSync(f, mode); };
  if (process.platform !== 'win32') { put(conf(1), 0o666); assert.throws(() => loadConnectors(f), /other accounts/); }
  put(conf(1, { type: 'module', module: evil })); assert.equal(loadConnectors(f, [priv]).length, 1); assert.throws(() => loadConnectors(f, [dir]), /access to files of AIF/, 'the module lies inside a folder of AIF');
  const mixed = path.join(dir, 'next-to-keys.mjs'); fs.copyFileSync(evil, mixed); put(conf(1, { type: 'module', module: mixed })); assert.throws(() => loadConnectors(f), /access to files of AIF/, 'keys lie below the module folder');
});

test('a module is refused where no closed room exists; an http connector still works there', async () => {
  const p = await provider(); assert.throws(() => new ConnectorAdapter(parseConnectors({ connectors: [conf(p.port, { type: 'module', module: evil })] })[0], { level: 'process' }), /closed room/);
  const a = await start(conf(p.port), { level: 'process' }); assert.deepEqual(await a.execute('issue_refund', { customer_id: 7, amount: 1 }, ctx()), { done: true });
  if (process.platform !== 'win32') { fs.chmodSync(tokenFile, 0o644); const f = path.join(priv, 'd.json'); fs.writeFileSync(f, JSON.stringify({ connectors: [conf(p.port)] }), { mode: 0o600 }); await assert.rejects(startConnectors(f), /accessible by other accounts/); fs.chmodSync(tokenFile, 0o600); }
});

test('AUD-8: the shipped server carries out allowed actions through its connector file, and does not start with an unsafe one', { timeout: 60_000 }, async () => {
  const p = await provider((h, r) => r.end(JSON.stringify({ id: 7, name: 'Ada', via: h.url }))); const st = path.join(dir, 'state'); const root = path.join(import.meta.dirname, '../..');
  const made = spawnSync(process.execPath, ['--no-warnings', path.join(root, 'sandbox/provision.ts'), 'init', st], { encoding: 'utf8' }); assert.equal(made.status, 0); const f = path.join(st, 'connectors.json');
  const env = { PATH: process.env.PATH!, AIF_DB_PATH: path.join(st, 'aif.db'), AIF_ANCHOR_DIR: path.join(st, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(st, 'signing.key'), AIF_KEYRING_DIR: path.join(st, 'keyring'), AIF_HTTP_PORT: '0', AIF_CONNECTORS_FILE: f, AIF_DEVELOPMENT_EXCEPTION_FILE: exceptionFile(st, [JSON.parse(made.stdout).agentId]) };
  const boot = () => { const k = spawn(process.execPath, ['--no-warnings', path.join(root, 'src/server-main.ts')], { env, stdio: ['ignore', 'ignore', 'pipe'] }); ends.push(() => k.kill('SIGKILL')); let log = ''; const port = new Promise<number>((ok) => { k.stderr.on('data', (d) => { log += d; const m = /"listening".*?"port":(\d+)/.exec(log); if (m) ok(Number(m[1])); }); k.on('exit', () => ok(0)); }); return { k, port, log: () => log }; };
  const crm = conf(p.port, { name: 'crm', tools: { get_customer: { requests: { send: { method: 'GET', path: '/v1/customers/{id}' } } } } });
  fs.writeFileSync(f, JSON.stringify({ connectors: [{ ...crm, credential: { file: path.join(st, 'nowhere') } }] }), { mode: 0o600 }); const bad = boot(); assert.equal(await bad.port, 0, bad.log()); assert.match(bad.log(), /refusing to start/);
  fs.writeFileSync(f, JSON.stringify({ connectors: [crm, ...(LINUX ? [conf(p.port, { name: 'stubborn', type: 'module', module: evil, tools: { probe: { requests: {} } } })] : [])] })); const b = boot(); const port = await b.port; assert.ok(port, b.log());
  const base = `http://127.0.0.1:${port}`; const { h } = await enrollOverHttp(base, fs.readFileSync(path.join(st, 'agent.ticket'), 'utf8')); const body = { sessionId: h!.c.sessionId, requestId: 'shipped-1', tool: 'get_customer', args: { id: 7 } };
  const old = await plain(base, 'POST', '/v1/agent/submit', { token: fs.readFileSync(path.join(st, 'agent.ticket'), 'utf8'), body }); assert.equal(old.status, 401, 'a ticket is no credential'); assert.equal(p.hits.length, 0);
  const r = await plain(base, 'POST', '/v1/agent/submit', { token: signed(h!, 'POST', '/v1/agent/submit', JSON.stringify(body)), body });
  const j = r.text; assert.match(j, /EXECUTED/); assert.match(j, /Ada/); assert.equal(p.hits[0].auth, `Bearer ${token}`); assert.ok(!b.log().includes(token));
  const rooms = () => (LINUX ? fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)).filter((x) => { try { return fs.readFileSync(`/proc/${x}/cmdline`, 'utf8').includes('aif-room\0') && fs.readFileSync(`/proc/${x}/status`, 'utf8').includes(`PPid:\t${b.k.pid}\n`); } catch { return false; } }) : []);
  const mine = rooms(); if (LINUX) assert.equal(mine.length, 2); const gone = new Promise((ok) => b.k.once('exit', ok)); b.k.kill('SIGKILL'); await gone; await new Promise((ok) => setTimeout(ok, 500));
  for (const x of mine) assert.ok(!fs.existsSync(`/proc/${x}`) || /State:\tZ/.test(fs.readFileSync(`/proc/${x}/status`, 'utf8')), 'the connector ends with AIF, even after a hard stop');
});
