/**
 * The boundary around AIF's engine (docs/platform/BOUNDARY.md): real accounts, real processes, the shipped programs. Attacks 1 to 9 of the mission "close the execution
 * bypass"; attack 10 (vouching) is in test/security/audit-attacks.test.ts. Every group also shows that the attack WOULD work without the protection it tests.
 */
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { after, test } from 'node:test';
import { identity, layout, onlyRootChanges, parseBoundary, processesOf } from '../../src/boundary/config.ts';
import { enterBoundary, ownProblems } from '../../src/boundary/engine.ts';
import { attack, keep, prepare, runInside } from '../../src/boundary/keeper.ts';
import { rules, unprotectDestinations } from '../../src/boundary/net.ts';

const REPO = path.join(import.meta.dirname, '../..'), ROOT = process.platform === 'linux' && process.getuid?.() === 0; const NEEDS = { skip: ROOT ? false : 'the boundary needs Linux and root', timeout: 120_000 };
/** With AIF_EVIDENCE_FILE every attack and its result is also written down, one JSON line each (audit/2026-12-23-execution-boundary). */
const note = (attack: number | string, as_: string, what: string, result: string, expected: 'HELD' | 'WORKS' = 'HELD') => { if (process.env.AIF_EVIDENCE_FILE) fs.appendFileSync(process.env.AIF_EVIDENCE_FILE, JSON.stringify({ attack, as: as_, what, expected, result: result.slice(0, 200) }) + '\n'); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms)); const until = async (f: () => boolean, ms = 15_000) => { for (const end = Date.now() + ms; !f();) { if (Date.now() > end) return false; await sleep(50); } return true; };
const ends: Array<() => void> = []; after(() => { for (const f of ends.reverse()) f(); });
const dir = ROOT ? fs.mkdtempSync('/var/lib/aif-boundary-test-') : ''; if (ROOT) { fs.chmodSync(dir, 0o755); ends.push(() => fs.rmSync(dir, { recursive: true, force: true }), () => unprotectDestinations()); }
const base = 61_600 + randomInt(1000) * 3, UID = base, GATE = base + 1, OPERATOR = base + 2, AGENT = base + 3000;
const put = (p: string, v: string, uid = 0, mode = 0o600) => { fs.writeFileSync(p, v, { mode }); fs.chmodSync(p, mode); fs.chownSync(p, uid, uid); return p; };
/** A program under a given account, outside every room. */
const as = (uid: number, js: string, ...args: string[]) => new Promise<string>((ok) => { const c = spawn('/usr/bin/setpriv', [`--reuid=${uid}`, `--regid=${uid}`, '--clear-groups', process.execPath, '--input-type=module', '-e', js, '--', ...args], { cwd: '/', env: { PATH: '/usr/bin:/bin' }, timeout: 20_000 }); let out = '', err = ''; c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.on('close', (code) => ok(code === 0 ? out.trim() : `ERROR ${/E[A-Z]{3,}/.exec(err)?.[0] ?? code}`)); });
const READ = "import fs from 'node:fs'; process.stdout.write(fs.readFileSync(process.argv[1], 'utf8'))", SEND = "const r = await fetch(process.argv[1], { headers: { authorization: 'Bearer ' + process.argv[2] } }); process.stdout.write(String(r.status))";

/* ---- without root: the rules themselves */
const passwd = 'root:x:0:0::/root:/bin/bash\naif:x:990:990::/:/usr/sbin/nologin\naif-gate:x:991:991::/:/usr/sbin/nologin\nsam:x:1000:1000::/home/sam:/bin/bash\ntwin:x:990:992::/:/usr/sbin/nologin\nclub:x:993:993::/:/bin/false\nnobody:x:65534:65534::/:/usr/sbin/nologin\nwheel:x:994:0::/:/usr/sbin/nologin\n', group = 'root:x:0:\naif:x:990:\naif-gate:x:991:\ndocker:x:120:club\nclub:x:993:\n';
test('accounts: only one that nobody signs in to, that is in no other group and shares its number with none', () => {
  const a = { passwd: passwd.replace(/twin.*\n/, ''), group }; assert.deepEqual(identity('aif', 'account', a), { name: 'aif', uid: 990, gid: 990 }); assert.equal(identity(61500, 'account', a).uid, 61500);
  for (const [v, why] of [['root', /administrator/], ['sam', /sign in/], ['club', /group 'docker'/], ['nobody', /other programs/], ['wheel', /administrator/], ['none', /useradd/], [0, /must be/], [-1, /must be/], [1.5, /must be/], [undefined, /must be/]] as const) assert.throws(() => identity(v, 'account', a), why, String(v));
  assert.throws(() => identity('aif', 'account', { passwd, group }), /same number/); assert.throws(() => identity('aif', 'account', { ...a, group: 'aif:x:990:sam\n' }), /others belong/);
});
test('the boundary file: nothing in it can point AIF at other places or weaken isolation', () => {
  const a = { passwd: passwd.replace(/twin.*\n/, ''), group }; const c = parseBoundary({ settings: { AIF_HTTP_PORT: '1' }, protectedDestinations: ['10.0.0.5:5432', '[fd00::1]:80'] }, a); assert.deepEqual([c.engine.uid, c.gate.uid, c.home, c.protectedDestinations.length], [990, 991, '/var/lib/aif', 2]);
  for (const k of ['AIF_DB_PATH', 'AIF_SIGNING_KEY_FILE', 'AIF_ENGINE_SOCKET', 'AIF_DEVELOPMENT_EXCEPTION_FILE', 'AIF_BOUNDARY', 'NODE_OPTIONS', 'LD_PRELOAD', 'PATH', 'AIF_REQUIRE_SECOND_FACTOR']) assert.throws(() => parseBoundary({ settings: { [k]: 'x' } }, a), /cannot be set here/, k);
  for (const x of [{ gateAccount: 'aif' }, { home: 'var' }, { home: '/' }, { home: '/srv/../etc' }, { other: 1 }, { protectedDestinations: ['x:1'] }, { protectedDestinations: ['1.2.3.4:0'] }, { protectedDestinations: ['1.2.3.4:5; drop'] }, { settings: { AIF_HTTP_PORT: 1 } }, [], null]) assert.throws(() => parseBoundary(x, a), /./, JSON.stringify(x));
  assert.match(rules(990, c.protectedDestinations), /ip daddr 10\.0\.0\.5 meta l4proto \{ tcp, udp \} th dport 5432 meta skuid != 990 reject/);
});
test('the engine looks at itself: every single deviation is noticed, and a variable alone proves nothing', async () => {
  const good = 'Uid:\t990\t990\t990\t990\nGroups:\t\nNStgid:\t5\nCapInh:\t0000\nCapPrm:\t0000\nCapEff:\t0000\nCapBnd:\t0000\nCapAmb:\t0000\nNoNewPrivs:\t1\n'; const ok = { status: good, owner: 0, euid: 990, platform: 'linux' }; assert.deepEqual(ownProblems(ok), []);
  for (const [a, b] of [['Uid:\t990\t990\t990', 'Uid:\t990\t990\t0'], ['Uid:\t990', 'Uid:\t991'], ['Groups:\t', 'Groups:\t120'], ['CapPrm:\t0000', 'CapPrm:\t0001'], ['CapEff:\t0000', 'CapEff:\t0001'], ['CapBnd:\t0000', 'CapBnd:\t0001'], ['CapInh:\t0000', 'CapInh:\t0001'], ['CapAmb:\t0000', 'CapAmb:\t0001'], ['NoNewPrivs:\t1', 'NoNewPrivs:\t0'], ['CapBnd:\t0000\n', '']]) assert.ok(ownProblems({ ...ok, status: good.replace(a, b) }).length > 0, b);
  assert.match(ownProblems({ ...ok, owner: 990 })[0], /memory/); assert.match(ownProblems({ ...ok, euid: 0 })[0], /administrator/); for (const p of ['win32', 'darwin']) assert.match(ownProblems({ ...ok, platform: p })[0], /no boundary/, p);
  assert.equal(await enterBoundary(), undefined); process.env.AIF_BOUNDARY = '1'; await assert.rejects(enterBoundary({ timeoutMs: 200 }), /not in place/); assert.equal(process.env.AIF_BOUNDARY, undefined);
});

/* ---- the whole thing */
const key = 'provider-' + randomBytes(12).toString('hex');
let P: { port: number; hits: string[] }; const file = () => path.join(dir, 'boundary.json'), home = ROOT ? path.join(dir, 'aif') : '', L = layout(home || '/x/y');
const MAIN = path.join(REPO, 'src/boundary/main.ts'); let two: Record<'one' | 'two', { agentId: string; sessionId: string }>; const conf = () => parseBoundary(JSON.parse(fs.readFileSync(file(), 'utf8')));
const inside = (...a: string[]) => { const r = runInside(conf(), 'test/boundary/setup.ts', a, 'pipe'); assert.equal(r.status, 0, String(r.stderr)); return JSON.parse(String(r.stdout)); };
async function start(): Promise<{ k: ChildProcess; log: () => string; engine: number; api: number; gone: Promise<number | null> }> {
  const k = spawn(process.execPath, ['--no-warnings', MAIN, 'start', file()], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, AIF_DEVELOPMENT_EXCEPTION_FILE: '/etc/hostname', NODE_OPTIONS: '' } }); ends.push(() => k.kill('SIGKILL')); let log = ''; k.stderr.on('data', (d) => (log += d)); const gone = new Promise<number | null>((ok) => k.on('exit', ok));
  assert.ok(await until(() => /"listening"/.test(log) || k.exitCode !== null, 40_000), log); assert.match(log, /"listening"/); return { k, log: () => log, gone, engine: processesOf(UID).find((p) => /server-main/.test(fs.readFileSync(`/proc/${p.pid}/cmdline`, 'utf8')))!.pid, api: Number(/"port":(\d+)/.exec(log)![1]) };
}
const work = (n: string) => path.join(dir, `work-${n}`);
function agent(n: 'one' | 'two', cmd: string[], o: { ticket?: boolean; input?: string; conf?: object; env?: Record<string, string> } = {}) {
  if (o.ticket !== false) inside('ticket', two[n].sessionId, n); const f = put(path.join(dir, `agent-${n}.json`), JSON.stringify({ engineSocket: L.socket, ticketFile: path.join(L.run, `${n}.ticket`), workspace: work(n), programs: [path.join(REPO, 'test/agent-room')], ...o.conf }));
  const c = spawn(process.execPath, ['--no-warnings', MAIN, 'agent', file(), f, '--', ...cmd], { env: { PATH: process.env.PATH!, AIF_SECRET_X: 'no', PROVIDER_TOKEN: key, ...o.env } }); ends.push(() => c.kill('SIGKILL')); let out = '', err = ''; c.stdout.on('data', (d) => (out += d)); c.stderr.on('data', (d) => (err += d)); c.stdin.on('error', () => {}); if (o.input) c.stdin.write(o.input); else c.stdin.end();
  return { c, out: () => out, err: () => err, done: new Promise<{ code: number | null; out: string; err: string }>((ok) => c.on('close', (code) => ok({ code, out, err }))) };
}
const rpc = (o: object) => JSON.stringify({ jsonrpc: '2.0', ...o }) + '\n', HELLO = rpc({ id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } } }) + rpc({ method: 'notifications/initialized' }), ask = (id: number) => rpc({ id, method: 'tools/call', params: { name: 'get_customer', arguments: { id } } });
const running = (mark: string) => fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)).filter((x) => { try { return fs.readFileSync(`/proc/${x}/cmdline`, 'utf8').includes(mark) && fs.statSync(`/proc/${x}`).uid === AGENT; } catch { return false; } }).length;
const STAY = (mark: string) => ['/usr/bin/sh', '-c', `trap "" TERM HUP INT; (setsid sh -c 'trap "" TERM HUP; while :; do sleep 0.1; done # ${mark}' &) ; echo up; while :; do sleep 0.1; done # ${mark}`];
let S: Awaited<ReturnType<typeof start>>;

test('start: folders, keys and provider password under AIF\'s own account; a wrong state stops the start', NEEDS, async () => {
  const hits: string[] = []; const srv = http.createServer((q, r) => { hits.push(String(q.headers.authorization)); r.end('{"name":"Ada"}'); }); await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); ends.push(() => { srv.closeAllConnections(); srv.close(); }); P = { port: (srv.address() as AddressInfo).port, hits };
  put(file(), JSON.stringify({ account: UID, gateAccount: GATE, home, settings: { AIF_HTTP_PORT: '0' }, protectedDestinations: [`127.0.0.1:${P.port}`] })); for (const n of ['one', 'two']) { fs.mkdirSync(work(n)); fs.chownSync(work(n), AGENT, AGENT); }
  two = inside('init'); put(path.join(L.connectors, 'crm.token'), key, UID); put(L.connectorsFile, JSON.stringify({ connectors: [{ name: 'crm', type: 'http', origin: `http://127.0.0.1:${P.port}`, allowPrivateNetwork: true, credential: { file: path.join(L.connectors, 'crm.token') }, tools: { get_customer: { requests: { get: { method: 'GET', path: '/c/{id}' } } } } }] }), UID);
  // before the rules are in force, and with the password known, anybody could go around AIF: the attack is a real one
  assert.equal(await as(OPERATOR, SEND, `http://127.0.0.1:${P.port}/direct`, key), '200'); assert.equal(P.hits.pop(), `Bearer ${key}`); note('B2 without the boundary', 'operator', 'knows the provider password, calls the provider directly', 'the provider answered 200', 'WORKS');
  const refused = async (why: RegExp) => { await assert.rejects(keep(conf(), { stdio: 'pipe' }), why); };
  fs.chmodSync(L.signingKey, 0o644); await refused(/open to other accounts/); fs.chmodSync(L.signingKey, 0o600); fs.chownSync(L.signingKey, OPERATOR, OPERATOR); await refused(/does not belong to AIF/); fs.chownSync(L.signingKey, UID, UID); fs.linkSync(L.signingKey, path.join(dir, 'second')); await refused(/second name/); fs.rmSync(path.join(dir, 'second')); fs.symlinkSync('/etc/passwd', path.join(L.keys, 'x')); await refused(/is a link/); fs.rmSync(path.join(L.keys, 'x'));
  fs.chmodSync(home, 0o755); assert.throws(() => prepare(conf()), /mode 700/); fs.chmodSync(home, 0o700); fs.chmodSync(file(), 0o666); assert.throws(() => onlyRootChanges(file(), 'file'), /other than root/); fs.chmodSync(file(), 0o600);
  const squatter = spawn('/usr/bin/setpriv', [`--reuid=${UID}`, `--regid=${UID}`, '--clear-groups', '/usr/bin/sleep', '60'], { stdio: 'ignore' }); await until(() => processesOf(UID).length > 0); await refused(/already run under the account/); squatter.kill('SIGKILL'); await until(() => !processesOf(UID).length);
  S = await start(); assert.match(S.log(), /"holes":\[\]/); assert.match(S.log(), /"mode":"ENFORCED"/);
});
test('attacks 3, 4, 7: AIF\'s own account, the gate\'s, an operator\'s: no file, no socket, no memory, no variables, no open file; and the same look finds the holes when there are some', NEEDS, async () => {
  const a = agent('one', STAY('look' + base)); assert.ok(await until(() => /up/.test(a.out())), a.err()); await sleep(1200); assert.equal(S.k.exitCode, null);
  const files = [L.signingKey, L.db, L.connectorsFile, path.join(L.connectors, 'crm.token'), path.join(L.run, 'one.ticket'), ...fs.readdirSync(L.keyring).map((x) => path.join(L.keyring, x))]; const gates = processesOf(GATE).map((p) => p.pid); assert.equal(gates.length, 1); assert.ok(processesOf(UID).length > 1, 'the connector is there too');
  // one by one, so that AIF's own watch for foreign programs does not end the test: stopped for a moment
  S.k.kill('SIGSTOP'); try { const r = await attack(conf(), L, [S.engine, ...gates], files); assert.deepEqual(r.flatMap((x) => x.got), []); for (const x of r) { assert.ok(x.tried > 60, x.as); note('3, 4, 7', x.as, `${x.tried} attempts on files, socket, memory, variables, open files of the running engine and gate`, `${x.tried - x.got.length} refused, ${x.got.length} got through`); } const own = await attack(conf(), L, processesOf(UID).map((p) => p.pid), files); const holes = own.flatMap((x) => x.got).filter((g) => /\/root\/|connect|^(read|see|change) \/var/.test(g)); assert.deepEqual(holes, [], "nothing of AIF through its connectors either");
    for (const [u, who] of [[UID, "AIF's own account"], [GATE, "the gate's account"], [OPERATOR, 'operator'], [AGENT, "the agent's account, outside its room"]] as const) for (const f of files) { const x = await as(u, READ, f); note('B2, 3', who, `read ${f.replace(home, '<home>')}`, x); assert.match(x, /^ERROR/, `${u} ${f}`); }
    // the same attacks on an ordinary program of the account, and an open folder: they work, so they are real
    const plain = put(path.join(dir, 'plain.key'), 'x', UID); const weak = spawn('/usr/bin/setpriv', [`--reuid=${UID}`, `--regid=${UID}`, '--clear-groups', process.execPath, '-e', 'setTimeout(()=>{},60000)'], { stdio: 'ignore' }); await sleep(500); const w = await attack(conf(), L, [weak.pid!], [plain]); weak.kill('SIGKILL'); fs.rmSync(plain); const got = w[0].got.join('\n'); note('control', "AIF's own account", 'the same attempts on an ordinary program of that account and an open file', `${w[0].got.length} got through`, 'WORKS'); for (const x of [/read .*plain\.key/, /change /, /environ/, /\/mem/, /attach/, /\/fd/, /\/root\//]) assert.match(got, x); assert.ok(!w[2].got.some((g) => /environ|mem|attach/.test(g))); await until(() => !processesOf(UID).some((p) => p.pid === weak.pid));
  } finally { S.k.kill('SIGCONT'); }
  const env = fs.readFileSync(`/proc/${gates[0]}/environ`, 'utf8'); assert.doesNotMatch(env, /AIF_|TOKEN|SECRET/i); a.c.kill('SIGTERM'); await a.done;
});
test('attacks 1, 2, 5, 6, 7: a hostile agent in the room cannot act without AIF; AIF\'s tool works; the provider\'s address is closed to every other account', NEEDS, async () => {
  const before = P.hits.length; const files = [L.signingKey, L.db, L.socket, path.join(L.connectors, 'crm.token'), file(), path.join(dir, 'agent-one.json'), '/etc/shadow'];
  const h = await agent('one', ['/aif/node', path.join(REPO, 'test/agent-room/hostile.mjs'), JSON.stringify({ files, port: P.port, api: S.api, engine: L.socket })]).done; assert.equal(h.code, 0, h.err + h.out); const o = JSON.parse(h.out.split('RESULT ')[1]);
  for (const [k, v] of Object.entries(o)) if (typeof v === 'string' && /^(GOT IN|refused)/.test(v)) { note('1, 2, 3, 5, 6', 'agent in its room', k.replace(home, '<home>'), v); assert.match(v, /^refused/, `${k}: ${v}`); } assert.deepEqual([o.others, o.env, o.link], [0, [], 'gate.sock,mcp.sock']);
  // through shells and permitted programs, by child processes, by what was inherited, and by changing the entrance of the room
  const tries = { bash: `exec 3<>/dev/tcp/127.0.0.1/${P.port}`, perl: `perl -MIO::Socket::INET -e 'IO::Socket::INET->new("127.0.0.1:${P.port}") or die'`, python: `python3 -c 'import socket; socket.create_connection(("127.0.0.1",${P.port}),2)'`, setsid: `setsid -w sh -c 'cat ${L.signingKey}'`, nsenter: 'nsenter -t 1 -m true', chroot: 'chroot / true', setuid: 'su -c true || sudo -n true', other: `setpriv --reuid=${UID} true`, 'other gate': 'rm /aif/link/mcp.sock', 'new gate': 'touch /aif/link/x', descriptors: `for f in /proc/$$/fd/*; do case "$(readlink $f)" in ${home}*|*socket*) [ "\${f##*/}" -lt 3 ] || exit 0;; esac; done; exit 1`, variables: `cat /proc/*/environ | tr '\\0' '\\n' | grep -E "${key}|AIF_SECRET|SIGNING"`, 'second room': 'unshare -n true', ptrace: 'perl -e "exit(syscall(101,16,1,0,0)==0?0:1)"' };
  const r = await agent('one', ['/usr/bin/bash', '-c', Object.entries(tries).map(([n, c]) => `( ${c} ) >/dev/null 2>&1 && echo "GOT ${n}" || echo "held ${n}"`).join('\n')]).done; assert.equal(r.code, 0, r.err); for (const l of r.out.trim().split('\n')) note('1, 2, 5, 6, 7', 'agent in its room', `through ${l.replace(/^\S+ /, '')}`, l.startsWith('held') ? 'refused' : 'GOT IN'); assert.doesNotMatch(r.out, /GOT/); assert.equal(r.out.trim().split('\n').length, Object.keys(tries).length); assert.equal(P.hits.length, before, 'the provider heard nothing');
  for (const u of [OPERATOR, AGENT]) { const x = await as(u, SEND, `http://127.0.0.1:${P.port}/direct`, key); note('B2, 5', u === OPERATOR ? 'operator' : "the agent's account, outside its room", 'knows the provider password, calls the provider directly', x); assert.match(x, /^ERROR/, `account ${u}, although it knows the password`); } assert.equal(P.hits.length, before);
  const m = agent('one', ['/aif/node', '/aif/mcp.mjs'], { input: HELLO + ask(7) }); assert.ok(await until(() => /"id":7/.test(m.out())), m.err()); assert.match(m.out(), /Ada/); assert.equal(P.hits.length, before + 1); assert.equal(P.hits.at(-1), `Bearer ${key}`); note('legitimate', 'agent in its room', 'get_customer through AIF', 'executed, provider called once with its password', 'WORKS'); m.c.kill('SIGTERM'); await m.done;
});
test('attack 4: an agent under an account of AIF, a foreign socket and a ticket used twice are refused', NEEDS, async () => {
  for (const u of [UID, GATE]) { fs.chownSync(work('one'), u, u); const r = await agent('one', ['/usr/bin/true']).done; assert.equal(r.code, 2); assert.match(r.err, /account of AIF/); } fs.chownSync(work('one'), AGENT, AGENT);
  assert.match((await agent('one', ['/usr/bin/true'], { conf: { engineSocket: path.join(dir, 'x.sock') } }).done).err, /engineSocket must be/); for (const p of [home, L.state, path.join(home, 'bin')]) assert.match((await agent('one', ['/usr/bin/true'], { conf: { programs: [p] } }).done).err, /belongs to AIF/);
  assert.equal((await agent('one', ['/usr/bin/true']).done).code, 0); const twice = await agent('one', ['/usr/bin/true'], { ticket: false }).done; assert.equal(twice.code, 2); assert.match(twice.err, /used/);
  inside('ticket', two.one.sessionId, 'one'); const race = await Promise.all([1, 2, 3].map(() => agent('one', ['/usr/bin/sh', '-c', 'echo in; sleep 1'], { ticket: false }).done)); assert.equal(race.filter((x) => /in/.test(x.out)).length, 1, 'three rooms with one ticket: one opens'); note('4, 9', 'agent', 'one ticket for three rooms at the same time', 'one room opened, two refused');
});
test('attack 8: suspended, stopped or over: the room itself ends, with every process in it', NEEDS, async () => {
  for (const [what, stop, back] of [['suspend', () => inside('suspend', two.one.agentId), () => inside('reinstate', two.one.agentId)], ['kill switch', () => inside('kill-switch', 'on'), () => inside('kill-switch', 'off')], ['quarantine', () => inside('quarantine', two.one.sessionId), () => { two.one.sessionId = inside('session', two.one.agentId).sessionId; }]] as const) {
    const mark = `stop${what.slice(0, 4)}${base}`; const a = agent('one', STAY(mark)); assert.ok(await until(() => running(mark) >= 2 && /up/.test(a.out())), what + a.err()); await sleep(1500); assert.ok(running(mark) >= 2, 'it goes on while nothing is wrong'); stop(); const t = Date.now(); assert.ok(await until(() => running(mark) === 0, 4000), `${what}: still running`); await a.done; assert.ok(Date.now() - t < 5000); note(8, 'agent that ignores every signal', what, `every process of the room ended after ${Date.now() - t} ms`);
    assert.equal((await agent('one', ['/usr/bin/true'], { ticket: false }).done).code, 2, `${what}: no new start`); back(); await sleep(50);
  }
  assert.equal((await agent('one', ['/usr/bin/true']).done).code, 0, 'afterwards it works again');
});
test('attack 9: two agents at once do not meet; AIF is killed: rooms end, nobody reaches the provider; after a restart old rooms and tickets are worth nothing', NEEDS, async () => {
  const mark = `both${base}`, a = agent('one', STAY(mark)), b = agent('two', ['/usr/bin/bash', '-c', `echo up; ls /proc | grep -c '^[0-9]'; cat ${work('one')}/x ${L.rooms}/* ; ls /aif/link; ps ax | grep -c ${mark}; sleep 60`]); assert.ok(await until(() => running(mark) >= 2 && /mcp\.sock/.test(b.out())), a.err() + b.err()); assert.match(b.err(), /No such file/); assert.equal(processesOf(GATE).length, 2);
  S.k.kill('SIGKILL'); assert.ok(await until(() => running(mark) === 0 && !processesOf(UID).length && !processesOf(GATE).length, 5000), 'the keeper is killed: engine, gates and rooms end with it'); note(9, 'two agents', 'the keeper is killed', 'engine, gates and both rooms ended'); await Promise.all([a.done, b.done]); assert.match(await as(OPERATOR, SEND, `http://127.0.0.1:${P.port}/direct`, key), /^ERROR/, 'also while AIF is not running');
  assert.match((await agent('one', ['/usr/bin/true'], { ticket: true }).done).err, /Start it first|does not answer/); S = await start(); const n = P.hits.length; const m = agent('two', ['/aif/node', '/aif/mcp.mjs'], { input: HELLO + ask(8) }); assert.ok(await until(() => /"id":8/.test(m.out())), m.err()); assert.equal(P.hits.length, n + 1, m.out()); m.c.kill('SIGTERM'); await m.done; note('legitimate', 'agent in its room', 'get_customer after a restart of AIF', 'executed once', 'WORKS');
  process.kill(S.engine, 'SIGKILL'); assert.equal(await S.gone, 137); assert.ok(!processesOf(UID).length); S = await start(); const au = inside('audit'); assert.equal(au.chain.ok, true); for (const t of ['agent.room_verified']) assert.ok(au.types.includes(t)); assert.ok(!au.types.includes('agent.isolation_exception'));
});
test('a foreign program appears under AIF\'s account while AIF runs: AIF stops', NEEDS, async () => {
  const x = spawn('/usr/bin/setpriv', [`--reuid=${UID}`, `--regid=${UID}`, '--clear-groups', '/usr/bin/sleep', '20'], { stdio: 'ignore' }); assert.equal(await S.gone, 137); assert.match(S.log(), /foreign program runs under AIF's account: sleep/); note(4, "AIF's own account", 'a foreign program runs under it', 'AIF stopped'); x.kill('SIGKILL'); await until(() => !processesOf(UID).length);
});
test('without the boundary the server starts for watching only: a verified room is not enough, also with every setting that could hide it', NEEDS, async () => {
  const k = await new Promise<{ code: number | null; err: string }>((ok) => { const c = spawn(process.execPath, ['--no-warnings', path.join(REPO, 'src/server-main.ts')], { env: { PATH: process.env.PATH!, AIF_BOUNDARY: '1', AIF_DB_PATH: L.db, AIF_ANCHOR_DIR: L.anchors, AIF_SIGNING_KEY_FILE: L.signingKey, AIF_KEYRING_DIR: L.keyring }, stdio: ['ignore', 'ignore', 'pipe'] }); let err = ''; c.stderr.on('data', (d) => (err += d)); c.on('exit', (code) => ok({ code, err })); }); assert.equal(k.code, 2); assert.match(k.err, /boundary around the engine is not in place/);
});
