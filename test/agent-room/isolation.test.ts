// Default deny: an agent acts only from a room this engine has examined. Weaker settings are narrow, visible and end by themselves.
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';
import { describeIsolation, isolationFromEnv, parseException, parseRemoteAgents } from '../../src/isolation.ts';
import { SocketAgent as EngineClient } from '../support/socket-agent.ts';
import { serveEngine } from '../../src/owner/server.ts';
import { peerUid, placeOf } from '../../src/posture.ts';
import { RoomNotVerified, firstInRoom, roomAlive, verifyRoom } from '../../src/agent-room/verify.ts';
import { APPLY_FILTER, PRCTL, syscallFilter } from '../../src/agent-room/seccomp.ts';
import { SECRET, world } from '../helpers.ts';
import { HeldKey } from '../../src/agent-proof.ts';
import { sha256 } from '../../src/crypto.ts';

const LINUX = { skip: process.platform === 'linux' ? false : 'needs Linux' }; const ROOT = process.getuid?.() === 0;
const ends: Array<() => unknown> = []; after(async () => { for (const f of ends.reverse()) await f(); });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-iso-')); fs.chmodSync(dir, 0o755); const priv = path.join(dir, 'private'); fs.mkdirSync(priv, { mode: 0o700 }); const work = path.join(dir, 'work'); fs.mkdirSync(work); if (ROOT) fs.chownSync(work, 60_599, 60_599);
const until = async (f: () => boolean) => { for (const end = Date.now() + 10_000; !f();) { if (Date.now() > end) throw new Error('not within 10 s: ' + f); await new Promise((r) => setTimeout(r, 10)); } };
const entries = (w: any, type: string) => (w.fw.audit.query('orgA') as any[]).filter((e) => e.type === type);
const NOW = Date.parse('2026-01-01T00:00:00Z'), H = 3_600_000; const good = { agents: ['agt_1'], until: '2026-01-01T08:00:00Z', reason: 'local trial with simulated systems' };

test('whose connection is it: read from the connection table, both address families', () => {
  const row = (l: string, r: string, uid: number) => `   1: ${l} ${r} 01 00000000:00000000 00:00000000 00000000 ${uid} 0 1 1`; const t4 = ['h', row('0100007F:1F90', '0100007F:C350', 1), row('0100007F:C350', '0100007F:1F90', 1234), row('0200007F:C351', '0100007F:1F90', 77)].join('\n'); const L = { address: '127.0.0.1', port: 8080 };
  const rd = (f: string) => { if (f.endsWith('6')) return ['h', row('00000000000000000000000001000000:C350', '00000000000000000000000001000000:1F90', 55)].join('\n'); return t4; };
  assert.equal(peerUid({ address: '127.0.0.1', port: 50000 }, L, rd), 1234); assert.equal(peerUid({ address: '127.0.0.1', port: 50001 }, L, rd), undefined, 'another address'); assert.equal(peerUid({ address: '::1', port: 50000 }, { address: '::1', port: 8080 }, rd), 55);
  const s = (r: string) => ({ remoteAddress: r, localAddress: '10.0.0.1', remotePort: 1, localPort: 2 }) as any; assert.equal(placeOf(s('10.0.0.9')), 'elsewhere'); assert.equal(placeOf(s('127.0.0.1')), 'unknown'); assert.equal(placeOf(s('10.0.0.9'), '203.0.113.9'), 'elsewhere', 'behind a trusted proxy'); assert.equal(placeOf(s('127.0.0.1'), '203.0.113.9'), 'unknown', 'a proxy nobody can identify'); assert.equal(placeOf(s('10.0.0.1')), 'unknown', 'this computer by its own address');
});

test('the two ways to widen the rule are narrow, and a wrong one stops the start', () => {
  assert.deepEqual(parseRemoteAgents(['203.0.113.7', '::ffff:203.0.113.8', '2001:db8::1']), ['203.0.113.7', '203.0.113.8', '2001:db8::1']);
  for (const x of ['127.0.0.1', '::1', '0.0.0.0', '10.0.0.0/8', '*', 'agent.example', '', 7]) assert.throws(() => parseRemoteAgents([x]), /remote agents/, String(x)); const own = Object.values(os.networkInterfaces()).flat().find((i) => i && !i.internal); if (own) assert.throws(() => parseRemoteAgents([own.address]), /this computer/);
  assert.equal(parseException(good, NOW).until, NOW + 8 * H);
  const no = (x: object, re: RegExp, s = {}) => assert.throws(() => parseException({ ...good, ...x }, NOW, s), re); no({ agents: ['*'] }, /no wildcard/); no({ agents: [] }, /1 to 20/); no({ until: '2026-01-02T00:00:01Z' }, /24 hours/); no({ until: 'soon' }, /until/); no({ reason: 'test' }, /reason/); no({ quiet: true }, /unknown setting/);
  no({}, /NODE_ENV=production/, { production: true }); no({}, /listens on 0\.0\.0\.0/, { httpHost: '0.0.0.0' }); no({}, /connector reaches https:\/\/api\.pay\.example/, { origins: ['http://127.0.0.1:1', 'https://api.pay.example'] }); parseException(good, NOW, { httpHost: '127.0.0.1', origins: ['http://localhost:9', 'http://[::1]:9'] });
  const f = path.join(priv, 'x.json'); fs.writeFileSync(f, JSON.stringify({ ...good, until: new Date(Date.now() + H).toISOString() }), { mode: 0o600 }); assert.ok(isolationFromEnv({ AIF_DEVELOPMENT_EXCEPTION_FILE: f }).exception); assert.throws(() => isolationFromEnv({ AIF_DEVELOPMENT_EXCEPTION_FILE: f, NODE_ENV: 'production' }), /production/); fs.chmodSync(f, 0o666); assert.throws(() => isolationFromEnv({ AIF_DEVELOPMENT_EXCEPTION_FILE: f }), /other accounts/); assert.deepEqual(isolationFromEnv({}), {});
  const d = describeIsolation({ exception: { ...good, until: NOW + H } }, NOW, 'win32'); assert.equal(d.mode, 'WEAKENED_FOR_DEVELOPMENT'); assert.equal(d.roomsPossible, false); assert.equal(describeIsolation({ exception: { ...good, until: NOW + H } }, NOW + H, 'linux').mode, 'WATCHING_ONLY', 'over');
  assert.deepEqual(['linux', 'win32', 'darwin'].map((p) => { const x = describeIsolation({}, NOW, p as NodeJS.Platform); return [x.mode, x.roomsPossible]; }), [['WATCHING_ONLY', false], ['WATCHING_ONLY', false], ['WATCHING_ONLY', false]], 'no boundary around the engine: no agent'); const inside = describeIsolation({ protectedEngine: true }, NOW, 'linux'); assert.deepEqual([inside.mode, inside.roomsPossible], ['ENFORCED', true]);
  assert.equal(isolationFromEnv({ AIF_PROTECTED_ENGINE: '1', AIF_BOUNDARY: '1' }).protectedEngine, undefined, 'no variable says so');
});

async function api(agentIsolation?: object, trustProxy?: string[]) {
  const w = world(agentIsolation ? { fw: { agentIsolation } } : {}); const auth = new AdminAuth(w.fw, SECRET, { hasher: new PasswordHasher() }); const a = createApi({ fw: w.fw, auth, trustProxy }); const at = await a.listen(0, '127.0.0.1'); ends.push(() => a.close({ drainMs: 100 })); const s = w.session().id;
  const url = `http://127.0.0.1:${at.port}`, body = JSON.stringify({ sessionId: s, tool: 'get_customer', args: { id: 1 } }); const call = async (h: Record<string, string> = {}, p = '/v1/agent/submit', b: string | undefined = body) => { const r = await fetch(url + p, { method: b === undefined ? 'GET' : 'POST', headers: { authorization: `Bearer ${w.apiKey}`, ...(b === undefined ? {} : { 'content-type': 'application/json' }), ...h }, body: b }); return { status: r.status, text: await r.text() }; };
  /** What a real agent there would do: enroll with a ticket from that place, then one signed request from the same place. */
  const acts = async (h: Record<string, string> = {}) => { const t = w.fw.issueAgentTicket('ownerA', 'orgA', s).ticket, k = new HeldKey(); const e = await call({ ...h, authorization: `Bearer ${t}` }, '/v1/agent/credential', JSON.stringify({ publicKey: k.publicKey, possession: k.possession(sha256(t)) })); if (e.status !== 201) return e;
    return call({ ...h, authorization: `Bearer ${k.proof(JSON.parse(e.text).data.credentialId, 'POST /v1/agent/submit', sha256(body), w.clock.t)}` }); };
  return { w, s, port: at.port, body, call, acts };
}
test('by default every agent call over HTTP from this computer is refused, on every agent route, before anything runs', async () => {
  const a = await api(); const r = await a.call(); assert.equal(r.status, 403); assert.match(r.text, /AGENT_NOT_ISOLATED/); assert.equal(a.w.crm.calls.length, 0);
  for (const [p, b] of [['/v1/agent/authorize', a.body], ['/v1/agent/credential', JSON.stringify({ sessionId: a.s, publicKey: 'A'.repeat(43), possession: 'A'.repeat(86) })], ['/v1/agent/credential/renew', JSON.stringify({ publicKey: 'A'.repeat(43), possession: 'A'.repeat(86) })], [`/v1/agent/sessions/${a.s}/content`, '{"source":"a","text":"b"}'], ['/v1/agent/execute', '{"executionToken":"x","args":{}}']] as const) { const x = await a.call({}, p, b); assert.equal(x.status, 403, p); assert.match(x.text, /AGENT_NOT_ISOLATED/, p); }
  assert.equal(entries(a.w, 'agent.not_isolated').length, 1, 'said once'); assert.equal(entries(a.w, 'agent.not_isolated')[0].data.refused, true); assert.equal(entries(a.w, 'incident.raised').length, 1); assert.equal(a.w.fw.isolationStatus().mode, 'WATCHING_ONLY');
});
test('a call from another computer needs its address on the owner\'s list; a made-up address in a header does not help', async () => {
  const a = await api({ protectedEngine: true, remoteAgents: ['203.0.113.7'] }, ['127.0.0.1']); assert.equal((await a.acts({ 'x-forwarded-for': '203.0.113.7' })).status, 200); for (const x of ['203.0.113.8', '127.0.0.1', '203.0.113.7, 198.51.100.1', '203.0.113.7, 127.0.0.1, junk']) assert.equal((await a.acts({ 'x-forwarded-for': x })).status, 403, x); assert.equal((await a.call()).status, 403);
  const u = await api({ remoteAgents: ['203.0.113.7'] }, ['127.0.0.1']); const r = await u.acts({ 'x-forwarded-for': '203.0.113.7' }); assert.equal(r.status, 403); assert.match(r.text, /ENGINE_NOT_PROTECTED/, 'a listed computer, but the engine has no boundary'); assert.equal(u.w.crm.calls.length, 0);
  const b = await api({ protectedEngine: true, remoteAgents: ['203.0.113.7'] }); assert.equal((await b.acts({ 'x-forwarded-for': '203.0.113.7' })).status, 403, 'no trusted proxy');
});
test('the development exception holds for the named agent only, is written down, and ends by itself', async () => {
  const x = { agents: ['agt_nobody'], until: 0, reason: 'local trial with simulated systems' }; const a = await api({ exception: x }); x.until = a.w.clock.t + H; assert.equal((await a.acts()).status, 403, 'another agent'); x.agents.push(a.w.agentId); assert.equal((await a.acts()).status, 200);
  const e = entries(a.w, 'agent.not_isolated').at(-1); assert.equal(e.data.refused, false); assert.equal(e.data.reason, x.reason); assert.match(JSON.stringify(entries(a.w, 'incident.raised').at(-1)), /WITHOUT isolation/); assert.equal(a.w.fw.isolationStatus().mode, 'WEAKENED_FOR_DEVELOPMENT'); const far = a.w.clock.t; for (const from of ['elsewhere', 'unknown', 'room-ended'] as const) { if (from === 'elsewhere') assert.throws(() => a.w.fw.agentCalledFrom(a.w.apiKey, from, '198.51.100.9'), /AIF accepts agents only/, 'an exception is for this computer'); else a.w.fw.agentCalledFrom(a.w.apiKey, from); }
  a.w.clock.t = far + H - 1; a.w.fw.agentCalledFrom(a.w.apiKey, 'same-account'); a.w.clock.t = far + H; assert.throws(() => a.w.fw.agentCalledFrom(a.w.apiKey, 'same-account'), /AIF accepts agents only/, 'over'); { const r = await a.call(); assert.equal(r.status, 403, 'over'); assert.match(r.text, /AGENT_NOT_ISOLATED/); }
});
test('another account on this computer is refused too, also when it pretends to be a proxy for a listed address', { skip: LINUX.skip || (ROOT ? false : 'needs root to use a second account') }, async () => {
  const b = await api({ protectedEngine: true, remoteAgents: ['203.0.113.7'] }, ['127.0.0.1']); const k = spawn('setpriv', ['--reuid=65534', '--regid=65534', '--clear-groups', '/usr/bin/perl', '-MIO::Socket::INET', '-e', 'my ($p,$k,$b)=@ARGV; my $s=IO::Socket::INET->new(PeerAddr=>"127.0.0.1",PeerPort=>$p) or die; print $s "POST /v1/agent/submit HTTP/1.1\\r\\nHost: x\\r\\nX-Forwarded-For: 203.0.113.7\\r\\nConnection: close\\r\\nAuthorization: Bearer $k\\r\\nContent-Type: application/json\\r\\nContent-Length: ".length($b)."\\r\\n\\r\\n$b"; print <$s>;', String(b.port), b.w.apiKey, b.body]);
  let out = ''; k.stdout.on('data', (d) => (out += d)); await new Promise((r) => k.on('close', r)); assert.match(out, /AGENT_NOT_ISOLATED/); assert.equal(entries(b.w, 'agent.not_isolated')[0].data.place, 'other-account');
});

/* ---- the engine examines the room itself: rooms with one mistake each */
const F = syscallFilter()!; const seal = `/usr/bin/perl -e '${APPLY_FILTER.replaceAll("'", `'\\''`)}' ${PRCTL[process.arch]} ${F}`; const ACC = ROOT ? '--reuid=60599 --regid=60599 --clear-groups --bounding-set=-all --inh-caps=-all' : '', USER = ROOT ? '' : 'unshare --user --map-user=1000 --map-group=1000';
const TREE = 'mkdir "$R/$W" -p; mount --bind "$W" "$R/$W"; ', SECRET_IN = `mkdir -p "$R${priv}"; mount --bind -o ro ${priv} "$R${priv}"; `;
/** A small room of the same kind as the real one, written by hand so that each protection can be left out. */
const build = (o: { drop?: string; more?: string; inner?: string; filter?: string; ns?: string[] } = {}) => { const script = `set -e; R=${dir}/mnt; W=${work}; mount -t tmpfs -o mode=755 tmpfs $R; mkdir $R/usr $R/proc $R/old $R/dev; : > $R/dev/null; mount --bind /dev/null $R/dev/null; mount --bind -o ro /usr $R/usr; for d in bin sbin lib lib64; do [ -L /$d ] && cp -P /$d $R/$d || { mkdir $R/$d; mount --bind -o ro /$d $R/$d; }; done; ${TREE}${o.more ?? ''}mount -t proc proc $R/proc; ${o.inner ?? 'mount -o remount,bind,ro $R; '}cd $R; pivot_root . old; cd /; ${o.drop === 'old' ? '' : 'umount -l /old; '}${USER} /usr/bin/setpriv ${o.drop === 'account' ? '' : o.drop === 'powers' ? '--reuid=60599 --regid=60599 --clear-groups' : ACC} ${o.drop === 'nnp' ? '' : '--no-new-privs'} ${o.drop === 'filter' ? '' : seal} /usr/bin/sleep 30; exit 0`;
  return spawn('/usr/bin/unshare', [...(ROOT ? [] : ['--user', '--map-root-user']), ...['--mount', '--pid', '--net', '--ipc', '--uts'].filter((x) => x !== o.drop), '--fork', '--kill-child=KILL', '/bin/sh', '-c', script], { stdio: ['ignore', 'ignore', 'pipe'] }); };
const examine = async (o: Parameters<typeof build>[0], secret = [priv]) => { fs.mkdirSync(dir + '/mnt', { recursive: true }); const k = build(o); let err = ''; k.stderr!.on('data', (d) => (err += d)); ends.push(() => k.kill('SIGKILL'));
  for (let i = 0; i < 100; i++) { await new Promise((r) => setTimeout(r, 30)); try { const p = firstInRoom(k.pid!); if (/sleep/.test(fs.readFileSync(`/proc/${p}/comm`, 'utf8'))) { try { return { k, room: verifyRoom(p, work, secret), why: '' }; } catch (e) { assert.ok(e instanceof RoomNotVerified); return { k, why: (e as Error).message }; } } } catch (e) { if (!(e instanceof RoomNotVerified) && (e as any).code !== 'ENOENT') throw e; } if (k.exitCode !== null) break; } throw new Error('the test room did not start: ' + err); };
test('the engine\'s own examination: a sound room passes, and a room with any single mistake is refused', { ...LINUX, timeout: 60_000 }, async () => {
  const ok = await examine({}); assert.equal(ok.why, ''); assert.equal(roomAlive(ok.room!), true); ok.k.kill('SIGKILL'); await new Promise((r) => ok.k.on('close', r)); await new Promise((r) => setTimeout(r, 200)); assert.equal(roomAlive(ok.room!), false, 'ended');
  const wrong: Array<[Parameters<typeof build>[0], RegExp]> = [[{ drop: 'filter' }, /filter for system calls/], [{ drop: '--ipc' }, /shares 'ipc'/], [{ drop: '--uts' }, /shares 'uts'/], [{ drop: 'old' }, /can write to|can see/], [{ more: SECRET_IN }, /can see/], [{ inner: ' ' }, /can write to \//], [{ more: `mkdir -p $R${dir}/extra; mount -t tmpfs tmpfs $R${dir}/extra; ` }, /can write to .*extra/]];
  wrong.push([{ drop: '--net' }, ROOT || true ? /shares 'net'|has a network/ : /./]); if (ROOT) wrong.push([{ drop: 'account' }, /administrator/], [{ drop: 'powers' }, /powers/]);
  // an additional network card: a bridge, or a pair of virtual cards where bridges are missing
  const card = `perl -e 'socket(S,2,2,0) or die; my $n="aifbr\\0"; exit 0 if defined ioctl(S,0x89a0,$n); socket(N,16,3,0) or die; sub a { my $p=pack("SS",4+length$_[1],$_[0]).$_[1]; $p.("\\0"x((4-length($p)%4)%4)) } my $b=pack("x16").a(18,a(1,"veth")); send(N,pack("ISSII",16+length$b,16,0x605,1,0).$b,0); recv(N,my $r,4096,0); exit(unpack("x16 i",$r) ? 9 : 0)'; `;
  assert.equal(spawnSync('unshare', [...(ROOT ? [] : ['--user', '--map-root-user']), '--net', 'sh', '-ec', card]).status, 0, 'this kernel offers no way to add a card for the test'); wrong.push([{ more: card }, /has a network/]);
  for (const [o, re] of wrong) { const x = await examine(o); assert.match(x.why, re, JSON.stringify(o)); x.k.kill('SIGKILL'); }
  assert.throws(() => verifyRoom(process.pid, work, []), /administrator|own account/); for (const p of [0, 1, -5, 1.5, 4_194_305]) assert.throws(() => verifyRoom(p, work, []), RoomNotVerified);
});
test('over the engine socket: saying "room" is not enough, a verified room works, and an ended one stops at the next call', { ...LINUX, timeout: 30_000 }, async () => {
  const w = world({ fw: { agentIsolation: { protectedEngine: true } } }); const p = path.join(priv, 'e.sock'); const own = await serveEngine(w.fw, { socketPath: p, secret: [priv] }); ends.push(() => own.close()); const s = w.session().id; const q = { apiKey: w.apiKey, sessionId: s, tool: 'get_customer', args: { id: 1 } };
  const c = new EngineClient(p); ends.push(() => c.close()); assert.deepEqual(await c.places(), { secret: [priv], keys: [] }); assert.equal((await c.submit(q)).findings[0].code, 'AGENT_NOT_ISOLATED'); await assert.rejects(c.agentToolCatalog(w.apiKey, s), /agent room/); const k0 = new HeldKey(), pop = { publicKey: k0.publicKey, possession: k0.possession('x') }; await assert.rejects(c.enrollAgent(w.apiKey, { ...pop, sessionId: s }), /agent room/); await assert.rejects(c.enrollAgent(w.fw.issueAgentTicket('ownerA', 'orgA', s).ticket, pop), /agent room/); await assert.rejects(c.renewAgent(w.apiKey, pop), /agent room/); await assert.rejects(c.agentOutboundPermit(w.apiKey, s), /agent room/);
  await assert.rejects(c.enterRoom(process.pid, work, w.apiKey), /examined and refused/); assert.equal((await c.submit(q)).findings[0].code, 'AGENT_NOT_ISOLATED'); assert.equal(entries(w, 'agent.room_refused').length, 1); assert.equal(w.crm.calls.length, 0);
  const x = await examine({}); await c.enterRoom(x.room!.pid, work, w.apiKey); assert.equal((await c.submit(q)).status, 'EXECUTED'); assert.equal(entries(w, 'agent.room_verified').length, 1);
  { const u = world(), up = path.join(priv, 'u.sock'), o = await serveEngine(u.fw, { socketPath: up, secret: [priv] }); const uc = new EngineClient(up); ends.push(() => o.close(), () => uc.close()); await uc.enterRoom(x.room!.pid, work, u.apiKey); assert.equal((await uc.submit({ ...q, apiKey: u.apiKey, sessionId: u.session().id })).findings[0].code, 'ENGINE_NOT_PROTECTED', 'the same sound room, but an engine without its boundary'); assert.equal(u.crm.calls.length, 0); }
  const other = new EngineClient(p); ends.push(() => other.close()); assert.equal((await other.submit(q)).findings[0].code, 'AGENT_NOT_ISOLATED', 'the room counts for its own connection only');
  await assert.rejects(other.agentOutboundRecord(w.apiKey, s, { host: 'made.up.example', refused: 'AIF_SECRET' }), /agent room/); assert.equal(entries(w, 'agent.outbound_refused').length, 0, 'nobody outside the room writes into its record');
  assert.deepEqual(await c.agentOutboundPermit(w.apiKey, s), { terms: [] }); w.fw.setKillSwitch('adminA', 'orgA', true); await assert.rejects(c.agentOutboundPermit(w.apiKey, s), /kill switch/); w.fw.setKillSwitch('adminA', 'orgA', false);
  await own.close(); const again = await serveEngine(w.fw, { socketPath: p, secret: [priv] }); ends.push(() => again.close()); await until(() => (c as any).conn === undefined);      // the engine restarted and the agent's side has noticed: at the next call the room is examined again, without being asked
  assert.equal((await c.submit(q)).status, 'EXECUTED'); assert.equal(entries(w, 'agent.room_verified').length, 2);
  x.k.kill('SIGKILL'); await until(() => !fs.existsSync(`/proc/${x.room!.pid}`)); assert.equal((await c.submit(q)).findings[0].code, 'AGENT_NOT_ISOLATED', 'the room has ended'); assert.equal(w.crm.calls.length, 2);
});
test('the filter for system calls: known on both processors, and it refuses what it should', LINUX, () => {
  assert.ok(syscallFilter('x64')); assert.ok(syscallFilter('arm64')); assert.notEqual(syscallFilter('x64'), syscallFilter('arm64')); assert.equal(syscallFilter('riscv64'), undefined); if (process.arch !== 'x64') return;
  const t = `my @r; my @t = (['unshare',272,0x10000000],['mount',165,0,0,0,0,0],['ptrace',101,0,0,0,0],['setns',308,0,0],['bpf',321,0,0,0],['io_uring',425,1,0],['keyctl',250,0,0],['open_by_handle',304,0,0,0],['perf',298,0,0,0,0,0],['clone userns',56,0x10000011,0,0,0,0],['x32 getpid',0x40000000+39],['vsock',41,40,1,0],['alg',41,38,5,0],['packet',41,17,3,0],['TIOCSTI',16,0,0x5412,0]); for (@t) { my ($n,@a)=@$_; $a[$_] += 0 for 0..$#a; my $x = syscall($a[0], @a[1..$#a]); if ($n =~ /^clone/ && $x == 0) { exit } push @r, "$n=".($x == -1 ? $!+0 : 'DONE'); } push @r, 'tcp='.(syscall(41,2,1,0) >= 0 ? 'ok' : $!+0); print join(';',@r); `;
  const r = spawnSync('/usr/bin/setpriv', ['--no-new-privs', '/usr/bin/perl', '-e', APPLY_FILTER, PRCTL.x64, F, '/usr/bin/perl', '-e', t], { encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); const o = r.stdout.split(';'); assert.equal(o.pop(), 'tcp=ok'); for (const x of o) assert.match(x, /=(1|97)$/, x);
});
