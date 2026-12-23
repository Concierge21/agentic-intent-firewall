// Finding AUD-9: the internal agents run independently, without network, with encrypted recovery points, started by the Host Manager.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import path from 'node:path'; import net from 'node:net'; import { spawnSync } from 'node:child_process'; import { randomBytes } from 'node:crypto';
import { runCycle } from '../../src/ops/run-cycle.ts';
import { agentArgs, noNetwork, runAgentProcess } from '../../src/ops/spawn.ts';
import { createPoint, testRestore } from '../../src/ops/recovery.ts';
import { checkPoint } from '../../src/ops/independent.ts';
import { openSealed } from '../../src/sealed-backup.ts';
import { TKEY, opsWorld } from './world.ts';
import { World, until } from '../host/world.ts';
const linux = process.platform === 'linux' ? {} : { skip: 'internal agents need Linux' };

test('one agent that is killed, and one that sends an oversized proposal, do not stop the others', linux, async () => {
  const w = opsWorld(); try {
    const sock = path.join(w.dir, 's'); await w.b.listen(sock); const killed: typeof runAgentProcess = (b, s, role, x) => runAgentProcess(b, s, role, role === 'maintenance' ? { ...x, timeoutMs: 1 } : x);
    const r = await runCycle(w.b, sock, { run: killed }); assert.deepEqual(r.reports.map((x) => [x.role, 'error' in x.summary]), [['defense', false], ['maintenance', true], ['backup', false], ['verifier', false], ['backup', false], ['research', false]]); assert.equal(r.failed.length, 1); assert.match(r.failed[0], /^maintenance: did not finish/);
    const big = await runAgentProcess(w.b, sock, 'maintenance', { input: { propose: { id: 'chg-big', patch: 'x'.repeat(400_000) } }, timeoutMs: 60_000 }); assert.ok(big.refusedOrHeld.some((x) => x.codes.includes('OPS_DISCONNECTED')), JSON.stringify(big.refusedOrHeld));
    const all = await runCycle(w.b, sock, { run: async () => { throw new Error('down'); } }); assert.equal(all.failed.length, 6);
  } finally { w.close(); }
});
test('an agent process has no network at all, not even this computer', linux, async () => {
  const srv = net.createServer((c) => c.end('hello')); await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r)); const port = (srv.address() as net.AddressInfo).port;
  const probe = `import net from 'node:net'; import os from 'node:os'; const s=net.connect(${port},'127.0.0.1'); s.on('connect',()=>{console.log('REACHED');process.exit()}); s.on('error',(e)=>console.log(e.code, Object.values(os.networkInterfaces()).flat().length));`; const [perm, read] = agentArgs(); const [cmd, ...pre] = noNetwork();
  const run = (c: string, a: string[]) => spawnSync(c, [...a, perm, read, '--no-warnings', '--input-type=module', '-e', probe], { env: {}, encoding: 'utf8', timeout: 10_000 }).stdout.trim(); try { assert.match(run(cmd, [...pre, process.execPath]), /^E[A-Z]+ 0$/); const src = fs.readFileSync(path.join(import.meta.dirname, '../../src/ops/spawn.ts'), 'utf8'); assert.match(src, /noNetwork\(\), p = spawn\(cmd/); } finally { srv.close(); }
});
test('recovery points are encrypted; the restore test and the independent check open them; a wrong key, a missing key and a changed byte do not pass', async () => {
  const w = opsWorld(); try {
    const key = randomBytes(32), dir = path.join(w.dir, 'rp'); const m = await createPoint(w.backend, TKEY, dir, w.clock.t, undefined, key); assert.match(m.file, /\.aifbak$/); assert.deepEqual(fs.readdirSync(dir).sort(), [`${m.id}.aifbak`, `${m.id}.json`], 'no readable copy stays'); assert.ok(!fs.readFileSync(path.join(dir, m.file)).includes('SQLite format'));
    const open = (a: string, b: string) => openSealed(a, b, key); assert.deepEqual((await testRestore(dir, m.id, TKEY, w.clock.t, undefined, key)).steps.filter((s) => !s.ok), []); assert.deepEqual(checkPoint(dir, m.id, w.dbPath, open), { ok: true, problems: [], entries: checkPoint(dir, m.id, w.dbPath, open).entries }); assert.ok(checkPoint(dir, m.id, w.dbPath, open).entries > 0);
    assert.equal((await testRestore(dir, m.id, TKEY, w.clock.t, undefined, randomBytes(32))).ok, false); assert.equal((await testRestore(dir, m.id, TKEY, w.clock.t)).ok, false); assert.equal(checkPoint(dir, m.id, w.dbPath).ok, false); assert.deepEqual(fs.readdirSync(dir).length, 2);
    const f = path.join(dir, m.file), b = fs.readFileSync(f); b[b.length - 40] ^= 1; fs.writeFileSync(f, b); assert.equal((await testRestore(dir, m.id, TKEY, w.clock.t, undefined, key)).ok, false); assert.equal(checkPoint(dir, m.id, w.dbPath, open).ok, false);
  } finally { w.close(); }
});
test('the Host Manager runs the five agents by itself, shows the result, and stops them when it stops', { ...linux, timeout: 110_000 }, async () => {
  const w = new World(); try {
    await w.setup({ agentsFirstMs: 500 }); await w.ready(); await until(() => w.h.internal.state !== 'never', 80_000, 'first cycle'); assert.ok(['ok', 'attention'].includes(w.h.internal.state), JSON.stringify(w.h.internal)); assert.match(w.h.internal.detail, /^\d of 6 runs/);
    const st = (await w.local('GET', '/host/api/status', undefined, { cookie: w.cookie })).json.data; const row = st.integrations.find((x: any) => x.name === 'Internal agents'); assert.equal(row.state, 'on'); const dir = w.p.at('agents'); assert.equal(fs.statSync(path.join(dir, 'ops.key')).mode & 0o777, 0o600);
    assert.ok(fs.readdirSync(path.join(dir, 'state/recovery')).every((x) => /\.(aifbak|json)$/.test(x))); assert.ok(!JSON.stringify(w.h.internal).includes('did not finish'), JSON.stringify(w.h.internal)); assert.equal((await w.login()).status, 200, 'AIF itself goes on');
    const again = w.h.runAgents(); await until(() => (w.h as any).cycle, 20_000, 'second cycle started'); const pid = (w.h as any).cycle.pid; const t = Date.now(); await w.h.shutdown('test'); assert.throws(() => process.kill(pid, 0), 'gone when the host has stopped'); await again; assert.ok(Date.now() - t < 30_000);
  } finally { await w.end(); }
});
test('switched off in the settings: nothing runs, and the status says so', async () => {
  const w = new World({ agents: { everyHours: 0 } }); try { await w.setup({ agentsFirstMs: 100 }); await w.ready(); await new Promise((r) => setTimeout(r, 2500)); assert.equal(w.h.internal.state, 'never'); assert.equal((w.h as any).cycling, undefined); assert.equal(fs.existsSync(w.p.at('agents')), false); assert.equal((w.h.status() as any).integrations.find((x: any) => x.name === 'Internal agents').state, 'off'); } finally { await w.end(); }
});
