// AG-1: the five agents on an install that signs with a keyring (every install made with `npm start`), each in its own process.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawnSync } from 'node:child_process'; import { randomBytes } from 'node:crypto'; import { DatabaseSync } from 'node:sqlite'; import { fileURLToPath } from 'node:url';
import { SimulatedAdapter, defaultRules } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts'; import { openSqliteBackend } from '../../src/sqlite/index.ts'; import { Keyring } from '../../src/keyring.ts';
const CYCLE = fileURLToPath(new URL('../../src/ops/cycle.ts', import.meta.url));

test('agents on a keyring install: no false alarm, a verified recovery point, and a real alteration is still found', async () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-kring-')), f = (n: string) => path.join(d, n); try {
    for (const k of ['target.key', 'ops.key']) fs.writeFileSync(f(k), randomBytes(32).toString('hex'), { mode: 0o600 }); const key = fs.readFileSync(f('target.key'), 'utf8'), keyring = Keyring.init(f('ring'));
    const fw = new Firewall({ signingKey: key, keyring, backend: openSqliteBackend({ path: f('aif.db'), key, keyring, anchorDir: f('anchors') }) }); fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: () => ({ name: 'Ada Example' }) })); fw.registry.createOrg('shop', 'Synthetic');
    for (const [u, r] of [['admin', 'ORG_ADMIN'], ['owner', 'SECURITY_ENGINEER'], ['svc-r', 'SECURITY_ANALYST'], ['svc-b', 'SECURITY_ENGINEER']] as const) fw.registry.addUser('shop', u, r);
    fw.registerTool('admin', 'shop', { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' }); fw.publishPolicy('admin', 'shop', defaultRules(), 'x');
    const a = fw.registerAgent('admin', 'shop', { name: 'bot', grants: { get_customer: {} } }), s = fw.openSession({ orgId: 'shop', agentId: a.agentId, userId: 'owner', instruction: 'x', intentContract: { objective: 'fixture', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } }); keyring.rotate('audit'); assert.equal((await fw.submit({ apiKey: a.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } })).status, 'EXECUTED'); fw.close();
    fs.writeFileSync(f('ops.json'), JSON.stringify({ dbPath: f('aif.db'), anchorDir: f('anchors'), targetKeyFile: f('target.key'), opsKeyFile: f('ops.key'), opsDir: f('ops'), keyringDir: f('ring'), orgId: 'shop', reader: 'svc-r', breaker: 'svc-b' }));
    const run = () => { const r = spawnSync(process.execPath, ['--no-warnings', CYCLE, '--config', f('ops.json')], { encoding: 'utf8', timeout: 100_000 }); assert.notEqual(r.status, 2, r.stderr); return JSON.parse(r.stdout); };
    const one = run(); assert.deepEqual(one.reports.map((r: any) => r.role), ['defense', 'maintenance', 'backup', 'verifier', 'backup', 'research']); assert.ok(one.reports.every((r: any) => r.ok), JSON.stringify(one.reports)); assert.doesNotMatch(JSON.stringify(one.reports), /AUDIT_TAMPERING|CHAIN_BROKEN/); assert.ok(!one.needsHuman.some((x: string) => /trip_org_breaker|RECOVERY_NOT_READY/.test(x)), JSON.stringify(one.needsHuman)); assert.ok(fs.readdirSync(f('ops/recovery')).some((x) => x.endsWith('.db')));
    const db = new DatabaseSync(f('aif.db')); db.exec("DROP TRIGGER audit_no_update; UPDATE audit SET type='edited' WHERE org_id='shop' AND seq=2"); db.close();
    const two = run(); assert.match(JSON.stringify(two.reports), /CHAIN_BROKEN/); assert.ok(two.needsHuman.some((x: string) => /trip_org_breaker waits for approval/.test(x)), 'a person is asked; nothing is stopped by itself');
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});
