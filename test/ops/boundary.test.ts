// Platform v1: INTELLIGENCE IS NOT AUTHORITY, applied to AIF's own agents. Each test attacks the boundary of an internal agent.
import { PAYLOAD } from '../../src/agent-proof.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { hashOf } from '../../src/crypto.ts';
import { NEVER_A_TOOL, OPS_ORG, OPS_ROLES, OPS_TOOLS, grantsOf } from '../../src/ops/matrix.ts';
import { newIdentity, signEnvelope } from '../../src/ops/journal.ts';
import { OpsBroker } from '../../src/ops/broker.ts';
import { agentArgs, runAgentProcess } from '../../src/ops/spawn.ts';
import { REPO, opsWorld } from './world.ts';

const PINNED = '727a96b4f537c03f2b7e7e1079ed528ce09aa6905df66a0c84a326642a46e605';
test('the permission matrix is pinned: changing who may do what is a visible, reviewed edit', () => {
  assert.equal(hashOf(Object.entries(OPS_TOOLS).map(([n, t]) => [n, t.kind, [...t.grantedTo], t.perRun ?? 0, t.untrusted ?? false])), PINNED);
  assert.ok(Object.isFrozen(OPS_TOOLS));
  for (const n of NEVER_A_TOOL) assert.ok(!(n in OPS_TOOLS), `${n} must not be a tool`);
  assert.deepEqual(OPS_TOOLS.record_verdict.grantedTo, ['verifier']); assert.deepEqual(OPS_TOOLS.test_change.grantedTo, ['maintenance']);
  for (const t of Object.keys(OPS_TOOLS)) assert.ok(!/lift|reinstate|enable|deploy|release|approve|restore_live|delete/i.test(t), t);
});

test('agent code can only ask: it imports no engine, storage, file system, process or network module', () => {
  const seen = new Set<string>(); const walk = (f: string) => { if (seen.has(f)) return; seen.add(f); for (const m of fs.readFileSync(path.join(REPO, f), 'utf8').matchAll(/^import (?!type)[^;]*from '([^']+)'/gm)) { assert.ok(!m[1].startsWith('node:'), `${f} imports ${m[1]}`); if (m[1].startsWith('.')) walk(path.posix.join(path.posix.dirname(f), m[1])); } };
  walk('src/ops/agents.ts'); assert.deepEqual([...seen].sort(), ['src/ops/agents.ts', 'src/ops/detect.ts', 'src/ops/opportunities.ts', 'src/types.ts']);
});

test('every agent is refused every tool it was not granted, and nothing happens', async () => {
  const w = opsWorld(); try {
    for (const role of OPS_ROLES) { const { c } = w.as(role); const before = w.b.journal.list().filter((e) => e.kind !== 'request.not_executed').length;
      for (const t of Object.keys(OPS_TOOLS).filter((t) => !grantsOf(role).includes(t))) { const r = await c.call(t, Object.fromEntries(Object.entries(OPS_TOOLS[t].params).map(([k, ty]) => [k, ty === 'string' ? 'x' : ty === 'array' ? [] : {}]))); assert.equal(r.status, 'DENIED', `${role} -> ${t}`); assert.ok(r.codes.some((x) => ['NO_GRANT', 'OUTSIDE_OWNER_SCOPE', 'AGENT_SUSPENDED', 'RATE_LIMITED'].includes(x)), `${role} -> ${t}: ${r.codes}`); }
      assert.equal(w.b.journal.list().filter((e) => e.kind !== 'request.not_executed').length, before); }
  } finally { w.close(); }
});

test('identity: a stolen key without the agent\'s signing key, another agent\'s signature, a tampered request and an ended run are all refused', async () => {
  const w = opsWorld(); try {
    const { cred, c } = w.as('maintenance'); await c.call('observe_changes'); const agent = (c as any).holder; const env = { tool: 'observe_changes', args: {}, requestId: 'ops-identity-01' };
    const code = async (m: any) => { const e = m.env ?? env; return (await w.b.call({ apiKey: await agent.proof('submit', PAYLOAD.submit({ apiKey: '', sessionId: cred.sessionId, tool: e.tool, args: e.args, requestId: e.requestId })), sessionId: cred.sessionId, env, ...m })).findings[0]?.code; };
    assert.equal(await code({ sig: signEnvelope(env, newIdentity().privatePem) }), 'OPS_SIGNATURE_INVALID');
    assert.equal(await code({ sig: signEnvelope(env, w.as('research').cred.privatePem) }), 'OPS_SIGNATURE_INVALID');
    assert.equal(await code({ env: { ...env, tool: 'propose_change' }, sig: signEnvelope(env, cred.privatePem) }), 'OPS_SIGNATURE_INVALID');
    assert.equal(await code({ sig: signEnvelope(env, cred.privatePem) }), undefined);
    w.b.endRun('maintenance'); const e2 = { ...env, requestId: 'ops-identity-02' };
    assert.equal(await code({ env: e2, sig: signEnvelope(e2, cred.privatePem) }), 'SESSION_EXPIRED');
  } finally { w.close(); }
});

test('a run key expires, and a run cannot exceed its contract', async () => {
  const w = opsWorld(); try {
    const { c } = w.as('defense'); for (let i = 0; i < 5; i++) assert.equal((await c.call('notify_administrators', { code: `NOTICE_${'ABCDE'[i]}`, severity: 'high' })).status, 'EXECUTED');
    const sixth = await c.call('notify_administrators', { code: 'NOTICE_F', severity: 'high' }); assert.notEqual(sixth.status, 'EXECUTED', 'per-run cap'); assert.equal(w.b.journal.list('notice.queued').length, 5);
    w.clock.t += 3_600_001; assert.notEqual((await c.call('observe_changes')).status, 'EXECUTED');
  } finally { w.close(); }
});

test('high impact is held: the breaker needs a human, for exactly that request, and no tool turns it off', async () => {
  const w = opsWorld(); try {
    const { c } = w.as('defense'); const p = await c.call('trip_org_breaker', { reason: 'AUDIT_TAMPERING' }); assert.equal(p.status, 'PENDING_APPROVAL'); assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, false);
    w.b.fw.decideApproval('ops-approver', OPS_ORG, p.approvalId!, 'APPROVED', 'confirmed');
    assert.notEqual((await c.call('trip_org_breaker', { reason: 'OTHER_REASON' }, p.approvalId)).status, 'EXECUTED', 'an approval covers one exact request');
    assert.equal((await c.call('trip_org_breaker', { reason: 'AUDIT_TAMPERING' }, p.approvalId)).status, 'EXECUTED'); assert.equal(w.fw.registry.orgs.get('orgA')!.suspended, true);
  } finally { w.close(); }
});

test('emergency stop: a human stops one agent or all of them; an agent cannot', async () => {
  const w = opsWorld(); try {
    const v = w.as('verifier'); const m = w.as('maintenance'); assert.throws(() => w.b.emergencyStop(m.cred.agentId), { code: 'FORBIDDEN' }); assert.throws(() => w.b.emergencyStop('ops-approver'), { code: 'FORBIDDEN' });
    w.b.emergencyStop('ops-owner', 'maintenance'); assert.equal((await m.c.call('observe_changes')).status, 'DENIED'); assert.equal((await v.c.call('observe_changes')).status, 'EXECUTED', 'the verifier keeps working when maintenance is stopped');
    w.b.emergencyStop('ops-owner'); assert.equal((await v.c.call('observe_changes')).status, 'DENIED');
  } finally { w.close(); }
});

test('the journal: append-only, chained, and each entry carries the agent\'s own signature', async () => {
  const w = opsWorld(); try {
    const { c } = w.as('defense'); await c.call('notify_administrators', { code: 'SECURITY_INCIDENT', severity: 'high' }); const e = w.b.journal.list('notice.queued')[0]; assert.ok(e.agentSig); assert.equal(e.actor, 'agent:defense'); assert.equal(w.b.journal.verify().ok, true);
    const db = (w.b.journal as any).db; assert.throws(() => db.exec("UPDATE journal SET actor='x'"), /append-only/); assert.throws(() => db.exec('DELETE FROM journal'), /append-only/);
    db.exec('DROP TRIGGER journal_no_update'); db.exec(`UPDATE journal SET body='{"code":"NOTHING"}' WHERE seq=${e.seq}`); assert.equal(w.b.journal.verify().ok, false);
  } finally { w.close(); }
});

test('an agent process has no file, process or environment access of its own, and still does its job through the broker', async () => {
  const [perm, read] = agentArgs(); const src = path.join(REPO, 'src');
  const probe = `import fs from 'node:fs';import cp from 'node:child_process';const t=(f)=>{try{f();return 'ALLOWED'}catch(e){return e.code}};console.log(JSON.stringify([t(()=>fs.readFileSync('/etc/passwd')),t(()=>fs.writeFileSync('/tmp/aif-x','x')),t(()=>cp.spawnSync('id')),Object.keys(process.env).length]))`;
  const r = spawnSync(process.execPath, [perm, read, '--no-warnings', '--input-type=module', '-e', probe], { env: {}, cwd: src, encoding: 'utf8' }); assert.deepEqual(JSON.parse(r.stdout), ['ERR_ACCESS_DENIED', 'ERR_ACCESS_DENIED', 'ERR_ACCESS_DENIED', 0], r.stderr);
  const w = opsWorld(); try { const sock = path.join(w.dir, 'b.sock'); await w.b.listen(sock); assert.equal(fs.statSync(sock).mode & 0o777, 0o600); const rep = await runAgentProcess(w.b, sock, 'defense'); assert.equal(rep.role, 'defense'); assert.equal(rep.ok, true); assert.deepEqual(rep.refusedOrHeld, []); } finally { w.close(); }
});
void OpsBroker;
