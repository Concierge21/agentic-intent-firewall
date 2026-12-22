/**
 * Finding C6: short-lived agent credentials. The long-lived key buys a lease for ONE session; the lease stops working by
 * itself, and at once when the agent is suspended, rotated or revoked. With requireAgentLease the key does nothing else.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { apiWorld, codesOf } from './harness.ts';
import type { AW } from './harness.ts';
import { world } from '../helpers.ts';
import { Firewall } from '../../src/index.ts';
import { SECRET } from '../helpers.ts';

const MIN = 60_000;
let n = 0;
const read = (w: AW, key: string, sessionId: string) => w.agent(key).post('/v1/agent/submit', { sessionId, tool: 'get_customer', args: { id: ++n } });
const lease = async (w: AW, sessionId: string, key = w.apiKey) => { const r = await w.agent(key).post('/v1/agent/lease', { sessionId }); assert.equal(r.status, 201, r.text); return r.json.data as { lease: string; leaseId: string; expiresAt: number }; };

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] lease: works for its own session only, stops by itself, fits in an Authorization header, is audited without its value`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s1 = w.session().id, s2 = w.session().id; const L = await lease(w, s1); assert.ok(L.lease.length <= 512); assert.equal(L.expiresAt, w.clock.t + 15 * MIN);
      assert.equal((await read(w, L.lease, s1)).json.data.status, 'EXECUTED');
      const x = await read(w, L.lease, s2); assert.equal(x.status, 403); assert.deepEqual(codesOf(x), ['LEASE_SESSION_MISMATCH']);
      const y = await w.agent(L.lease).post('/v1/agent/authorize', { sessionId: s2, tool: 'get_customer', args: { id: 1 } }); assert.equal(y.status, 403); assert.deepEqual(codesOf(y), ['LEASE_SESSION_MISMATCH']);
      const z = await w.fw.submit({ apiKey: L.lease, sessionId: s2, tool: 'get_customer', args: { id: 1 } }); assert.equal(z.status, 'DENIED', 'the in-process and MCP path has no second check');
      assert.equal((await w.agent(L.lease).post(`/v1/agent/sessions/${s1}/content`, { source: 'a', text: 'b' })).status, 200);
      assert.equal((await w.agent(L.lease).post(`/v1/agent/sessions/${s2}/content`, { source: 'a', text: 'b' })).status, 404);
      const again = await w.agent(L.lease).post('/v1/agent/lease', { sessionId: s1 }); assert.equal(again.status, 403, 'a lease cannot renew itself');
      w.clock.t = L.expiresAt - 1; assert.equal((await read(w, L.lease, s1)).status, 200);
      w.clock.t = L.expiresAt; assert.equal((await read(w, L.lease, s1)).status, 401, 'expired');
      const iss = w.fw.audit.query('orgA', { type: 'agent.lease.issued' }); assert.equal(iss.length, 1); assert.equal(iss[0].data.leaseId, L.leaseId);
      assert.ok(!w.fw.audit.exportJsonl('orgA').includes(L.lease) && !JSON.stringify(w.logs).includes(L.lease));
    } finally { await w.close(); }
  });

  test(`[${backend}] lease: another session's execution token, execution, approval, request and tool list are out of reach`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s1 = w.session().id, s2 = w.session().id; const L = (await lease(w, s1)).lease; const own = (await lease(w, s2)).lease;
      const a = await w.agent().post('/v1/agent/authorize', { sessionId: s2, tool: 'get_customer', args: { id: 5 } });
      const x = await w.agent(L).post('/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 5 } }); assert.equal(x.status, 403); assert.deepEqual(codesOf(x), ['LEASE_SESSION_MISMATCH']);
      assert.equal((await w.agent(own).post('/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 5 } })).status, 200, 'the right lease can still use it');
      const p = await w.refund(s2, 700, 'other'); const e = await w.refund(s2, 20, 'paid', { requestId: 'lease-request-1' }); assert.equal(e.status, 'EXECUTED', JSON.stringify(e));
      const ex = w.fw.executions.list('orgA').find((r: any) => r.idemKey === 'paid')!.id;
      for (const path of [`/v1/agent/approvals/${p.approvalId}`, `/v1/agent/executions/${ex}`, '/v1/agent/executions?idempotencyKey=paid', '/v1/agent/requests/lease-request-1']) {
        assert.equal((await w.agent(L).get(path)).status, 404, path); assert.equal((await w.agent(own).get(path)).status, 200, path); }
      assert.throws(() => w.fw.agentToolCatalog(L, s2), /session/); assert.ok(w.fw.agentToolCatalog(own, s2).length > 0);
    } finally { await w.close(); }
  });

  test(`[${backend}] lease: suspend, rotate and revoke end it at once; a reinstated agent needs a new one`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s = w.session().id; let L = (await lease(w, s)).lease;
      w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); assert.equal((await read(w, L, s)).status, 401);
      assert.equal((await w.agent().post('/v1/agent/lease', { sessionId: s })).status, 403, 'a suspended agent gets no lease');
      w.fw.reinstateAgent('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401, 'the old lease stays dead');
      L = (await lease(w, s)).lease; const key = w.fw.rotateAgentKey('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401);
      L = (await lease(w, s, key)).lease; w.fw.setKillSwitch('adminA', 'orgA', true); assert.equal((await w.agent(key).post('/v1/agent/lease', { sessionId: s })).status, 403);
      assert.deepEqual(codesOf(await read(w, L, s)), ['ORG_SUSPENDED']); w.fw.setKillSwitch('adminA', 'orgA', false);
      w.fw.revokeAgent('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401);
    } finally { await w.close(); }
  });

  test(`[${backend}] lease: forged, altered and confused credentials are refused; foreign and expired sessions get none`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s = w.session().id; const L = (await lease(w, s)).lease; const [p, body, mac] = L.split('.');
      const claims = JSON.parse(Buffer.from(body, 'base64url').toString()); const later = Buffer.from(JSON.stringify({ ...claims, exp: claims.exp + 1e9 })).toString('base64url');
      const exec = (await w.agent().post('/v1/agent/authorize', { sessionId: s, tool: 'get_customer', args: { id: 9 } })).json.data.executionToken;
      for (const bad of [`${p}.${later}.${mac}`, `${p}.${body}.${'A'.repeat(mac.length)}`, `${p}.${body}`, 'aifl.', 'aifl.' + exec, L.replace('aifl.', 'aifk.')]) assert.equal((await read(w, bad, s)).status, 401, bad.slice(0, 12));
      const asExec = await w.agent().post('/v1/agent/execute', { executionToken: L.slice(5), args: { id: 9 } }); assert.deepEqual(codesOf(asExec), ['TOKEN_INVALID'], 'a lease is not an execution token');
      const reg = w.fw.registerAgent('adminA', 'orgA', { name: 'second', grants: { get_customer: {} } });
      assert.equal((await w.agent(reg.apiKey).post('/v1/agent/lease', { sessionId: s })).status, 404, "another agent's session");
      w.clock.t += 50 * MIN; const near = await lease(w, s); assert.equal(near.expiresAt, w.fw.registry.sessions.get(s)!.expiresAt, 'never outlives the session');
      w.clock.t += 11 * MIN; assert.equal((await w.agent().post('/v1/agent/lease', { sessionId: s })).status, 404, 'expired session');
    } finally { await w.close(); }
  });

  test(`[${backend}] requireAgentLease: a stolen long-lived key can call nothing but the lease route`, async () => {
    const w = await apiWorld({ backend, fw: { requireAgentLease: true, agentLeaseTtlMs: 5 * MIN } });
    try {
      const s = w.session().id;
      for (const path of ['submit', 'authorize']) { const r = await w.agent().post('/v1/agent/' + path, { sessionId: s, tool: 'get_customer', args: { id: 1 } }); assert.equal(r.status, 403); assert.deepEqual(codesOf(r), ['AGENT_LEASE_REQUIRED']); }
      const L = await lease(w, s); assert.equal(L.expiresAt, w.clock.t + 5 * MIN);
      const a = await w.agent(L.lease).post('/v1/agent/authorize', { sessionId: s, tool: 'get_customer', args: { id: 1 } });
      const x = await w.agent().post('/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 1 } }); assert.deepEqual(codesOf(x), ['AGENT_LEASE_REQUIRED']);
      assert.equal((await w.agent().get('/v1/agent/executions?idempotencyKey=x')).status, 403); assert.equal((await w.agent().post(`/v1/agent/sessions/${s}/content`, { source: 'a', text: 'b' })).status, 403);
      assert.equal((await w.agent(L.lease).post('/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 1 } })).status, 200);
      assert.ok(w.fw.audit.query('orgA', { type: 'auth.lease_refused' }).length >= 2);
    } finally { await w.close(); }
  });
}

test('an expired agent key cannot read the stored outcome of an earlier request, and cannot buy a lease', async () => {
  const w = world({ fw: { agentKeyTtlMs: 30 * MIN } }); const s = w.session();
  const q = { apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'old', requestId: 'expired-key-replay' };
  assert.equal((await w.fw.submit(q)).status, 'EXECUTED'); w.clock.t += 20 * MIN; assert.match((await w.fw.submit(q)).reasons[0], /REQUEST_REPLAYED/);
  assert.equal(w.fw.issueAgentLease(w.apiKey, s.id).expiresAt, w.fw.registry.agents.get(w.agentId)!.keyIssuedAt! + 30 * MIN, 'never outlives the key');
  w.clock.t += 11 * MIN; const r = await w.fw.submit(q); assert.equal(r.status, 'DENIED'); assert.ok(r.findings.some((f) => f.code === 'AGENT_KEY_EXPIRED')); assert.equal(r.result, undefined);
  assert.throws(() => w.fw.issueAgentLease(w.apiKey, s.id), /invalid or revoked/); assert.equal(w.pay.calls.length, 1);
});
test('lease lifetime is bounded by configuration checks', () => {
  for (const agentLeaseTtlMs of [0, 999, 3_600_001, 1.5, NaN, Infinity]) assert.throws(() => new Firewall({ signingKey: SECRET, agentLeaseTtlMs }), /agentLeaseTtlMs/);
});

test('lease: an MCP gateway works against an engine that requires leases, renews in time, and stops when the agent is suspended', async () => {
  const { LeasingEngine } = await import('../../src/owner/protocol.ts'); const { serveEngine } = await import('../../src/owner/server.ts'); const { EngineClient } = await import('../../src/owner/client.ts'); const fs = await import('node:fs'), os = await import('node:os'), path = await import('node:path');
  const w = await apiWorld({ fw: { requireAgentLease: true, agentLeaseTtlMs: 60_000 } }); const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-ls-')); fs.chmodSync(d, 0o700); const own = await serveEngine(w.fw, { socketPath: path.join(d, 'e.sock') }); const c = new EngineClient(own.socketPath);
  try {
    const s = w.session().id; const q = (id: number) => ({ apiKey: w.apiKey, sessionId: s, tool: 'get_customer', args: { id } }); const issued = () => w.fw.audit.query('orgA', { type: 'agent.lease.issued' }).length;
    assert.equal((await c.submit(q(1))).findings[0].code, 'AGENT_LEASE_REQUIRED', 'the bare key alone is refused');
    const e = new LeasingEngine(c, () => w.clock.t); const rs = await Promise.all([2, 3, 4].map((i) => e.submit(q(i)))); assert.ok(rs.every((r) => r.status === 'EXECUTED')); assert.equal(issued(), 1, 'one lease for calls at the same time'); assert.ok((await e.agentToolCatalog(w.apiKey, s)).length > 0);
    w.clock.t += 41_000; assert.equal((await e.submit(q(5))).status, 'EXECUTED'); assert.equal(issued(), 2, 'renewed before it ends');
    w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); for (let i = 6; i < 9; i++) assert.equal((await e.submit(q(i))).status, 'DENIED'); w.fw.reinstateAgent('adminA', 'orgA', w.agentId); assert.equal((await e.submit(q(9))).status, 'EXECUTED', 'a new lease after reinstatement');
    assert.equal((await e.submit({ ...q(10), apiKey: 'aifk.x.y' })).findings[0].code, 'UNAUTHENTICATED');
  } finally { await c.close(); await own.close(); await w.close(); }
});
