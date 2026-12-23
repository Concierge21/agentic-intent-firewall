/**
 * Batch 7.4: BOUND decisions (expectedBindingHash) raced across 3 real server processes on one SQLite database:
 * exactly one decision is recorded, every other attempt is refused (and audited), a modified id never decides another
 * approval, and the approved operation is paid exactly once at the provider. Synthetic data only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { PW, apiWorld, call, tmpDir } from './harness.ts';
import { ledgerLines, startServer, stopAll } from './mp.ts';
import type { Srv } from './mp.ts';

const refund = (sessionId: string, amount: number, idempotencyKey: string, approvalId?: string) => ({ sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey, ...(approvalId ? { approvalId } : {}) });

test('3 server processes: 18 concurrent bound decisions on one approval -> exactly one; a modified id with the same hash decides nothing; one payment', async () => {
  const w = await apiWorld({ backend: 'sqlite', fw: { now: Date.now } });
  const ledgerFile = path.join(tmpDir(), 'provider-ledger.jsonl'); const servers: Srv[] = [];
  try {
    for (let i = 0; i < 3; i++) servers.push(await startServer({ path: w.dbPath, anchorDir: w.anchorDir, ledgerFile, perAccount: 100 }));
    const R = (i: number, method: string, p: string, o: { token?: string; body?: unknown } = {}) => call(servers[i % 3].base, method, p, o);
    const login = async (i: number, u: string) => (await R(i, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: u, password: PW[u] } })).json.data.token as string;
    const adminA = await login(0, 'adminA'); const ap1 = await login(1, 'approverA'); const ap2 = await login(2, 'approver2A');
    const sid = (await R(0, 'POST', '/v1/sessions', { token: adminA, body: { agentId: w.agentId, instruction: 'refunds', intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } } })).json.data.sessionId;
    const apr = (await R(0, 'POST', '/v1/agent/authorize', { token: w.apiKey, body: refund(sid, 750, 'mp74-a') })).json.data.approvalId;
    const other = (await R(1, 'POST', '/v1/agent/authorize', { token: w.apiKey, body: refund(sid, 640, 'mp74-b') })).json.data.approvalId;
    const h = (await R(0, 'GET', `/v1/approvals/${apr}`, { token: ap1 })).json.data.bindingHash;
    // a modified id carrying the reviewed record's hash, from every process
    const mod = await Promise.all([0, 1, 2].map((i) => R(i, 'POST', `/v1/approvals/${other}/decision`, { token: ap1, body: { decision: 'APPROVED', expectedBindingHash: h, password: PW.approverA } })));
    assert.ok(mod.every((r) => r.status === 409 && r.json.error.code === 'APPROVAL_MISMATCH'), JSON.stringify(mod.map((r) => r.status)));
    const ds = await Promise.all(Array.from({ length: 18 }, (_, i) => R(i, 'POST', `/v1/approvals/${apr}/decision`, { token: i % 2 ? ap1 : ap2, body: { decision: i % 3 ? 'APPROVED' : 'REJECTED', reason: 'race ' + i, ...(i % 3 ? { password: i % 2 ? PW.approverA : PW.approver2A } : {}), expectedBindingHash: h } })));
    assert.equal(ds.filter((r) => r.status === 200).length, 1, JSON.stringify(ds.map((r) => r.status)));
    assert.ok(ds.filter((r) => r.status !== 200).every((r) => r.status === 409));
    assert.equal(w.fw.audit.query('orgA', { type: 'approval.decided' }).length, 1, 'one decision entry in the shared chain');
    assert.equal(w.fw.audit.query('orgA', { type: 'approval.decision_refused' }).length, 17 + 3, 'every refused attempt audited');
    assert.equal(w.fw.approvals.get('orgA', other)!.status, 'PENDING', 'the other approval was never decided');
    const decided = ds.find((r) => r.status === 200)!.json.data.status;
    if (decided === 'APPROVED') {
      const us = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => R(i, 'POST', '/v1/agent/submit', { token: w.apiKey, body: refund(sid, 750, 'mp74-use-' + i, apr) })));
      assert.equal(us.filter((r) => r.json.data?.status === 'EXECUTED').length, 1);
      assert.equal(ledgerLines(ledgerFile).length, 1, 'one payment at the provider');
    } else assert.equal(ledgerLines(ledgerFile).length, 0);
    assert.equal(w.fw.audit.verify('orgA').ok, true);
  } finally { await stopAll(servers); await w.close(); }
});
