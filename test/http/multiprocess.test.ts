/**
 * Batch 3: several REAL server processes on ONE SQLite database, driven over real sockets. The Batch 2 invariants must hold
 * through the HTTP layer: one approval -> one decision and one payment; one token -> one adapter call; one idempotency key ->
 * one payment; spend limits across processes; revocation, password change, disabling and suspension seen by every process at
 * once; the shared login throttle; tenant isolation; kill -9 mid-execution -> UNKNOWN after restart; graceful SIGTERM.
 * The pay adapter of every server appends to one "provider ledger" file: the count of real payments, independent of AIF.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { PW, apiWorld, call, codesOf, tmpDir } from './harness.ts';
import { ledgerLines, startServer, stopAll } from './mp.ts';
import type { Srv } from './mp.ts';

async function cluster(n: number, extra: Record<string, unknown> = {}) {
  const w = await apiWorld({ backend: 'sqlite', fw: { now: Date.now } });                 // real clock: shared with the server processes
  const ledgerFile = path.join(tmpDir(), 'provider-ledger.jsonl');
  const servers: Srv[] = [];
  for (let i = 0; i < n; i++) servers.push(await startServer({ path: w.dbPath, anchorDir: w.anchorDir, ledgerFile, ...extra }));
  const at = (i: number) => servers[i % servers.length].base;
  const R = (i: number, method: string, p: string, o: { token?: string; body?: unknown } = {}) => call(at(i), method, p, o);
  const login = async (i: number, userId: string, orgId = userId.endsWith('B') ? 'orgB' : 'orgA') => { const r = await R(i, 'POST', '/v1/auth/login', { body: { orgId, userId, password: PW[userId] } }); assert.equal(r.status, 200, JSON.stringify(r.json)); return r.json.data.token as string; };
  const session = async (token: string, agentId = w.agentId) => (await R(0, 'POST', '/v1/sessions', { token, body: { agentId, instruction: 'refunds', intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } } })).json.data.sessionId as string;
  const done = async () => { await stopAll(servers); await w.close(); };
  return { w, servers, ledgerFile, R, login, session, done };
}
const refund = (sessionId: string, amount: number, idempotencyKey: string, approvalId?: string) => ({ sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey, ...(approvalId ? { approvalId } : {}) });

test('3 server processes: concurrent decisions on one approval -> exactly one decision; concurrent use of the approved operation -> exactly one payment at the provider', async () => {
  const c = await cluster(3);
  try {
    const adminA = await c.login(0, 'adminA'); const ap1 = await c.login(1, 'approverA'); const ap2 = await c.login(2, 'approver2A');
    const sid = await c.session(adminA);
    const p = await c.R(0, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: refund(sid, 750, 'mp-apr') }); const apr = p.json.data.approvalId;
    const ds = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => c.R(i, 'POST', `/v1/approvals/${apr}/decision`, { token: i % 2 ? ap1 : ap2, body: { decision: i % 3 ? 'APPROVED' : 'REJECTED', reason: 'race ' + i, ...(i % 3 ? { password: i % 2 ? PW.approverA : PW.approver2A } : {}) } })));
    assert.equal(ds.filter((r) => r.status === 200).length, 1, JSON.stringify(ds.map((r) => r.status))); assert.ok(ds.filter((r) => r.status !== 200).every((r) => r.status === 409));
    const decided = ds.find((r) => r.status === 200)!.json.data.status;
    if (decided === 'APPROVED') {
      const us = await Promise.all([0, 1, 2, 3, 4, 5].map((i) => c.R(i, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: refund(sid, 750, 'mp-use-' + i, apr) })));
      assert.equal(us.filter((r) => r.json.data.status === 'EXECUTED').length, 1, JSON.stringify(us.map(codesOf)));
      assert.equal(ledgerLines(c.ledgerFile).length, 1, 'one payment at the provider');
    } else assert.equal(ledgerLines(c.ledgerFile).length, 0);
  } finally { await c.done(); }
});

test('4 server processes: one execution token sent to all of them at once -> exactly one adapter call; one idempotency key -> one payment', async () => {
  const c = await cluster(4);
  try {
    const adminA = await c.login(0, 'adminA'); const sid = await c.session(adminA);
    const a = await c.R(1, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: refund(sid, 30, 'mp-tok') });
    const xs = await Promise.all(Array.from({ length: 8 }, (_, i) => c.R(i, 'POST', '/v1/agent/execute', { token: c.w.apiKey, body: { executionToken: a.json.data.executionToken, args: { customer_id: 7, amount: 30 } } })));
    assert.equal(xs.filter((r) => r.status === 200).length, 1); assert.equal(xs.filter((r) => r.status === 409).length, 7);
    assert.equal(ledgerLines(c.ledgerFile).length, 1);
    const ys = await Promise.all(Array.from({ length: 4 }, (_, i) => c.R(i, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: refund(sid, 31, 'mp-idem') })));
    // a request that arrives after the first has finished gets the STORED answer, marked REQUEST_REPLAYED (seen under load); the provider's ledger must still show one payment
    const done = ys.filter((r) => r.json.data.status === 'EXECUTED'), replayed = done.filter((r) => String(r.json.data.reasons?.[0]).startsWith('REQUEST_REPLAYED')); assert.equal(done.length - replayed.length, 1, JSON.stringify(ys.map(codesOf))); assert.equal(ledgerLines(c.ledgerFile).length, 2);
    for (let i = 0; i < 4; i++) assert.equal((await c.R(i, 'GET', '/v1/agent/executions?idempotencyKey=mp-idem', { token: c.w.apiKey })).json.data.state, 'SUCCEEDED', `server ${i} reports the same truth`);
  } finally { await c.done(); }
});

test('4 server processes: a daily limit of 100 holds across processes (5 parallel refunds of 60, then 8 more -> one payment)', async () => {
  const c = await cluster(4);
  try {
    const adminA = await c.login(0, 'adminA');
    const reg = await c.R(0, 'POST', '/v1/agents', { token: adminA, body: { name: 'limited', grants: { issue_refund: { maxAmount: 1000 } }, limits: { dailySpend: 100 }, confirmPassword: PW.adminA } });
    const key = reg.json.data.apiKey; const sid = await c.session(adminA, reg.json.data.agentId);
    const rs = await Promise.all(Array.from({ length: 5 }, (_, i) => c.R(i, 'POST', '/v1/agent/submit', { token: key, body: { ...refund(sid, 60, 'lim-' + i), args: { customer_id: i, amount: 60 } } })));   // different customers: identical calls would be a loop. Five, not eight: five refusals suspend the agent, which could overtake the one payment allowed
    const paid = ledgerLines(c.ledgerFile).reduce((n, l) => n + l.amount, 0);
    assert.equal(paid, 60, JSON.stringify(rs.map(codesOf))); assert.equal(rs.filter((r) => r.json.data.status === 'EXECUTED').length, 1);
    await Promise.all(Array.from({ length: 8 }, (_, i) => c.R(i, 'POST', '/v1/agent/submit', { token: key, body: { ...refund(sid, 60, 'lim2-' + i), args: { customer_id: 100 + i, amount: 60 } } }))); assert.equal(ledgerLines(c.ledgerFile).reduce((n, l) => n + l.amount, 0), 60, 'still one payment');
  } finally { await c.done(); }
});

test('3 server processes: logout, password change, disabling and agent suspension done on one process take effect on every other process immediately', async () => {
  const c = await cluster(3);
  try {
    const t = await c.login(0, 'auditorA');
    for (let i = 0; i < 3; i++) assert.equal((await c.R(i, 'GET', '/v1/auth/session', { token: t })).status, 200);
    assert.equal((await c.R(1, 'POST', '/v1/auth/logout', { token: t })).status, 200);
    for (let i = 0; i < 3; i++) assert.equal((await c.R(i, 'GET', '/v1/auth/session', { token: t })).status, 401, `revoked token on server ${i}`);
    const a1 = await c.login(0, 'analystA'); const a2 = await c.login(2, 'analystA');
    assert.equal((await c.R(1, 'POST', '/v1/auth/password', { token: a1, body: { currentPassword: PW.analystA, newPassword: 'cluster new passphrase' } })).status, 200);
    for (let i = 0; i < 3; i++) for (const tk of [a1, a2]) assert.equal((await c.R(i, 'GET', '/v1/auth/session', { token: tk })).status, 401);
    const adminA = await c.login(2, 'adminA'); const ap = await c.login(0, 'approverA');
    assert.equal((await c.R(1, 'POST', '/v1/admin/users/approverA/disable', { token: adminA })).status, 200);
    for (let i = 0; i < 3; i++) assert.equal((await c.R(i, 'GET', '/v1/auth/session', { token: ap })).status, 401, `disabled user on server ${i}`);
    assert.equal((await c.R(2, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: PW.approverA } })).status, 401);
    const sid = await c.session(adminA);
    const a = await c.R(0, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: refund(sid, 10, 'mp-susp') });
    assert.equal((await c.R(1, 'POST', `/v1/agents/${c.w.agentId}/suspend`, { token: adminA, body: { reason: 'incident' } })).status, 200);
    const x = await c.R(2, 'POST', '/v1/agent/execute', { token: c.w.apiKey, body: { executionToken: a.json.data.executionToken, args: { customer_id: 7, amount: 10 } } });
    assert.deepEqual(codesOf(x), ['AGENT_SUSPENDED']); assert.equal(ledgerLines(c.ledgerFile).length, 0);
  } finally { await c.done(); }
});

test('3 server processes: the login throttle is shared (failures spread over processes lock the account everywhere); tenant isolation holds across processes', async () => {
  const c = await cluster(3);
  try {
    const fails = await Promise.all(Array.from({ length: 9 }, (_, i) => c.R(i, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'superA', password: 'wrong-guess-' + i } })));
    assert.equal(fails.filter((r) => r.status === 401).length, 5, JSON.stringify(fails.map((r) => r.status))); assert.equal(fails.filter((r) => r.status === 429).length, 4);
    for (let i = 0; i < 3; i++) assert.equal((await c.R(i, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'superA', password: PW.superA } })).status, 429, `locked on server ${i}`);
    const adminA = await c.login(1, 'adminA'); const adminB = await c.login(2, 'adminB'); const sid = await c.session(adminA);
    const p = await c.R(0, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: refund(sid, 750, 'mp-iso') });
    for (let i = 0; i < 3; i++) assert.equal((await c.R(i, 'GET', `/v1/approvals/${p.json.data.approvalId}`, { token: adminB })).status, 404);
  } finally { await c.done(); }
});

test('kill -9 of a server in the middle of a payment: after restart the execution is UNKNOWN through the API, retries are refused, the provider saw exactly one call, an administrator settles it', async () => {
  const c = await cluster(1, { payHang: true });
  try {
    const adminA = await c.login(0, 'adminA'); const eng = await c.login(0, 'engineerA'); const sid = await c.session(adminA);
    const a = await c.R(0, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: refund(sid, 45, 'k9-1') }); const id = a.json.data.executionId;
    const inflight = c.R(0, 'POST', '/v1/agent/execute', { token: c.w.apiKey, body: { executionToken: a.json.data.executionToken, args: { customer_id: 7, amount: 45 } } }).catch((e) => e);
    const t0 = Date.now(); while (ledgerLines(c.ledgerFile).length === 0) { if (Date.now() - t0 > 10_000) throw new Error('no call'); await new Promise((r) => setTimeout(r, 10)); }
    c.servers[0].proc.kill('SIGKILL'); await c.servers[0].exited; assert.ok((await inflight) instanceof Error, 'the client lost its connection');
    const s2 = await startServer({ path: c.w.dbPath, anchorDir: c.w.anchorDir, ledgerFile: c.ledgerFile, staleExecutionMs: 1 }); c.servers.push(s2);
    const st = await call(s2.base, 'GET', `/v1/agent/executions/${id}`, { token: c.w.apiKey });
    assert.equal(st.status, 200); assert.equal(st.json.data.state, 'UNKNOWN', 'startup recovery marked it UNKNOWN (never FAILED, never retried)');
    const retry = await call(s2.base, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: refund(sid, 45, 'k9-2') }); assert.equal(retry.status, 409); assert.ok(codesOf(retry).includes('UNRESOLVED_EXECUTION'));
    const replay = await call(s2.base, 'POST', '/v1/agent/execute', { token: c.w.apiKey, body: { executionToken: a.json.data.executionToken, args: { customer_id: 7, amount: 45 } } }); assert.equal(replay.status, 409);
    assert.equal(ledgerLines(c.ledgerFile).length, 1, 'the provider saw exactly one call');
    const ok = await call(s2.base, 'POST', `/v1/executions/${id}/resolve`, { token: eng, body: { outcome: 'SUCCEEDED', note: 'provider ledger shows the charge for ' + id, confirmPassword: PW.engineerA } });
    assert.equal(ok.status, 200); assert.equal(ok.json.data.state, 'SUCCEEDED');
  } finally { await c.done(); }
});

test('SIGTERM during a payment: the server stops accepting, finishes the payment, delivers the response and exits 0', async () => {
  const c = await cluster(1, { payDelayMs: 800 });
  try {
    const adminA = await c.login(0, 'adminA'); const sid = await c.session(adminA);
    const p = c.R(0, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: refund(sid, 12, 'term-1') });
    const t0 = Date.now(); while (ledgerLines(c.ledgerFile).length === 0) { if (Date.now() - t0 > 10_000) throw new Error('no call'); await new Promise((r) => setTimeout(r, 10)); }
    c.servers[0].proc.kill('SIGTERM');
    const r = await p; assert.equal(r.status, 200); assert.equal(r.json.data.status, 'EXECUTED');
    assert.equal(await c.servers[0].exited, 0);
    assert.equal(c.w.fw.executions.get(r.json.data.executionId)!.state, 'SUCCEEDED');
  } finally { await c.done(); }
});

void fs;
