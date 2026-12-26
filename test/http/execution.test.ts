/**
 * Batch 3: execution integrity through the HTTP API, on BOTH backends. Concurrent submissions, idempotency keys, token
 * replay, client disconnects mid-execution (never cancel, never repeat), adapter timeouts (UNKNOWN, visible, blocking),
 * who may settle an UNKNOWN execution, spend limits under concurrency, kill switch, graceful shutdown mid-execution.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LATER, proof } from '../helpers.ts';
import { apiWorld, call, codesOf, gatedPay, jump } from './harness.ts';

const refund = (amount: number, idempotencyKey: string, sessionId: string, extra: Record<string, unknown> = {}) => ({ sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey, ...extra });
const until = async (f: () => boolean, ms = 5000) => { const t = Date.now(); while (!f()) { if (Date.now() - t > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 5)); } };

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] 4 concurrent submissions with ONE idempotency key: exactly one payment; the rest are refused (409); a retry learns the outcome from the status endpoint`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('adminA'); const sid = await w.openSession();
      const rs = await Promise.all(Array.from({ length: 4 }, () => w.agent().post('/v1/agent/submit', refund(40, 'same-key', sid))));
      // Session 2: a retry that arrives after completion returns the stored outcome (REQUEST_REPLAYED, nothing runs); one REAL execution
      const replayed = (r: any) => (r.json.data.reasons ?? [])[0]?.startsWith?.('REQUEST_REPLAYED');
      assert.equal(rs.filter((r) => r.json.data.status === 'EXECUTED' && !replayed(r)).length, 1, JSON.stringify(rs.map(codesOf))); assert.equal(w.pay.calls.length, 1);
      assert.ok(rs.filter((r) => !(r.json.data.status === 'EXECUTED' && !replayed(r))).every((r) => replayed(r) || (r.status === 409 && codesOf(r).some((c: string) => ['DUPLICATE_OPERATION', 'IN_FLIGHT_DUPLICATE'].includes(c)))), JSON.stringify(rs.map(codesOf)));
      const st2 = await w.agent().get('/v1/agent/executions?idempotencyKey=same-key'); assert.equal(st2.status, 200); assert.equal(st2.json.data.state, 'SUCCEEDED');
      assert.equal(st2.json.data.executionId, rs.find((r) => r.json.data.status === 'EXECUTED')!.json.data.executionId);
      const conflicting = await w.agent().post('/v1/agent/submit', refund(41, 'same-key', sid)); assert.equal(conflicting.status, 409); assert.ok(codesOf(conflicting).includes('IDEMPOTENCY_KEY_REUSE')); assert.equal(w.pay.calls.length, 1);
    } finally { await w.close(); }
  });

  test(`[${backend}] 12 concurrent identical submissions: exactly one payment, and the engine's loop containment (not the HTTP layer) suspends the agent; the outcome stays queryable`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('adminA'); const sid = await w.openSession();
      const rs = await Promise.all(Array.from({ length: 12 }, () => w.agent().post('/v1/agent/submit', refund(40, 'loop-key', sid))));
      const replayed = (r: any) => (r.json.data.reasons ?? [])[0]?.startsWith?.('REQUEST_REPLAYED');      // Session 2: stored-outcome replays execute nothing
      assert.equal(rs.filter((r) => r.json.data.status === 'EXECUTED' && !replayed(r)).length, 1); assert.equal(w.pay.calls.length, 1);
      assert.ok(rs.filter((r) => !(r.json.data.status === 'EXECUTED' && !replayed(r))).every((r) => replayed(r) || r.status === 409 || r.status === 429 || r.status === 403), JSON.stringify(rs.map((r) => r.status)));
      assert.ok(rs.some((r) => codesOf(r).includes('LOOP_DETECTED')), 'the loop detector fired');
      assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'suspended', 'critical finding -> automatic suspension');
      assert.equal((await w.agent().get('/v1/agent/executions?idempotencyKey=loop-key')).status, 403, 'a suspended agent holds no credential, not even for a question'); assert.equal((await w.as('adminA').get('/v1/executions')).json.data.executions?.[0]?.state ?? w.fw.executions.list('orgA')[0].state, 'SUCCEEDED', 'the people see the outcome');
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/reinstate`)).status, 200); assert.equal((await w.agent().get('/v1/agent/executions?idempotencyKey=loop-key')).json.data.state, 'SUCCEEDED', 'and the agent once it is back');
    } finally { await w.close(); }
  });

  test(`[${backend}] one execution token, 10 concurrent execute calls: exactly one adapter call, nine TOKEN_REPLAYED (409); changed args and an expired token are refused`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('adminA'); const sid = await w.openSession();
      const a = await w.agent().post('/v1/agent/authorize', refund(25, 'tok-1', sid)); assert.equal(a.status, 200); assert.match(a.json.data.executionId, /^jti_/);
      const tok = a.json.data.executionToken;
      const bad = await w.agent().post('/v1/agent/execute', { executionToken: tok, args: { customer_id: 7, amount: 2500 } }); assert.deepEqual(codesOf(bad), ['ARGS_MISMATCH']);
      const rs = await Promise.all(Array.from({ length: 10 }, () => w.agent().post('/v1/agent/execute', { executionToken: tok, args: { customer_id: 7, amount: 25 } })));
      assert.equal(rs.filter((r) => r.status === 200).length, 1); assert.equal(rs.filter((r) => r.status === 409 && codesOf(r)[0] === 'TOKEN_REPLAYED').length, 9); assert.equal(w.pay.calls.length, 1);
      const b = await w.agent().post('/v1/agent/authorize', refund(26, 'tok-2', sid)); w.clock.t += 31_000; await jump(31_000);
      const exp = await w.agent().post('/v1/agent/execute', { executionToken: b.json.data.executionToken, args: { customer_id: 7, amount: 26 } }); assert.deepEqual(codesOf(exp), ['TOKEN_EXPIRED']); assert.equal(w.pay.calls.length, 1);
      const forged = await w.agent().post('/v1/agent/execute', { executionToken: tok.slice(0, -3) + 'AAA', args: { customer_id: 7, amount: 25 } }); assert.deepEqual(codesOf(forged), ['TOKEN_INVALID']);
    } finally { await w.close(); }
  });

  test(`[${backend}] a client that disconnects mid-execution does NOT cancel it and cannot cause a second one: the payment completes once, the status endpoint reports it, a replay is refused`, async () => {
    const w = await apiWorld({ backend }); const g = gatedPay(); w.fw.registerAdapter(g.adapter as any);
    try {
      await w.login('adminA'); await w.login('engineerA'); const sid = await w.openSession();
      const a = await w.agent().post('/v1/agent/authorize', refund(30, 'dc-1', sid)); const { executionToken, executionId } = a.json.data;
      const ac = new AbortController();
      const p = call(w.base, 'POST', '/v1/agent/execute', { token: w.apiKey, body: { executionToken, args: { customer_id: 7, amount: 30 } }, signal: ac.signal }).catch((e) => e);
      await until(() => g.calls.length === 1); ac.abort();                                 // the client goes away while the adapter is running
      assert.ok((await p) instanceof Error, 'the client saw its connection drop');
      assert.equal((await w.agent().get(`/v1/agent/executions/${executionId}`)).json.data.state, 'EXECUTING', 'still running');
      const dup = await w.agent().post('/v1/agent/submit', refund(30, 'dc-2', sid)); assert.ok(codesOf(dup).includes('IN_FLIGHT_DUPLICATE'), 'an identical operation is refused while it runs');
      g.release(); await until(() => w.fw.executions.get(executionId)!.state === 'SUCCEEDED');
      assert.equal((await w.agent().get(`/v1/agent/executions/${executionId}`)).json.data.state, 'SUCCEEDED');
      const again = await w.agent().post('/v1/agent/execute', { executionToken, args: { customer_id: 7, amount: 30 } }); assert.equal(again.status, 409); assert.deepEqual(codesOf(again), ['TOKEN_REPLAYED']);
      assert.equal(g.calls.length, 1, 'paid exactly once');
      assert.equal(w.fw.audit.query('orgA', { type: 'execution' }).filter((e) => e.data.executionId === executionId).length, 1, 'the outcome is in the audit chain even though nobody received the response');
      assert.equal((await w.as('engineerA').get(`/v1/executions/${executionId}`)).json.data.state, 'SUCCEEDED');
    } finally { g.release(); await w.close(); }
  });

  test(`[${backend}] adapter timeout: 504 with executionState UNKNOWN, visible through both status endpoints, identical requests blocked; only an authorized administrator with an evidence note can settle it`, async () => {
    const w = await apiWorld({ backend, fw: { adapterTimeoutMs: 150 } });
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: () => new Promise(() => {}) } as any);
    try {
      for (const u of ['adminA', 'engineerA', 'auditorA', 'analystA', 'approverA', 'adminB']) await w.login(u);
      const sid = await w.openSession();
      const r = await w.agent().post('/v1/agent/submit', refund(60, 'to-1', sid));
      assert.equal(r.status, 504); assert.equal(r.json.data.executionState, 'UNKNOWN'); assert.match(r.json.data.explanation, /may STILL have happened/);
      const id = r.json.data.executionId;
      assert.equal((await w.agent().get(`/v1/agent/executions/${id}`)).json.data.state, 'UNKNOWN');
      assert.match((await w.agent().get(`/v1/agent/executions/${id}`)).json.data.note, /Do NOT retry/);
      assert.equal((await w.as('auditorA').get('/v1/executions?state=UNKNOWN')).json.data.length, 1);
      const retry = await w.agent().post('/v1/agent/submit', refund(60, 'to-2', sid)); assert.equal(retry.status, 409); assert.ok(codesOf(retry).includes('UNRESOLVED_EXECUTION'));
      const R = (u: string, body: unknown) => w.as(u).post(`/v1/executions/${id}/resolve`, body);
      assert.equal((await R('auditorA', { outcome: 'FAILED', note: 'auditors read only' })).status, 403);
      assert.equal((await R('analystA', { outcome: 'FAILED', note: 'no resolve permission' })).status, 403);
      assert.equal((await R('approverA', { outcome: 'FAILED', note: 'no resolve permission' })).status, 403);
      assert.equal((await R('adminB', { outcome: 'FAILED', note: 'other tenant' })).status, 404);
      assert.equal((await R('engineerA', { outcome: 'FAILED' })).status, 400, 'an evidence note is required');
      assert.equal((await R('engineerA', { outcome: 'FAILED', note: 'ab' })).status, 400);
      assert.equal((await w.agent().post(`/v1/executions/${id}/resolve`, { outcome: 'FAILED', note: 'the agent tries' })).status, 401, 'an agent can never settle');
      assert.equal(w.fw.executions.get(id)!.state, 'UNKNOWN', 'nothing above changed it');
      assert.equal((await R('engineerA', { outcome: 'FAILED', note: 'no charge' })).status, 400, 'a note alone does not release a payment'); assert.equal((await R('engineerA', { outcome: 'FAILED', note: 'no charge', evidence: { ...proof(w.clock.t), extra: 1 } })).status, 400); w.clock.t += LATER; for (const u of ['engineerA']) await w.login(u); assert.equal(w.fw.executions.get(id)!.state, 'UNKNOWN');
      const ok = await R('engineerA', { outcome: 'FAILED', note: 'provider dashboard: no charge for execution ' + id, evidence: proof(w.clock.t) }); assert.equal(ok.status, 200); assert.equal(ok.json.data.state, 'FAILED');
      assert.equal((await R('engineerA', { outcome: 'SUCCEEDED', note: 'twice' })).status, 409, 'settled once');
      assert.ok(w.fw.audit.query('orgA', { type: 'admin.execution.resolved' }).some((e) => e.data.by === 'engineerA'));
    } finally { await w.close(); }
  });

  test(`[${backend}] a late adapter success after the timeout is recorded (UNKNOWN -> SUCCEEDED) and is what the status endpoint reports`, async () => {
    const w = await apiWorld({ backend, fw: { adapterTimeoutMs: 100 } });
    let finish!: () => void; const late = new Promise<void>((r) => (finish = r));
    w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any) => { await late; return { refunded: a.amount }; } } as any);
    try {
      await w.login('adminA'); const sid = await w.openSession();
      const r = await w.agent().post('/v1/agent/submit', refund(15, 'late-1', sid)); assert.equal(r.status, 504);
      finish(); await until(() => w.fw.executions.get(r.json.data.executionId)!.state === 'SUCCEEDED');
      assert.equal((await w.agent().get(`/v1/agent/executions/${r.json.data.executionId}`)).json.data.state, 'SUCCEEDED');
    } finally { finish(); await w.close(); }
  });

  test(`[${backend}] spend limit under concurrency: 8 parallel refunds of 60 with a daily limit of 100 pay at most 100`, async () => {
    const w = await apiWorld({ backend, limits: { dailySpend: 100 } });
    try {
      await w.login('adminA'); const sid = await w.openSession();
      const rs = await Promise.all(Array.from({ length: 8 }, (_, i) => w.agent().post('/v1/agent/submit', refund(60, 'sp-' + i, sid))));
      const paid = w.pay.calls.reduce((n, c) => n + Number(c.args.amount), 0);
      assert.equal(paid, 60); assert.equal(rs.filter((r) => r.json.data.status === 'EXECUTED').length, 1);
      assert.ok(rs.filter((r) => r.json.data.status !== 'EXECUTED').every((r) => r.status >= 400));
    } finally { await w.close(); }
  });

  test(`[${backend}] kill switch and agent suspension over HTTP stop outstanding execution tokens at once; reinstating does not revive them`, async () => {
    const w = await apiWorld({ backend });
    try {
      await w.login('adminA'); await w.login('analystA'); const sid = await w.openSession();
      const a = await w.agent().post('/v1/agent/authorize', refund(10, 'ks-1', sid));
      assert.equal((await w.as('adminA').put('/v1/killswitch', { on: true })).status, 200);
      const x = await w.agent().post('/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { customer_id: 7, amount: 10 } });
      assert.equal(x.status, 403); assert.deepEqual(codesOf(x), ['ORG_SUSPENDED']);
      assert.deepEqual(codesOf(await w.agent().post('/v1/agent/submit', refund(10, 'ks-2', sid))).slice(0, 1), ['ORG_SUSPENDED']);
      assert.equal((await w.as('adminA').put('/v1/killswitch', { on: false })).status, 200);
      const b = await w.agent().post('/v1/agent/authorize', refund(11, 'ks-3', sid));
      assert.equal((await w.as('analystA').post(`/v1/agents/${w.agentId}/suspend`, { reason: 'investigation' })).status, 200);
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/reinstate`)).status, 200);
      const y = await w.agent().post('/v1/agent/execute', { executionToken: b.json.data.executionToken, args: { customer_id: 7, amount: 11 } });
      assert.deepEqual(codesOf(y), ['CREDENTIAL_SESSION_MISMATCH'], 'the suspension bumped the epoch: the old token stays dead after reinstatement');
      assert.equal(w.pay.calls.length, 0);
      const rot = await w.as('adminA').post(`/v1/agents/${w.agentId}/rotate-key`); assert.equal(rot.status, 200);
      assert.equal((await w.agent().get('/v1/agent/approvals/apr_0000000000000000')).status, 401, 'the old key stops working');
      assert.equal((await w.agent(rot.json.data.apiKey).get('/v1/agent/approvals/apr_0000000000000000')).status, 403, 'the new one names no session'); assert.equal((await w.agent(rot.json.data.apiKey).post('/v1/agent/submit', { sessionId: sid, tool: 'get_customer', args: { id: 1 } })).status, 200, 'the new one works');
    } finally { await w.close(); }
  });

  test(`[${backend}] graceful shutdown during an execution: no new requests, the in-flight execution finishes and its response is delivered`, async () => {
    const w = await apiWorld({ backend }); const g = gatedPay(); w.fw.registerAdapter(g.adapter as any);
    await w.login('adminA'); const sid = await w.openSession();
    const p = w.agent().post('/v1/agent/submit', refund(20, 'gs-1', sid));
    await until(() => g.calls.length === 1);
    const closing = w.api.close({ drainMs: 10_000, closeFirewall: false });
    await new Promise((r) => setTimeout(r, 50));
    const refused = await call(w.base, 'GET', '/v1/health').then((r) => r.status, (e) => e.code);
    assert.ok(refused === 'ECONNREFUSED' || refused === 503, `new requests refused (${refused})`);
    g.release(); const r = await p;
    assert.equal(r.status, 200); assert.equal(r.json.data.status, 'EXECUTED'); await closing;
    assert.equal(w.fw.executions.get(r.json.data.executionId)!.state, 'SUCCEEDED'); w.fw.close(); await w.hasher.close();
  });
}
