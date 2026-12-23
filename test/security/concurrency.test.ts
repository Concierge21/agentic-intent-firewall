/**
 * Batch 4 security validation: concurrency, replay and duplicate execution across INDEPENDENT processes on one SQLite file.
 *  - a chaos workload (random refunds over a shared idempotency-key pool, double executes, token replays, approval use,
 *    timeouts, late answers) with processes killed at random, followed by an invariant audit of the database;
 *  - races of the kill switch, agent revocation and approval revocation against in-flight executions, over HTTP.
 * The mock provider's own ledger (a file written before it answers) is compared with AIF's records.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Firewall } from '../support/agent-client.ts';
import { Db, openSqliteBackend, verifyDatabase } from '../../src/sqlite/index.ts';
import { TRANSITIONS } from '../../src/executions.ts';
import { SECRET, world } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';
import { anchorDirTmp } from '../sqlite/rb.ts';
import { PW, apiWorld, call, codesOf, tmpDir } from '../http/harness.ts';
import { ledgerLines, startServer, stopAll } from '../http/mp.ts';
import type { Srv } from '../http/mp.ts';

const CHAOS = path.resolve(import.meta.dirname, '../workers/chaos-worker.ts');

/** Invariants that must hold after ANY concurrent history (including killed processes), checked directly in the database. */
function auditInvariants(dbPath: string, anchorDir: string, ledgerFile: string, agentId: string, limit: number) {
  const d = new Db({ path: dbPath, readOnly: true }); const v: string[] = [];
  const ex = d.all<any>("SELECT id, state, amount, idem_key, approval_id, tool FROM executions WHERE agent_id=?", agentId);
  const spend = d.all<any>('SELECT day, micro FROM spend WHERE agent_id=?', agentId);
  const reserved = ex.filter((e) => e.state !== 'FAILED' && e.amount !== null).reduce((n, e) => n + Math.round(Number(e.amount) * 1e6), 0);
  const total = spend.reduce((n, r) => n + Number(r.micro), 0);
  if (total !== reserved) v.push(`spend ${total} != reservations of non-FAILED executions ${reserved}`);
  if (total > limit * 1e6) v.push(`spend ${total} exceeds the daily limit ${limit}`);
  const byKey = new Map<string, number>(); for (const e of ex) if (e.idem_key) byKey.set(e.idem_key, (byKey.get(e.idem_key) ?? 0) + 1);
  for (const [k, n] of byKey) if (n > 1) v.push(`idempotency key ${k} has ${n} executions`);
  const byApr = new Map<string, number>(); for (const e of ex) if (e.approval_id) byApr.set(e.approval_id, (byApr.get(e.approval_id) ?? 0) + 1);
  for (const [a, n] of byApr) if (n > 1) v.push(`approval ${a} has ${n} executions`);
  for (const a of d.all<any>("SELECT id, status FROM approvals WHERE org_id='orgA'")) {
    const n = byApr.get(a.id) ?? 0;
    if (a.status === 'CONSUMED' && n !== 1) v.push(`approval ${a.id} CONSUMED with ${n} executions`);
    if (a.status !== 'CONSUMED' && n !== 0) v.push(`approval ${a.id} is ${a.status} but has ${n} executions`);
  }
  const prov = ledgerLines(ledgerFile); const seen = new Map<string, number>(); for (const l of prov) seen.set(l.executionId, (seen.get(l.executionId) ?? 0) + 1);
  for (const [id, n] of seen) { if (n > 1) v.push(`provider called ${n} times for execution ${id}`); const e = ex.find((x) => x.id === id); if (!e) v.push(`provider call for unknown execution ${id}`); else if (!['SUCCEEDED', 'UNKNOWN'].includes(e.state)) v.push(`provider was called for ${id} but AIF records ${e.state}`); }
  for (const e of ex) if (e.tool === 'issue_refund' && e.state === 'SUCCEEDED' && !seen.has(e.id)) v.push(`execution ${e.id} SUCCEEDED without a provider call`);
  for (const e of ex) {
    const ev = d.all<any>('SELECT state FROM execution_events WHERE exec_id=? ORDER BY seq', e.id).map((r) => r.state);
    for (let i = 1; i < ev.length; i++) if (!(TRANSITIONS as any)[ev[i - 1]].includes(ev[i])) v.push(`illegal transition ${ev[i - 1]} -> ${ev[i]} in ${e.id}`);
    if (ev.length && ev[ev.length - 1] !== e.state) v.push(`execution ${e.id} state ${e.state} differs from its event trail (${ev.at(-1)})`);
  }
  d.close();
  const rep = verifyDatabase(dbPath, SECRET, { anchorDir }); if (!rep.ok) v.push('verifyDatabase failed: ' + JSON.stringify({ i: rep.integrity, f: rep.freshness.status, orgs: rep.orgs }));
  return { violations: v, executions: ex.length, providerCalls: prov.length, spend: total / 1e6, states: ex.reduce((m: Record<string, number>, e) => ((m[e.state] = (m[e.state] ?? 0) + 1), m), {}) };
}

test('chaos: 4 processes, random concurrent refunds / double executes / replays / approval use / timeouts on one database, 1-2 of them killed -9 at random; every financial and execution invariant holds (3 rounds)', async (t) => {
  for (let round = 0; round < 3; round++) {
    const dbPath = tmpDb(); const anchorDir = anchorDirTmp(); const ledgerFile = path.join(tmpDir(), 'provider.jsonl');
    const backend = openSqliteBackend({ path: dbPath, key: SECRET, anchorDir });
    const w = world({ limits: { perMinute: 1e9, dailySpend: 400 }, fw: { backend, now: Date.now } });
    const s = w.session();
    const approvals: string[] = [];
    for (let i = 0; i < 4; i++) { const p = await w.refund(s.id, 150 + i, 'mk-apr-' + i); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'chaos'); approvals.push(p.approvalId!); }
    assert.equal(w.pay.calls.length, 0); w.fw.close();
    const goFile = path.join(os.tmpdir(), 'aif-chaos-go-' + Math.random().toString(36).slice(2));
    const procs = Array.from({ length: 4 }, (_, i) => {
      const c = spawn(process.execPath, ['--no-warnings', CHAOS, JSON.stringify({ path: dbPath, anchorDir, key: SECRET, apiKey: w.apiKey, sessionId: s.id, ledgerFile, iterations: 120, seed: 1000 * round + i + 1, keyPool: 25, approvals, goFile })], { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = ''; c.stdout!.on('data', (d) => (out += d)); return { c, out: () => out, exit: new Promise((r) => c.on('exit', r)) };
    });
    const deadline = Date.now() + 30_000;
    while (!procs.every((p) => p.out().includes('READY'))) { if (Date.now() > deadline) { procs.forEach((p) => p.c.kill('SIGKILL')); throw new Error('not ready'); } await new Promise((r) => setTimeout(r, 5)); }
    fs.writeFileSync(goFile, 'go');
    const victims = [round % 4, ...(round === 2 ? [(round + 1) % 4] : [])];
    const killers = victims.map((v, j) => setTimeout(() => procs[v].c.kill('SIGKILL'), 300 + 400 * j + 150 * round));
    const guard = setTimeout(() => procs.forEach((p) => p.c.kill('SIGKILL')), 180_000);
    await Promise.all(procs.map((p) => p.exit)); clearTimeout(guard); killers.forEach(clearTimeout); fs.rmSync(goFile, { force: true });
    const results = procs.map((p) => { const l = p.out().split('\n').find((x) => x.startsWith('RESULT ')); return l ? JSON.parse(l.slice(7)) : { killed: true }; });
    // recovery: a fresh process takes over the database, as after a crash
    const rb = openSqliteBackend({ path: dbPath, key: SECRET, anchorDir });
    const rec = new Firewall({ signingKey: SECRET, backend: rb, staleExecutionMs: 1 }); rec.recoverExecutions(); rec.close();
    const inv = auditInvariants(dbPath, anchorDir, ledgerFile, w.agentId, 400);
    t.diagnostic(`round ${round}: killed ${victims.length}; ${inv.executions} executions ${JSON.stringify(inv.states)}; provider calls ${inv.providerCalls}; spend ${inv.spend}; worker stats ${JSON.stringify(results.map((r: any) => r.stats ?? 'killed'))}`);
    assert.deepEqual(inv.violations, [], `round ${round}`);
    assert.ok(results.filter((r: any) => r.killed).length >= 1, 'at least one process really was killed mid-run');
    assert.ok(inv.providerCalls > 10, 'the workload actually paid');
    const all = results.filter((r: any) => r.stats).map((r: any) => Object.keys(r.stats).join(' ')).join(' ');
    for (const k of ['DAILY_SPEND_LIMIT', 'IDEMPOTENCY_KEY_REUSE']) assert.ok(all.includes(k), `the workload produced ${k} conflicts`);
    // Session 2: a repeated key may be stopped by containment (DUPLICATE_OPERATION), by the journal (REQUEST_*), or, once the first
    // completed, answered with the stored outcome (REPLAYED: nothing runs; the provider-call invariant above proves it).
    assert.ok(/DUPLICATE_OPERATION|REQUEST_ALREADY_EXECUTED|REQUEST_OUTCOME_UNKNOWN|REPLAYED/.test(all), 'the workload produced duplicate-key attempts');
    assert.ok(!/-nocode/.test(all), `every refusal carries a code: ${all}`);
  }
});

async function cluster(n: number, extra: Record<string, unknown> = {}) {
  const w = await apiWorld({ backend: 'sqlite', fw: { now: Date.now }, limits: { perMinute: 1e9 } });
  const ledgerFile = path.join(tmpDir(), 'provider.jsonl'); const servers: Srv[] = [];
  for (let i = 0; i < n; i++) servers.push(await startServer({ path: w.dbPath, anchorDir: w.anchorDir, ledgerFile, ...extra }));
  const R = (i: number, m: string, p: string, o: Record<string, unknown> = {}) => call(servers[i % n].base, m, p, o as any);
  const login = async (i: number, u: string) => (await R(i, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: u, password: PW[u] } })).json.data.token as string;
  return { w, servers, ledgerFile, R, login, done: async () => { await stopAll(servers); await w.close(); } };
}
const startedAfter = (dbPath: string, ts: number) => { const d = new Db({ path: dbPath, readOnly: true }); const n = Number(d.get<any>('SELECT COUNT(*) AS n FROM executions WHERE started_at > ?', ts)!.n); d.close(); return n; };
const auditTs = (dbPath: string, type: string) => { const d = new Db({ path: dbPath, readOnly: true }); const r = d.get<any>('SELECT ts FROM audit WHERE org_id=? AND type=? ORDER BY seq DESC LIMIT 1', 'orgA', type); d.close(); return Number(r?.ts); };

for (const [label, stop, code] of [['kill switch', 'killswitch', 'ORG_SUSPENDED'], ['agent revocation', 'revoke', 'TOKEN_REVOKED']] as const) {
  test(`race: ${label} committed in one server process while 40 executions are fired at 3 processes: no execution begins after the ${label} commit, every later attempt is refused`, async () => {
    const c = await cluster(3, { payDelayMs: 20 });
    try {
      const admin = await c.login(0, 'adminA');
      const sid = (await c.R(0, 'POST', '/v1/sessions', { token: admin, body: { agentId: c.w.agentId, instruction: 'race', intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } } })).json.data.sessionId;
      const toks = [];
      for (let i = 0; i < 40; i++) toks.push((await c.R(i, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: { sessionId: sid, tool: 'issue_refund', args: { customer_id: i, amount: 1 }, idempotencyKey: 'race-' + i } })).json.data);
      assert.ok(toks.every((x) => x.executionToken));
      const fire = toks.map((x, i) => new Promise((r) => setTimeout(r, i * 4)).then(() => c.R(i, 'POST', '/v1/agent/execute', { token: c.w.apiKey, body: { executionToken: x.executionToken, args: { customer_id: i, amount: 1 } } })));
      await new Promise((r) => setTimeout(r, 60));
      const sw = stop === 'killswitch' ? await c.R(1, 'PUT', '/v1/killswitch', { token: admin, body: { on: true } }) : await c.R(1, 'POST', `/v1/agents/${c.w.agentId}/revoke`, { token: admin });
      assert.equal(sw.status, 200);
      const rs = await Promise.all(fire);
      const commit = auditTs(c.w.dbPath, stop === 'killswitch' ? 'admin.killswitch' : 'admin.agent.revoked');
      assert.equal(startedAfter(c.w.dbPath, commit), 0, `no execution may begin after the ${label} commit (${commit})`);
      const executed = rs.filter((r: any) => r.json?.data?.executionState === 'SUCCEEDED').length;   // some begun before the stop and finished after it: they happened, the result is withheld
      const cut = rs.filter((r: any) => r.json?.data?.executionState === 'UNKNOWN'); assert.ok(cut.every((r: any) => r.json.data.findings[0]?.code === 'STOPPED_DURING_CALL'), 'cut off in the middle: AIF says it does not know');
      const refused = rs.filter((r: any) => r.status === 401 || (r.json?.data?.findings ?? []).some((f: any) => [code, 'TOKEN_REVOKED', 'ORG_SUSPENDED', 'CREDENTIAL_NOT_IN_FORCE'].includes(f.code))).length;   // a revoked agent's key no longer authenticates at all (401)
      assert.equal(executed + refused + cut.length, 40, JSON.stringify(rs.map((r: any) => r.json?.data?.findings?.[0]?.code ?? r.json?.data?.status)));
      assert.ok(refused > 0, 'the race really happened'); const n = ledgerLines(c.ledgerFile).length; assert.ok(n >= executed && n <= executed + cut.length, `the provider saw exactly the executions AIF began (${n}, ${executed}, ${cut.length})`);
      for (let i = 0; i < 3; i++) { const late = await c.R(i, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: { sessionId: sid, tool: 'get_customer', args: { id: i } } }); assert.notEqual(late.json?.data?.status, 'EXECUTED'); }
    } finally { await c.done(); }
  });
}

test('race: revoking an approved approval in one process while two others submit with it: either it is revoked and nothing is paid, or it is consumed and paid exactly once (10 rounds)', async () => {
  const c = await cluster(3);
  try {
    const admin = await c.login(0, 'adminA'); const ap = await c.login(1, 'approverA');
    const sid = (await c.R(0, 'POST', '/v1/sessions', { token: admin, body: { agentId: c.w.agentId, instruction: 'race', intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } } })).json.data.sessionId;
    const outcomes: Record<string, number> = {};
    let breakerTrips = 0;
    for (let round = 0; round < 10; round++) {
      // the losers' refusals (APPROVAL_REUSED / REVOKED) are high-severity findings: the engine's circuit breaker suspends the agent
      // after five of them (correct containment). Reinstate it through the API so the race can be repeated.
      if (c.w.fw.registry.agents.get(c.w.agentId)!.status === 'suspended') { breakerTrips++; assert.equal((await c.R(0, 'POST', `/v1/agents/${c.w.agentId}/reinstate`, { token: admin, body: { confirmPassword: PW.adminA } })).status, 200); }
      const amount = 200 + round;
      const req0 = await c.R(0, 'POST', '/v1/agent/authorize', { token: c.w.apiKey, body: { sessionId: sid, tool: 'issue_refund', args: { customer_id: 9, amount }, idempotencyKey: 'rv-req-' + round } });
      const apr = req0.json?.data?.approvalId; assert.ok(apr, `round ${round}: no approval: ${req0.status} ${JSON.stringify(req0.json?.data?.findings ?? req0.json)}`);
      assert.equal((await c.R(1, 'POST', `/v1/approvals/${apr}/decision`, { token: ap, body: { decision: 'APPROVED', password: PW.approverA } })).status, 200);
      const before = ledgerLines(c.ledgerFile).length;
      const [rv, a, b] = await Promise.all([c.R(0, 'POST', `/v1/approvals/${apr}/revoke`, { token: ap }),
        c.R(1, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: { sessionId: sid, tool: 'issue_refund', args: { customer_id: 9, amount }, idempotencyKey: `rv-a-${round}`, approvalId: apr } }),
        c.R(2, 'POST', '/v1/agent/submit', { token: c.w.apiKey, body: { sessionId: sid, tool: 'issue_refund', args: { customer_id: 9, amount }, idempotencyKey: `rv-b-${round}`, approvalId: apr } })]);
      const paid = ledgerLines(c.ledgerFile).length - before;
      const st = c.w.fw.approvals.get('orgA', apr)!.status;
      const k = `${st}/paid${paid}/revoke${rv.status}`; outcomes[k] = (outcomes[k] ?? 0) + 1;
      assert.ok((st === 'REVOKED' && paid === 0 && rv.status === 200) || (st === 'CONSUMED' && paid === 1 && rv.status === 409), `round ${round}: ${k} ${codesOf(a)} ${codesOf(b)}`);
    }
    assert.ok(Object.keys(outcomes).length >= 1); void breakerTrips;
  } finally { await c.done(); }
});
