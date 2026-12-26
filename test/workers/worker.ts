/**
 * Child-process worker for the real multi-process tests. Usage: node worker.ts '<json config>'
 * Protocol (stdout lines): "READY" once set up -> waits for cfg.goFile to exist -> runs the scenario -> "RESULT <json>".
 * Special scenarios print their own marker lines and then wait to be SIGKILLed by the parent.
 */
import fs from 'node:fs';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { Db, migrate, openSqliteBackend } from '../../src/sqlite/index.ts';

const cfg = JSON.parse(process.argv[2]);
const say = (s: string) => process.stdout.write(s + '\n');
const waitGo = () => { while (!fs.existsSync(cfg.goFile)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

if (cfg.scenario === 'migrate') {                         // race the migration runner on a fresh database
  const db = new Db({ path: cfg.path, busyTimeoutMs: 20000 });
  say('READY'); waitGo();
  try { say('RESULT ' + JSON.stringify({ applied: migrate(db).applied })); } catch (e: any) { say('RESULT ' + JSON.stringify({ error: String(e.message).slice(0, 200) })); }
  db.close(); process.exit(0);
}

const backend = openSqliteBackend({ path: cfg.path, key: cfg.key, busyTimeoutMs: 20000, synchronous: cfg.sync });
const fw = new Firewall({ signingKey: cfg.key, backend, adapterTimeoutMs: cfg.timeoutMs ?? 10_000, staleExecutionMs: cfg.staleMs, execTokenTtlMs: cfg.ttlMs, breakerThreshold: 100_000, rateLimitPerMinute: 1_000_000, loopThreshold: 1_000_000 });
const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) });
(pay as any).execute = async (tool: string, args: Record<string, unknown>) => {
  pay.calls.push({ tool, args });
  if (cfg.payMode === 'hang') { say('EXECUTING'); return new Promise(() => {}); }
  if (cfg.payFile) { say('PAYING'); while (!fs.existsSync(cfg.payFile)) await sleep(2); }                // the provider answers when the test says so, not after a guessed time
  if (cfg.payDelayMs) await sleep(cfg.payDelayMs);
  return { refunded: args.amount };
};
fw.registerAdapter(pay);
for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n));
const codes = (o: any) => (o.findings ?? []).map((f: any) => f.code);
const brief = (o: any) => ({ status: o.status, decision: o.decision, codes: codes(o), executionState: o.executionState, replayed: (o.reasons ?? []).some((x: string) => String(x).startsWith('REQUEST_REPLAYED')) });

// the controls: AIF without its rules against the same operation twice at once; and with only the unique index of the database left
if (cfg.broken) { (fw.executions as any).blocking = () => undefined; (fw.executions as any).operationsUnder = () => []; }
if (cfg.broken === 'in-flight') backend.db.exec('DROP INDEX IF EXISTS idx_operations_open');
say('READY'); waitGo();
let out: any;
switch (cfg.scenario) {
  case 'submit': { const o = await fw.submit({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: cfg.tool, args: cfg.args, idempotencyKey: cfg.idempotencyKey, approvalId: cfg.approvalId, requestId: cfg.requestId ?? (cfg.idempotencyKey ? undefined : `rq-w-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`) }); out = brief(o); break; }
  case 'execute': { out = brief(await fw.execute(cfg.token, cfg.args)); break; }
  case 'decide': { try { const a = fw.decideApproval(cfg.userId, cfg.orgId, cfg.approvalId, 'APPROVED', 'ok'); out = { ok: true, status: a.status }; } catch (e: any) { out = { ok: false, code: e.code }; } break; }
  case 'publish': { try { const v = fw.publishPolicy(cfg.userId, cfg.orgId, cfg.rules, 'worker ' + process.pid); out = { ok: true, version: v.version }; } catch (e: any) { out = { ok: false, error: String(e.message).slice(0, 120) }; } break; }
  case 'reads': {
    const t0 = performance.now(); let ok = 0;
    for (let i = 0; i < cfg.n; i++) { const o = await fw.submit({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: 'get_customer', args: { id: cfg.base + i } }); if (o.status === 'EXECUTED') ok++; }
    out = { ok, n: cfg.n, ms: performance.now() - t0 }; break; }
  case 'authorize-only': { const o = await fw.authorize({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: cfg.tool, args: cfg.args, idempotencyKey: cfg.idempotencyKey, requestId: cfg.requestId ?? (cfg.idempotencyKey ? undefined : `rq-w-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`) }); say('TOKEN ' + o.execToken); if (cfg.die) process.kill(process.pid, 'SIGKILL'); out = brief(o); break; }
  case 'refunds': {                                       // a stream of distinct refunds of 1 (for crash-consistency invariants)
    let ok = 0; for (let i = 0; i < cfg.n; i++) { const o = await fw.submit({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: 'issue_refund', args: { customer_id: cfg.base + i, amount: 1 }, idempotencyKey: `${process.pid}-${i}` }); if (o.status === 'EXECUTED') ok++; }
    out = { ok, n: cfg.n }; break; }
  case 'hold-tx': {                                       // open a write transaction, dirty it, then wait to be killed
    backend.db.exec('BEGIN IMMEDIATE');
    backend.db.run("INSERT INTO spend (agent_id, day, micro) VALUES ('ghost-agent', 1, 999999)");
    say('HOLDING'); await sleep(60_000); break; }
  case 'commit-then-die': {                               // N committed audit appends, then a hard crash without closing anything
    for (let i = 0; i < cfg.n; i++) backend.audit.append(cfg.orgId, 'test.durable', 'cor_' + i, { i }, Date.now());
    say('DONE'); process.kill(process.pid, 'SIGKILL'); break; }
  case 'hang': { await sleep(60_000); break; }
}
say('RESULT ' + JSON.stringify({ ...out, payCalls: pay.calls.length, pid: process.pid }));
backend.close(); process.exit(0);
