/**
 * Child-process worker for the Batch 2.1 rollback tests. Usage: node rollback-worker.ts '<json config>'
 * Prints "READY", waits for cfg.goFile (if given), runs the scenario, prints "RESULT <json>".
 * Opening the database is part of the measured scenario: a refusal at open is a RESULT, not a crash.
 */
import fs from 'node:fs';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend, postRestoreLockdown } from '../../src/sqlite/index.ts';

const cfg = JSON.parse(process.argv[2]);
const say = (s: string) => process.stdout.write(s + '\n');
const waitFile = (f?: string) => { if (!f) return; while (!fs.existsSync(f)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1); };
const finish = (o: unknown) => { say('RESULT ' + JSON.stringify(o)); process.exit(0); };

let backend: any; let fw: Firewall | undefined; let pay: SimulatedAdapter | undefined;
const openAll = () => {
  backend = openSqliteBackend({ path: cfg.path, key: cfg.key, anchorDir: cfg.anchorDir, recovery: !!cfg.recovery, busyTimeoutMs: 20_000 });
  fw = new Firewall({ signingKey: cfg.key, backend, rateLimitPerMinute: 1_000_000, loopThreshold: 1_000_000, breakerThreshold: 1_000_000 });
  pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) }); fw.registerAdapter(pay);
  for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n));
};
const tryPay = async (idem: string) => {
  const r: any = await fw!.submit({ apiKey: cfg.apiKey, sessionId: cfg.sessionId, tool: 'issue_refund', args: cfg.args ?? { customer_id: 7, amount: 750 }, idempotencyKey: idem, approvalId: cfg.approvalId } as any);
  return { status: r.status, code: r.findings?.[0]?.code };
};

if (cfg.scenario === 'hold-then-pay') {          // open FIRST (database current), wait, then try to pay
  try { openAll(); } catch (e: any) { say('READY'); finish({ opened: false, code: e.code ?? String(e.message).slice(0, 80) }); }
  say('READY'); waitFile(cfg.goFile); waitFile(cfg.go2File);
  const r = await tryPay(cfg.idemKey ?? 'k-hold-' + process.pid);
  finish({ opened: true, ...r, payCalls: pay!.calls.length, freshness: backend.restoreState().status });
}
say('READY'); waitFile(cfg.goFile);
let opened = true; let openCode: string | undefined;
try { openAll(); } catch (e: any) { opened = false; openCode = e.code ?? String(e.message).slice(0, 80); }
switch (cfg.scenario) {
  case 'pay': {
    if (!opened) finish({ opened, code: openCode, payCalls: 0 });
    const r = await tryPay(cfg.idemKey ?? 'k-' + process.pid);
    finish({ opened, ...r, payCalls: pay!.calls.length, freshness: backend.restoreState().status });
  }
  case 'lockdown': {
    if (!opened) finish({ opened, code: openCode });
    try { const l = postRestoreLockdown(backend, Date.now()); finish({ opened, ok: true, lockdown: l, freshness: backend.restoreState().status }); }
    catch (e: any) { finish({ opened, ok: false, error: String(e.code ?? e.message).slice(0, 120) }); }
  }
  case 'writes': {                                  // n guarded write transactions (audit appends) on a current database
    if (!opened) finish({ opened, code: openCode });
    let ok = 0, failed = 0; const errs = new Set<string>();
    for (let i = 0; i < cfg.n; i++) { try { backend.audit.append('orgA', 'test.write', `w-${process.pid}-${i}`, { i }, Date.now()); ok++; } catch (e: any) { failed++; errs.add(String(e.code ?? e.message).slice(0, 80)); } }
    finish({ opened, ok, failed, errors: [...errs] });
  }
}
finish({ error: 'unknown scenario ' + cfg.scenario });
