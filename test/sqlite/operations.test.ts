/**
 * One intention, one effect, on disk (migration 12): many processes, crashes between the steps, the move from a REAL database of the previous
 * version (test/fixtures/schema11-db, written by that version: repro/make-schema11-fixture.ts), and what the database itself refuses.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { LATER, SECRET, TOOLS, proof } from '../helpers.ts';
import { base, mpWorld, race, raceHeld, startWorker, tmpDb } from './mp.ts';
import type { MW } from './mp.ts';
import { anchorDirTmp, anchorFiles, openAt, rbWorld, restoreInPlace, snapshot } from './rb.ts';
import { spawnSync } from 'node:child_process';
import { postRestoreLockdown } from '../../src/sqlite/index.ts';
import { MIGRATIONS } from '../../src/sqlite/migrations.ts';

const N = 8, codes = (r: any) => r.findings.map((f: any) => f.code), ops = (w: MW) => w.backend.db.all<any>('SELECT * FROM operations ORDER BY rowid');
const agent = (w: MW, name: string) => { const a = w.fw.registerAgent(w.A.admin, 'orgA', { name, grants: { issue_refund: { maxAmount: 1000 } } }); return { path: w.path, key: SECRET, apiKey: a.apiKey, sessionId: w.fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: w.A.owner, instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id }; };
const refund = { scenario: 'submit', tool: 'issue_refund', args: { customer_id: 7, amount: 50 } };
const until = async (t: () => boolean, what: string) => { for (let i = 0; i < 400; i++) { if (t()) return; await new Promise((r) => setTimeout(r, 25)); } assert.fail(what); };

test(`${N} processes, ${N} different agents, one refund: one pays, whether the payment is slow or already over`, async () => {
  for (const held of [true, false]) {
    const w = mpWorld(); const cfgs = Array.from({ length: N }, (_, i) => ({ ...agent(w, `a${i}`), ...refund, idempotencyKey: `k${i}` }));
    const rs = held ? (await raceHeld(cfgs)).results : await race(cfgs); assert.equal(new Set(rs.map((r) => r.pid)).size, N); assert.equal(rs.reduce((n, r) => n + r.payCalls, 0), 1); assert.equal(rs.filter((r) => r.status === 'EXECUTED').length, 1);
    for (const r of rs) if (r.status !== 'EXECUTED') assert.ok(r.codes.some((c: string) => ['IN_FLIGHT_DUPLICATE', 'OPERATION_CHANGED', 'REPEAT_OF_COMPLETED'].includes(c)), r.codes.join());
    assert.equal(ops(w).filter((o) => o.state === 'DONE').length, 1); w.fw.close();
  }
});
test('the second line: with both checks of the engine gone, the index in the database still lets one through, and the others fail closed', async () => {
  const w = mpWorld(); const { paying, results: rs } = await raceHeld(Array.from({ length: N }, (_, i) => ({ ...agent(w, `a${i}`), ...refund, idempotencyKey: `k${i}`, broken: 'checks' })));
  assert.equal(paying, 1); assert.equal(rs.reduce((n, r) => n + r.payCalls, 0), 1); assert.equal(rs.filter((r) => r.status === 'FAILED_CLOSED').length, N - 1); assert.equal(ops(w).length, 1); w.fw.close();
});

test('killed between authorization and payment: others wait until the authorization ends, then one of them pays', async () => {
  const w = mpWorld(); const a = agent(w, 'one'), b = agent(w, 'two'); const [r] = await race([{ ...a, ...refund, scenario: 'authorize-only', idempotencyKey: 'k1', ttlMs: 1500 }]); assert.equal(r.payCalls, 0);
  const go = (k: string) => w.fw.submit({ apiKey: b.apiKey, sessionId: b.sessionId, tool: 'issue_refund', args: refund.args, idempotencyKey: k } as any);
  assert.equal(codes(await go('k2'))[0], 'IN_FLIGHT_DUPLICATE'); await new Promise((q) => setTimeout(q, 1600)); assert.equal((await go('k3')).status, 'EXECUTED'); assert.deepEqual(ops(w).map((o) => [o.state, o.attempt]), [['NOT_SENT', 1], ['DONE', 1]]); w.fw.close();
});
test('killed while paying: unknown for every agent after the restart; after "not paid" the next try carries the SAME provider key', async () => {
  const w = mpWorld(); const a = agent(w, 'one'), b = agent(w, 'two'); const goFile = path.join(path.dirname(w.path), 'go'); const p = startWorker({ ...a, ...refund, idempotencyKey: 'k1', payMode: 'hang', goFile }); await p.waitLine('READY'); fs.writeFileSync(goFile, 'go');
  await p.waitLine('EXECUTING'); p.child.kill('SIGKILL'); await p.exited; assert.equal(ops(w)[0].state, 'OPEN'); w.fw.close();
  const fw = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: w.path, key: SECRET }), staleExecutionMs: 1 } as any); const keys: string[] = []; const pay = new SimulatedAdapter('pay', { issue_refund: () => ({ ok: true }) }); const real = pay.execute.bind(pay);
  (pay as any).execute = (t: string, x: any, c: any) => { keys.push(c.stableIdempotencyKey); return real(t, x); }; fw.registerAdapter(pay);
  await until(() => { fw.recoverExecutions(); return fw.executions.list('orgA')[0].state === 'UNKNOWN'; }, 'never recovered'); const db = (fw.backend as any).db; const row = () => db.all('SELECT * FROM operations ORDER BY rowid'); assert.equal(row()[0].state, 'UNKNOWN');
  const go = (k: string) => fw.submit({ apiKey: b.apiKey, sessionId: b.sessionId, tool: 'issue_refund', args: refund.args, idempotencyKey: k } as any); assert.equal(codes(await go('k2'))[0], 'UNRESOLVED_EXECUTION');
  const late = new Firewall({ signingKey: SECRET, backend: fw.backend, now: () => Date.now() + LATER } as any); late.resolveExecution(w.A.admin, 'orgA', row()[0].execution_id, 'FAILED', 'nothing in the dashboard', proof(Date.now() + LATER)); assert.equal((await go('k3')).status, 'EXECUTED'); assert.deepEqual(keys, [row()[0].provider_key]); fw.close();
});
test('an execution and its operation move together or not at all', async () => {
  const w = mpWorld(); const s = w.session(); const L = w.fw.executions as any; const real = L.settle.bind(L); L.settle = (id: string, to: string, now: number) => { if (to === 'DONE') throw new Error('disk full'); real(id, to, now); };
  assert.equal((await w.refund(s.id, 50, 'k1')).status, 'FAILED_CLOSED'); assert.equal(w.pay.calls.length, 1); assert.deepEqual([w.fw.executions.list('orgA')[0].state, ops(w)[0].state], ['EXECUTING', 'OPEN'], 'neither says that it is over');
  L.settle = real; assert.equal(codes(await w.refund(s.id, 50, 'k2'))[0], 'IN_FLIGHT_DUPLICATE'); assert.equal(w.pay.calls.length, 1); w.fw.close();
});
test('the database refuses to forget or rewrite an operation', async () => {
  const w = mpWorld(); const s = w.session(); await w.refund(s.id, 50, 'k1');
  for (const sql of ["UPDATE operations SET state='OPEN'", "UPDATE operations SET state='NOT_SENT'", "UPDATE operations SET occurrence=9", "UPDATE operations SET provider_key=substr(provider_key,2)||'0'", "UPDATE operations SET agent_id='x'", 'DELETE FROM operations', "UPDATE operations SET args='{}'", "UPDATE operations SET answer='x'", "UPDATE operation_keys SET key='x'", 'DELETE FROM operation_keys', "UPDATE reconciliations SET note='x'", 'DELETE FROM reconciliations', 'DELETE FROM history_gaps', "UPDATE history_gaps SET reason='x'"]) {
    if (/reconc/.test(sql) && !w.backend.db.get('SELECT 1 FROM reconciliations')) w.backend.ledger.addEvidence(ops(w)[0].execution_id, { ...proof(1), outcome: 'DONE', note: 'n', by: 'x', at: 1 }); if (/gaps/.test(sql) && !w.backend.db.get('SELECT 1 FROM history_gaps')) w.backend.ledger.openGap({ id: 'gap_1', orgId: 'orgA', reason: 'r', knownUntil: 1, foundAt: 1 });
    assert.throws(() => w.backend.db.run(sql), /immutable|never deleted|append-only|closed once/, sql); }
  w.backend.ledger.closeGap('orgA', 'gap_1', 'x', { ...proof(1), note: 'n' }, 2); assert.throws(() => w.backend.db.run("UPDATE history_gaps SET closed_at=NULL, closed_by=NULL, evidence=NULL"), /closed once/); w.fw.close();
});
test('the database itself starts no payment that is not on record as an operation', async () => {
  const w = mpWorld(); const s = w.session(); const L = w.fw.executions as any; L.putOperation = () => {}; const r = await w.refund(s.id, 50, 'k1'); assert.notEqual(r.status, 'EXECUTED'); assert.equal(w.pay.calls.length, 0); assert.equal(ops(w).length, 0, 'nothing on record, nothing paid');
  const h = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 8, amount: 51 }, requestId: 'request-51-x', idempotencyKey: 'k2' } as any); assert.equal(h.status, 'AUTHORIZED'); const row = w.backend.db.get<any>("SELECT id FROM executions WHERE state='PENDING'");
  assert.ok(row, 'an authorization without its operation'); assert.throws(() => w.backend.db.run("UPDATE executions SET state='EXECUTING' WHERE id=?", row.id), /only with its operation on record/); w.fw.close();
});
test('old finished executions are cleared away; the history of the payments is not', async () => {
  const w = mpWorld(); const s = w.session(); await w.refund(s.id, 50, 'k1'); assert.equal(w.fw.executions.prune(Date.now() + 400 * 86_400_000, 86_400_000), 1); assert.equal(w.fw.executions.list('orgA').length, 0); assert.deepEqual(ops(w).map((o) => o.state), ['DONE']); assert.equal(w.fw.listOperations(w.A.admin, 'orgA')[0].args!.customer_id, 7); w.fw.close();
});

/* ---------------------------------------------------------------- restart, backup, restore */
/** A world with its anchor, whose provider can lose answers. `again` opens the file once more, as a restart or a recovery would, and gives a NEW agent on it. */
function ledger() {
  const w = rbWorld(); const paid: any[] = [], keys: string[] = []; let how = 'ok'; const known = new Set<string>();
  const adapter = { name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any, c: any) => { keys.push(c.stableIdempotencyKey); if (!known.has(c.stableIdempotencyKey)) { known.add(c.stableIdempotencyKey); paid.push(a.customer_id); } if (how === 'lost') throw new Error('ECONNRESET'); return { ok: true }; } } as any;
  w.fw.registerAdapter(adapter); let n = 0; const s = w.session().id; const args = (c: number) => ({ customer_id: c, amount: 50 });
  const go = (c: number) => w.fw.submit({ apiKey: w.apiKey, sessionId: s, tool: 'issue_refund', args: args(c), requestId: `request-${++n}-x`, idempotencyKey: `k${n}` } as any);
  const again = (recover: boolean, file = w.path) => {
    const b = openAt(file, w.anchorDir, { recovery: recover }); const before = b.restoreState().status; const lock = recover ? postRestoreLockdown(b, w.clock.t) : undefined; const fw = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: b }); fw.registerAdapter(adapter); fw.attestProviderClass('pay', 'P2', 'test');
    if (recover) fw.setKillSwitch(w.A.admin, 'orgA', false); const g = fw.registerAgent(w.A.admin, 'orgA', { name: `later-${++n}`, grants: { issue_refund: { maxAmount: 1000 }, get_customer: {} } }); fw.registerAdapter(w.crm); const sid = fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: w.A.owner, instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial', 'read'] } }).id;
    const go = async (c: number) => { const r = await fw.submit({ apiKey: g.apiKey, sessionId: sid, tool: 'issue_refund', args: args(c), requestId: `request-${++n}-y`, idempotencyKey: `y${n}` } as any); return r.status === 'EXECUTED' ? 'EXECUTED' : codes(r)[0]; };
    return { fw, b, before, lock, go, read: () => fw.submit({ apiKey: g.apiKey, sessionId: sid, tool: 'get_customer', args: { id: 1 }, requestId: `request-${++n}-z`, idempotencyKey: `z${n}` } as any), states: () => Object.fromEntries(fw.listOperations(w.A.admin, 'orgA', { limit: 100 }).map((o) => [o.args!.customer_id, o.state])) };
  };
  const settle = (fw: any, id: string, as = 'FAILED') => { w.clock.t += LATER; fw.resolveExecution(w.A.admin, 'orgA', id, as, 'looked in the dashboard', proof(w.clock.t)); };
  const unknown = (fw: any): string => fw.executions.list('orgA').filter((e: any) => e.state === 'UNKNOWN').at(-1).id;
  return { w, s, args, go, again, paid, keys, settle, unknown, answers: (x: string) => { how = x; } };
}
test('restart: finished and unknown payments are known afterwards, to another agent as well; the key for the next try stays the same', async () => {
  const x = ledger(); await x.go(1); x.answers('lost'); await x.go(2); await x.go(3); x.settle(x.w.fw, x.unknown(x.w.fw)); x.w.fw.close(); x.answers('ok');
  const y = x.again(false); assert.equal(y.before, 'FRESH'); assert.deepEqual([await y.go(1), await y.go(2), await y.go(3)], ['REPEAT_OF_COMPLETED', 'UNRESOLVED_EXECUTION', 'EXECUTED']); assert.equal(x.keys[2], x.keys[3]); assert.deepEqual(x.paid, [1, 2, 3]); assert.equal(y.fw.listOperations(x.w.A.admin, 'orgA', { limit: 100 }).filter((o) => o.reconciliations.length).length, 1); y.fw.close();
});
test('restore of an older backup: every payment made since is taken over from the history outside the database; nothing is paid again', async () => {
  const x = ledger(); await x.go(1); x.answers('lost'); await x.go(2); const open = x.unknown(x.w.fw); const t: any = await x.w.fw.authorize({ apiKey: x.w.apiKey, sessionId: x.s, tool: 'issue_refund', args: x.args(6), requestId: 'request-pending', idempotencyKey: 'pending' } as any); const bak = await snapshot(x.w); x.answers('ok');
  // after the backup: 6 was only authorized in it and is paid; 2 was unknown in it and is settled; 3 paid; 4 unknown; 5 settled as not paid
  assert.equal((await x.w.fw.executeAs(x.w.apiKey, t.execToken, x.args(6))).status, 'EXECUTED'); x.settle(x.w.fw, open, 'SUCCEEDED'); await x.go(3); x.answers('lost'); await x.go(5); x.settle(x.w.fw, x.unknown(x.w.fw)); await x.go(4); x.answers('ok'); const paid = [...x.paid]; x.w.fw.close(); restoreInPlace(bak, x.w.path); x.w.clock.t += 60_000;
  assert.throws(() => openAt(x.w.path, x.w.anchorDir), /RESTORE_RECOVERY_REQUIRED|recovery/i); const y = x.again(true); assert.equal(y.before, 'ROLLBACK'); assert.deepEqual([y.lock!.operationsTakenOver, y.lock!.historyGaps], [5, 0]); assert.deepEqual(y.states(), { 1: 'DONE', 2: 'DONE', 3: 'DONE', 4: 'UNKNOWN', 5: 'NOT_DONE', 6: 'DONE' });
  for (const [c, want] of [[1, 'REPEAT_OF_COMPLETED'], [2, 'REPEAT_OF_COMPLETED'], [3, 'REPEAT_OF_COMPLETED'], [4, 'UNRESOLVED_EXECUTION'], [6, 'REPEAT_OF_COMPLETED']] as const) assert.equal(await y.go(c), want, `customer ${c}`); assert.deepEqual(x.paid, paid);
  assert.equal(await y.go(5), 'EXECUTED'); assert.equal(x.keys.at(-1), x.keys.at(-3), 'the same key as before the restore'); assert.deepEqual(x.paid, paid, 'the provider recognized it'); assert.equal(y.fw.executions.get(t.executionId ?? y.fw.listOperations(x.w.A.admin, 'orgA', { limit: 100 }).find((o) => o.args!.customer_id === 6)!.executionId)!.state, 'SUCCEEDED');
  const four = y.fw.listOperations(x.w.A.admin, 'orgA', { limit: 100 }).find((o) => o.state === 'UNKNOWN')!; x.settle(y.fw, four.executionId); assert.equal(await y.go(4), 'EXECUTED', 'one that exists only in the history can be settled too'); assert.deepEqual(x.paid, paid); assert.equal(y.fw.audit.verify('orgA').ok, true); y.fw.close();
  // the same old backup once more: what was added after the first recovery is there as well
  restoreInPlace(bak, x.w.path); const z = x.again(true); assert.equal(z.lock!.historyGaps, 0); assert.equal(z.lock!.operationsTakenOver, 7); for (const c of [1, 2, 3, 4, 5, 6]) { x.w.clock.t += 61_000; assert.equal(await z.go(c), 'REPEAT_OF_COMPLETED', `customer ${c}`); } assert.deepEqual(x.paid, paid); z.fw.close();
});
for (const [what, spoil, why] of [
  ['the anchor is gone', (f: string) => fs.rmSync(f), /ANCHOR_MISSING/],
  ['the anchor is from before the history was kept', (f: string) => sql(f, 'DROP TABLE history; DROP TABLE history_state'), /older version/],
  ['an entry of the history is changed', (f: string) => sql(f, "UPDATE history SET entry=replace(entry,'DONE','NOT_SENT')"), /damaged/],
  ['the anchor is damaged', (f: string) => fs.writeFileSync(f, 'x'.repeat(5000)), /ANCHOR_INVALID|unreadable/i],
] as const) test(`restore when ${what}: a gap is on record, and no payment runs until a person has closed it with evidence`, async () => {
  const x = ledger(); await x.go(1); const bak = await snapshot(x.w); await x.go(2); x.w.fw.close(); restoreInPlace(bak, x.w.path); for (const f of anchorFiles(x.w.anchorDir)) { for (const e of ['-wal', '-shm']) fs.rmSync(path.join(x.w.anchorDir, f + e), { force: true }); spoil(path.join(x.w.anchorDir, f)); }
  let y; try { y = x.again(true); } catch (e) { assert.match(String(e), /anchor/i); for (const f of anchorFiles(x.w.anchorDir)) fs.renameSync(path.join(x.w.anchorDir, f), path.join(x.w.anchorDir, f + '.broken')); y = x.again(true); }
  assert.ok(y.lock!.historyGaps >= 1); const [gap] = y.fw.historyGaps(x.w.A.admin, 'orgA'); if (!fs.readdirSync(x.w.anchorDir).some((f) => f.endsWith('.broken'))) assert.match(gap.reason, why);
  for (const c of [1, 2, 9]) assert.equal(await y.go(c), 'PAYMENT_HISTORY_GAP'); assert.equal((await y.read()).status, 'EXECUTED'); assert.deepEqual(x.paid, [1, 2]);
  y.fw.close(); let z = x.again(false); assert.equal(await z.go(2), 'PAYMENT_HISTORY_GAP', 'a restart does not close it'); z.fw.close(); restoreInPlace(bak, x.w.path); z = x.again(true); const still = z.fw.historyGaps(x.w.A.admin, 'orgA').filter((g) => !g.closedAt); assert.ok(still.some((g) => g.id === gap.id), 'restoring the backup again does not either');
  z.fw.recordPayment(x.w.A.admin, 'orgA', { tool: 'issue_refund', args: x.args(2), at: x.w.clock.t - 1000, note: 'in the list of the provider', evidence: proof(x.w.clock.t) }); for (const g of still) { assert.equal(await z.go(1), 'PAYMENT_HISTORY_GAP'); z.fw.closeHistoryGap(x.w.A.admin, 'orgA', g.id, 'compared with the provider: one was missing', proof(x.w.clock.t)); } x.w.clock.t += 61_000;
  assert.deepEqual([await z.go(1), await z.go(2), await z.go(9)], ['REPEAT_OF_COMPLETED', 'REPEAT_OF_COMPLETED', 'EXECUTED']); z.fw.close();
});
function sql(f: string, q: string) { const d = new DatabaseSync(f); d.exec(q); d.close(); }
test('killed after the anchor was told and before the database had it: recovery counts the payment as unknown, never as not made', async () => {
  const x = ledger(); const bak = await snapshot(x.w); const g = x.w.backend.guard as any; const real = g.prepare.bind(g); let cut = false; g.prepare = () => { const mine = [...g.touched.keys()].some((k: string) => k.startsWith('operation')); real(); if (mine) { cut = true; throw new Error('power cut'); } }; assert.notEqual((await x.go(1).catch(() => ({ status: 'threw' }))).status, 'EXECUTED'); g.prepare = real; assert.ok(cut); x.w.fw.close(); assert.deepEqual(x.paid, []);
  restoreInPlace(bak, x.w.path); const y = x.again(true); assert.equal(y.states()[1], 'UNKNOWN'); assert.equal(await y.go(1), 'UNRESOLVED_EXECUTION'); y.fw.close();
});
test('restore: a payment with a tool the backup does not know could be any of that amount, until the tool is registered again', async () => {
  const x = ledger(), late = { ...TOOLS.find((t) => t.name === 'issue_refund')!, name: 'late_refund' }; const bak = await snapshot(x.w); x.w.fw.registerTool(x.w.A.admin, 'orgA', late); x.w.fw.executions.addOperation({ executionId: 'jti_late', orgId: 'orgA', tool: 'late_refund', opKey: 'k', occurrence: 1, attempt: 1, detailsHash: 'h', amount: 50, currency: 'EUR', args: x.args(1), agentId: 'a', sessionId: 's', origin: 'recorded', state: 'DONE', openedAt: 1, updatedAt: 1 }, []);
  x.w.fw.close(); restoreInPlace(bak, x.w.path); const y = x.again(true); assert.equal(y.lock!.operationsTakenOver, 1); assert.equal(await y.go(2), 'POSSIBLE_REPEAT'); assert.equal(x.paid.length, 0); y.fw.registerTool(x.w.A.admin, 'orgA', late); assert.equal(await y.go(2), 'EXECUTED', 'known again: it was customer 1'); assert.equal(await y.go(1), 'POSSIBLE_REPEAT'); y.fw.close();
});
test('the command line: backup, payment, restore, and the payment is still known', async () => {
  const x = ledger(); const dir = path.dirname(x.w.path), key = path.join(dir, 'k.txt'); fs.writeFileSync(key, SECRET, { mode: 0o600 }); x.w.fw.close(); const env = { PATH: process.env.PATH!, AIF_DB_PATH: x.w.path, AIF_ANCHOR_DIR: x.w.anchorDir, AIF_SIGNING_KEY_FILE: key };
  const cli = (...a: string[]) => { const r = spawnSync(process.execPath, ['--no-warnings', path.resolve(import.meta.dirname, '../../src/cli.ts'), ...a], { env, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout); }; const bak = path.join(dir, 'b.db'); cli('backup', '--to', bak);
  const y = x.again(false); assert.equal(await y.go(1), 'EXECUTED'); y.fw.close(); const said = cli('restore', '--from', bak); assert.equal(said.lockdown.operationsTakenOver, 1); assert.equal(said.lockdown.historyGaps, 0); assert.match(said.next, /history gap|gap/); const b = openAt(x.w.path, x.w.anchorDir); assert.deepEqual(b.db.all<any>('SELECT state FROM operations').map((o) => o.state), ['DONE']); b.close();
});

/* ---------------------------------------------------------------- the move from the previous version */
const FIX = path.resolve(import.meta.dirname, '../fixtures/schema11-db'), facts = JSON.parse(fs.readFileSync(path.join(FIX, 'fixture.json'), 'utf8'));
/** `before`: changes the database of the previous version, before this version opens it. */
function moved(before?: (d: DatabaseSync) => void, contract = true) {
  const p = tmpDb(), dir = anchorDirTmp(), name = `${facts.lineage}.anchor.db`; fs.copyFileSync(path.join(FIX, 'aif.db'), p); fs.chmodSync(p, 0o600); fs.copyFileSync(path.join(FIX, 'anchors', name), path.join(dir, name)); fs.chmodSync(path.join(dir, name), 0o600);
  if (before) { const d = new DatabaseSync(p); before(d); d.close(); } const clock = { t: facts.clock + 1000 };
  const backend = openSqliteBackend({ path: p, key: SECRET, anchorDir: dir }); const fw = new Firewall({ signingKey: SECRET, now: () => clock.t, backend }); fw.attestProviderClass('pay', 'P2', 'test');
  const known = new Map<string, unknown>(Object.entries(facts.known)), paid: any[] = []; fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any, c: any) => { if (!known.has(c.stableIdempotencyKey)) { known.set(c.stableIdempotencyKey, a); paid.push(a); } return { ok: true }; } } as any);
  const s = facts.agents.map((a: any) => fw.openSession({ orgId: 'orgA', agentId: a.id, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id); const declare = () => fw.registerTool('adminA', 'orgA', TOOLS.find((t) => t.name === 'issue_refund')!); if (contract) declare();
  const pay = (who: number, n: number, x: object = {}) => fw.submit({ apiKey: facts.agents[who].apiKey, sessionId: s[who], tool: 'issue_refund', args: { customer_id: n, amount: 50 }, requestId: `after-move-${who}-${n}`, idempotencyKey: `new${who}${n}`, ...x } as any);
  return { fw, paid, clock, declare, pay, first: (who: number, n: number, x?: object) => pay(who, n, x).then((r) => [r.status, codes(r)[0]].join(':')), state: () => Object.fromEntries(fw.listOperations('adminA', 'orgA', { limit: 100 }).map((o) => [o.args?.customer_id ?? '?', o.state])) };
}
const FULL = { 1: 'DONE', 2: 'UNKNOWN', 3: 'NOT_DONE', 4: undefined, 5: 'DONE' };
test('the move: without a contract the payment tool of the previous version pays nothing; with one, the old payments are recognized', async () => {
  const m = moved(undefined, false); for (const [n, why] of [[1, 'PAYMENT_IDENTITY_MISSING'], [2, 'UNRESOLVED_EXECUTION'], [8, 'PAYMENT_IDENTITY_MISSING']] as const) assert.equal(await m.first(0, n), `DENIED:${why}`); m.declare(); const x = { requestId: 'request-2nd' }; assert.equal(await m.first(1, 1, x), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED'); assert.equal(await m.first(1, 2), 'DENIED:UNRESOLVED_EXECUTION'); assert.equal(m.paid.length, 0); m.fw.close();
});
test('the move: what the previous version left behind keeps its meaning, for every agent', async () => {
  const m = moved(); assert.deepEqual(m.state(), Object.fromEntries(Object.entries(FULL).filter(([, v]) => v)));
  for (const who of [0, 1]) { assert.equal(await m.first(who, 1), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED', 'paid'); assert.equal(await m.first(who, 2), 'DENIED:UNRESOLVED_EXECUTION', 'still open'); assert.equal(await m.first(who, 5), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED'); }
  const h = await m.pay(1, 3); assert.equal(h.status, 'EXECUTED', 'settled as "not paid"'); assert.equal(m.paid.length, 0, 'the old provider key is used, and the provider recognizes it');
  assert.equal((await m.pay(0, 4)).status, 'EXECUTED', 'certainly refused before'); assert.equal((await m.pay(0, 6)).status, 'EXECUTED'); assert.equal(m.paid.length, 2);
  assert.match((await m.pay(0, 1, { requestId: 'order-0001' })).reasons.join(), /REQUEST_REPLAYED/, 'an old request id still gives the old answer'); assert.deepEqual(codes(await m.pay(0, 9, { requestId: 'order-0001' }))[0], 'REQUEST_CONFLICT');
  assert.equal((await m.pay(1, 8, { requestId: 'order-0001' })).status, 'EXECUTED', '... and no longer stops another agent'); assert.equal(m.fw.audit.verify('orgA').ok, true); m.fw.close();
});
test('the move: an outcome that was open is settled afterwards, and the new version carries on from there', async () => {
  const m = moved(); m.clock.t += LATER; const id = m.fw.executions.list('orgA').find((e) => e.state === 'UNKNOWN')!.id; m.fw.resolveExecution('adminA', 'orgA', id, 'FAILED', 'nothing in the dashboard', proof(m.clock.t)); assert.equal((await m.pay(1, 2)).status, 'EXECUTED'); assert.equal(m.paid.length, 0, 'recognized'); m.fw.close();
});
test('the move: executions the previous version had cleared away already come back from the audit', async () => {
  const m = moved((d) => { d.exec('PRAGMA foreign_keys=OFF; DELETE FROM execution_events; DELETE FROM executions'); }); assert.deepEqual(m.state(), Object.fromEntries(Object.entries(FULL).filter(([, v]) => v))); assert.equal(await m.first(1, 1), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED'); assert.equal(await m.first(1, 5), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED'); assert.equal(await m.first(1, 2), 'DENIED:UNRESOLVED_EXECUTION');
  const two = m.fw.listOperations('adminA', 'orgA', { state: 'UNKNOWN' })[0]; m.clock.t += LATER; m.fw.resolveExecution('adminA', 'orgA', two.executionId, 'SUCCEEDED', 'it is there', proof(m.clock.t)); assert.equal(await m.first(0, 2, { requestId: 'request-later' }), 'PENDING_APPROVAL:REPEAT_OF_COMPLETED'); assert.equal(m.paid.length, 0); m.fw.close();
});
test('the move: a payment whose details are not on record any more could be any of that amount: a person decides', async () => {
  const m = moved((d) => { d.exec("PRAGMA foreign_keys=OFF; DROP TRIGGER IF EXISTS audit_no_update; DROP TRIGGER IF EXISTS audit_no_delete; UPDATE audit SET data=json_remove(data,'$.args') WHERE type='decision'"); }); assert.equal(await m.first(0, 1), 'DENIED:UNRESOLVED_EXECUTION'); const h = await m.pay(0, 77); assert.equal(codes(h)[0], 'UNRESOLVED_EXECUTION', 'the unknown one of 50 could be this one'); assert.equal((await m.pay(0, 77, { args: { customer_id: 77, amount: 51 }, requestId: 'request-51', idempotencyKey: '51' })).status, 'EXECUTED'); m.fw.close();
});
test('the move of many old payments: the time grows with their number, not with its square', () => {
  const p = tmpDb(); fs.copyFileSync(path.join(FIX, 'aif.db'), p); const d = new DatabaseSync(p), n = 20_000; d.exec('BEGIN');
  d.exec(`CREATE TEMP TABLE one AS SELECT * FROM audit WHERE type IN ('decision','execution') AND seq IN (SELECT MIN(seq) FROM audit WHERE type='execution' UNION SELECT MIN(seq) FROM audit WHERE type='decision' AND json_extract(data,'$.status')='AUTHORIZED')`);
  const cols = (d.prepare('PRAGMA table_info(audit)').all() as any[]).map((c) => c.name as string), put = d.prepare(`INSERT INTO audit (${cols.join()}) VALUES (${cols.map(() => '?').join()})`), rows = d.prepare('SELECT * FROM one').all() as any[]; assert.equal(rows.length, 2); let seq = 1e6;
  for (let i = 0; i < n; i++) for (const r of rows) { const row = { ...r, seq: ++seq, hash: String(seq).padStart(64, '0'), correlation_id: `c${i}`, data: JSON.stringify({ ...JSON.parse(r.data), requestId: `many-${i}`, ...(r.type === 'execution' ? { executionId: `jti_${i}` } : {}) }) } as any; put.run(...cols.map((c) => row[c])); }
  d.exec('COMMIT'); const t = Date.now(); d.exec('BEGIN'); d.exec(MIGRATIONS.find((m) => m.id === 12)!.sql); d.exec('COMMIT'); const ms = Date.now() - t; assert.ok((d.prepare('SELECT COUNT(*) AS n FROM operations WHERE args IS NOT NULL').get() as any).n >= n); assert.ok(ms < 30_000, `${ms} ms; about 400 ms is usual, and over a minute when an index is not used`); d.close();
});
test('the move happens once, in one transaction: when it fails half way the database is as before, and the previous version still opens it', () => {
  const p = tmpDb(); fs.copyFileSync(path.join(FIX, 'aif.db'), p); const d = new DatabaseSync(p); d.exec('CREATE TABLE history_gaps (x)'); d.close(); assert.throws(() => openSqliteBackend({ path: p, key: SECRET, anchorDir: (() => { const a = anchorDirTmp(), n = `${facts.lineage}.anchor.db`; fs.copyFileSync(path.join(FIX, 'anchors', n), path.join(a, n)); fs.chmodSync(path.join(a, n), 0o600); return a; })() }), /history_gaps/);
  const e = new DatabaseSync(p); assert.equal(e.prepare('SELECT MAX(id) AS n FROM schema_migrations').get()!.n, 11); assert.equal(e.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE name='operations'").get()!.n, 0); assert.ok(MIGRATIONS.some((m) => m.id === 12 && /history_gaps/.test(m.sql))); e.close();
});
