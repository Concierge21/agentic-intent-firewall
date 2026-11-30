/**
 * Builds a REAL Batch 2.1 database (schema migrations 1-3, rollback anchor) with security and financial state, using the
 * Batch 2.1 code found in <coreDir>. Used to test the migration-4 upgrade against data the previous release actually wrote.
 *   node --no-warnings repro/make-batch2.1-fixture.ts <batch2.1 coreDir> <outDir>
 * Output: <outDir>/aif.db, <outDir>/anchors/<lineage>.anchor.db, <outDir>/fixture.json
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const core = path.resolve(process.argv[2]); const out = path.resolve(process.argv[3]);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-fixture-')); const anchorDir = path.join(tmp, 'anchors'); fs.mkdirSync(anchorDir, { mode: 0o700 });
const sq = await import(path.join(core, 'src/sqlite/index.ts')); const { world, SECRET } = await import(path.join(core, 'test/helpers.ts'));
const dbPath = path.join(tmp, 'aif.db');
const w = world({ limits: { dailySpend: 5000 }, fw: { backend: sq.openSqliteBackend({ path: dbPath, key: SECRET, anchorDir }), adapterTimeoutMs: 50 } });
const migrations = w.fw.backend.db.all('SELECT id FROM schema_migrations ORDER BY id').map((r: any) => Number(r.id));
if (JSON.stringify(migrations) !== '[1,2,3]') throw new Error('not a Batch 2.1 core: migrations ' + JSON.stringify(migrations));
const s = w.session(); const s2 = w.session();
// a consumed approval (a 750 refund approved and paid)
const p = await w.refund(s.id, 750, 'k-750'); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId, 'APPROVED', 'ok');
const used = await w.refund(s.id, 750, 'k-750-paid', { approvalId: p.approvalId }); if (used.status !== 'EXECUTED') throw new Error('setup 750');
// a pending approval
const pending = await w.refund(s.id, 800, 'k-800');
// a plain executed payment (idempotency key + spend)
const paid = await w.refund(s.id, 20, 'k-20'); if (paid.status !== 'EXECUTED') throw new Error('setup 20');
// an UNKNOWN payment (adapter never answers -> timeout)
const realPay = w.pay; w.fw.registerAdapter({ name: 'pay', mode: 'live', validateResult: () => true, execute: () => new Promise(() => {}) } as any);
const unk = await w.refund(s.id, 30, 'k-unknown'); if (unk.executionState !== 'UNKNOWN') throw new Error('setup unknown: ' + JSON.stringify(unk));
w.fw.registerAdapter(realPay);
// a tainted session, a second policy version
await w.call(s2.id, 'read_email', { id: 1 });
w.fw.publishPolicy(w.A.admin, 'orgA', (await import(path.join(core, 'src/index.ts'))).defaultRules(), 'second version');
const lineage = sq.readLineage(w.fw.backend.db).lineage;
const facts = {
  createdBy: 'Batch 2.1 code: ' + core, key: SECRET, clock: w.clock.t, apiKey: w.apiKey, agentId: w.agentId, sessionId: s.id, taintedSessionId: s2.id,
  consumedApprovalId: p.approvalId, pendingApprovalId: pending.approvalId, spentToday: w.fw.containment.spentToday(w.agentId, w.clock.t),
  executions: w.fw.executions.list('orgA').map((e: any) => ({ state: e.state, idemKey: e.idemKey, amount: e.amount })), lineage, migrations,
};
w.fw.close();
fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(path.join(out, 'anchors'), { recursive: true });
for (const sfx of ['-wal', '-shm']) if (fs.existsSync(dbPath + sfx) && fs.statSync(dbPath + sfx).size > 0) throw new Error('database not checkpointed');
fs.copyFileSync(dbPath, path.join(out, 'aif.db'));
fs.copyFileSync(path.join(anchorDir, `${lineage}.anchor.db`), path.join(out, 'anchors', `${lineage}.anchor.db`));
fs.writeFileSync(path.join(out, 'fixture.json'), JSON.stringify(facts, null, 1));
console.log(JSON.stringify({ out, lineage, migrations, executions: facts.executions, spentToday: facts.spentToday }));
fs.rmSync(tmp, { recursive: true, force: true });
