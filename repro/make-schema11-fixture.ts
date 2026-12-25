/**
 * Builds a REAL database of the version before operations (schema migrations 1-7, 9-11, with rollback anchor), using the code of that
 * version found in <coreDir> (commit 0fc3d90). It holds refunds of customer 1 to 5 in every state that matters for the move:
 *   1 paid   2 unknown   3 unknown, then settled by a person as "not paid" although it WAS paid   4 refused by the provider   5 paid, by the second agent
 * Used by test/sqlite/operations.test.ts.
 *   node --no-warnings repro/make-schema11-fixture.ts <coreDir> <new outDir>
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const core = path.resolve(process.argv[2]), out = path.resolve(process.argv[3]); if (fs.existsSync(out)) throw new Error('the output folder exists already');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-fixture-11-')), anchorDir = path.join(tmp, 'anchors'); fs.mkdirSync(anchorDir, { mode: 0o700 });
const sq = await import(path.join(core, 'src/sqlite/index.ts')); const { world, SECRET } = await import(path.join(core, 'test/helpers.ts')); const { AdapterRejected } = await import(path.join(core, 'src/index.ts'));
const dbPath = path.join(tmp, 'aif.db'); const w = world({ fw: { backend: sq.openSqliteBackend({ path: dbPath, key: SECRET, anchorDir }) } }); const db = w.fw.backend.db;
const migrations = db.all('SELECT id FROM schema_migrations ORDER BY id').map((r: any) => Number(r.id)); if (migrations.at(-1) !== 11) throw new Error('not the version before operations: ' + migrations);
const known: Record<string, number> = {};                                                                      // what the provider remembers: key -> customer
w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any, c: any) => {
  if (a.customer_id === 4) throw new AdapterRejected('card closed'); known[c.stableIdempotencyKey] = a.customer_id; if (a.customer_id === 2 || a.customer_id === 3) throw new Error('ECONNRESET'); return { refunded: a.amount }; } } as any);
const b = w.fw.registerAgent(w.A.admin, 'orgA', { name: 'second', grants: { issue_refund: { maxAmount: 1000 } } }); const contract = { objective: 'refunds', allowedKinds: ['financial'] };
const s = w.session().id, sb = w.fw.openSession({ orgId: 'orgA', agentId: b.agentId, userId: 'ownerA', instruction: 'refunds', intentContract: contract }).id;
const pay = (n: number, apiKey = w.apiKey, sessionId = s) => w.fw.submit({ apiKey, sessionId, tool: 'issue_refund', args: { customer_id: n, amount: 50 }, requestId: `order-000${n}`, idempotencyKey: `k${n}` });
for (const n of [1, 2, 3, 4]) await pay(n); await pay(5, b.apiKey, sb);
const three = w.fw.executions.list('orgA').filter((e: any) => e.state === 'UNKNOWN')[1]; w.fw.resolveExecution(w.A.admin, 'orgA', three.id, 'FAILED', 'nothing in the dashboard yet');
const lineage = sq.readLineage(db).lineage;
const facts = { createdBy: 'engine of commit 0fc3d90', key: SECRET, clock: w.clock.t, agents: [{ id: w.agentId, apiKey: w.apiKey }, { id: b.agentId, apiKey: b.apiKey }], migrations, lineage, generation: sq.readLineage(db).gen, known,
  executions: w.fw.executions.list('orgA').map((e: any) => ({ id: e.id, state: e.state })) };
const states = facts.executions.map((e: any) => e.state).join(); if (states !== 'SUCCEEDED,UNKNOWN,FAILED,FAILED,SUCCEEDED') throw new Error(states); w.fw.close();
fs.mkdirSync(path.join(out, 'anchors'), { recursive: true });
for (const x of ['-wal', '-shm']) if (fs.existsSync(dbPath + x) && fs.statSync(dbPath + x).size > 0) throw new Error('database not checkpointed');
fs.copyFileSync(dbPath, path.join(out, 'aif.db')); fs.copyFileSync(path.join(anchorDir, `${lineage}.anchor.db`), path.join(out, 'anchors', `${lineage}.anchor.db`));
fs.writeFileSync(path.join(out, 'fixture.json'), JSON.stringify(facts, null, 1)); console.log(states, migrations.join());
