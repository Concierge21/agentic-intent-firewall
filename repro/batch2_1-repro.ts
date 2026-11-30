/**
 * Batch 2.1 reproductions (D-1 rollback/restore, D-3 key rule). Run against ANY core directory:
 *   node --no-warnings repro/batch2_1-repro.ts <coreDir> [anchorDir]
 * Prints one line per scenario: VULNERABLE (the defect reproduces) or OK (refused / consistent).
 * It never touches anything outside a fresh temporary directory.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const dir = path.resolve(process.argv[2] ?? '.');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-b21-repro-'));
process.env.AIF_ANCHOR_DIR = process.argv[3] ?? path.join(tmp, 'anchors');            // ignored by code that has no anchor
const { Firewall, SimulatedAdapter } = await import(path.join(dir, 'src/index.ts'));
const sq = await import(path.join(dir, 'src/sqlite/index.ts'));
const { world } = await import(path.join(dir, 'test/helpers.ts'));
const KEY = 'repro-signing-key-' + 'Zq7'.repeat(10);
const rows: string[] = []; let vulnerable = 0;
const row = (id: string, bad: boolean, what: string, detail: unknown) => { if (bad) vulnerable++; rows.push(`${id}  ${bad ? 'VULNERABLE' : 'OK        '}  ${what}  ${JSON.stringify(detail)}`); };

// live database: approval APPROVED -> backup -> approval USED in production
const live = path.join(tmp, 'live.db');
const w = world({ limits: { dailySpend: 5000 }, fw: { backend: sq.openSqliteBackend({ path: live, key: KEY }), signingKey: KEY, now: Date.now } });
const s = w.session();
const p = await w.refund(s.id, 750, 'k-approved');
w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId, 'APPROVED', 'ok');
const bak = path.join(tmp, 'backup.db');
await sq.backupDatabase(w.fw.backend.db, bak);
const used = await w.refund(s.id, 750, 'k-approved', { approvalId: p.approvalId });
if (used.status !== 'EXECUTED') throw new Error('setup: approval was not used: ' + used.status);
const st = { apiKey: w.apiKey, sessionId: s.id, approvalId: p.approvalId };
w.fw.close();

// Attempt to pay with the already-used approval on a given database file; returns what happened.
async function attempt(file: string): Promise<{ opened: boolean; status?: string; payCalls: number; error?: string }> {
  let backend;
  try { backend = sq.openSqliteBackend({ path: file, key: KEY }); } catch (e: any) { return { opened: false, payCalls: 0, error: String(e.code ?? e.message).slice(0, 60) }; }
  const pay = new SimulatedAdapter('pay', { issue_refund: (a: any) => ({ refunded: a.amount }) });
  let fw;
  try { fw = new Firewall({ signingKey: KEY, backend }); } catch (e: any) { backend.close(); return { opened: true, payCalls: 0, error: 'firewall: ' + String(e.code ?? e.message).slice(0, 60) }; }
  fw.registerAdapter(pay);
  const r = await fw.submit({ apiKey: st.apiKey, sessionId: st.sessionId, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'k-replay-' + Math.random(), approvalId: st.approvalId });
  fw.close(); return { opened: true, status: r.status, payCalls: pay.calls.length };
}
const restoreTo = (file: string) => { for (const x of ['', '-wal', '-shm']) fs.rmSync(file + x, { force: true }); fs.copyFileSync(bak, file); fs.chmodSync(file, 0o600); return file; };

// R1 restore IN PLACE (replace the live file, as the old procedure said)
const r1 = await attempt(restoreTo(live));
row('R1', r1.payCalls > 0, 'old backup restored over the live path: the already-used approval pays again', r1);
// R2 restart: a later process on the same restored file
restoreTo(live); try { sq.openSqliteBackend({ path: live, key: KEY }).close(); } catch { /* refused at open */ }   // a first process starts and stops (restart)
const r2 = await attempt(live);
row('R2', r2.payCalls > 0, 'fresh in-place restore, then a RESTART, then the used approval pays again', r2);
// R3 restore to a NEW path
const r3 = await attempt(restoreTo(path.join(tmp, 'elsewhere.db')));
row('R3', r3.payCalls > 0, 'old backup restored to a NEW path: the already-used approval pays again', r3);
// R4 another OS process on a restored copy
const childSrc = `const sq = await import(${JSON.stringify(path.join(dir, 'src/sqlite/index.ts'))}); const ix = await import(${JSON.stringify(path.join(dir, 'src/index.ts'))});
let out; try { const b = sq.openSqliteBackend({ path: ${JSON.stringify(restoreTo(path.join(tmp, 'child.db')))}, key: ${JSON.stringify(KEY)} }); const fw = new ix.Firewall({ signingKey: ${JSON.stringify(KEY)}, backend: b });
 const pay = new ix.SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) }); fw.registerAdapter(pay);
 const r = await fw.submit({ apiKey: ${JSON.stringify(st.apiKey)}, sessionId: ${JSON.stringify(st.sessionId)}, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, idempotencyKey: 'k-child', approvalId: ${JSON.stringify(st.approvalId)} });
 out = { opened: true, status: r.status, payCalls: pay.calls.length }; fw.close(); } catch (e) { out = { opened: false, payCalls: 0, error: String(e.code ?? e.message).slice(0, 60) }; }
console.log(JSON.stringify(out));`;
const r4 = JSON.parse(execFileSync(process.execPath, ['--no-warnings', '--input-type=module', '-e', childSrc], { encoding: 'utf8', env: process.env }).trim().split('\n').pop()!);
row('R4', r4.payCalls > 0, 'a SEPARATE OS process on a restored copy pays again', r4);
// R5 verification of the restored (older) database
const v = sq.verifyDatabase(path.join(tmp, 'elsewhere.db'), KEY);
row('R5', v.ok === true, 'verifyDatabase() reports the rolled-back database as ok', { ok: v.ok, freshness: v.freshness?.status });
// R6 D-3: the same 16-character key accepted by the library but rejected by the CLI rule
const k16 = 'Zq7#Lm2$Pw9!Tx4%';
let lib = true; try { new Firewall({ signingKey: k16 }); } catch { lib = false; }
let cli = true; try { (await import(path.join(dir, 'src/config.ts'))).loadSigningKey({ AIF_SIGNING_KEY: k16 }); } catch { cli = false; }
row('R6', lib !== cli, 'one 16-character key: library and CLI disagree', { libraryAccepts: lib, cliAccepts: cli });

console.log(`core: ${dir}\n` + rows.join('\n') + `\nSUMMARY: ${vulnerable} of ${rows.length} reproductions show the defect`);
fs.rmSync(tmp, { recursive: true, force: true });
