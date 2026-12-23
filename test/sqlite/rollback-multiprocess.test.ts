/** Batch 2.1 / D-1 with REAL OS processes (child processes on shared files, released by a barrier). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Db, readLineage, verifyDatabase } from '../../src/sqlite/index.ts';
import { DatabaseSync } from 'node:sqlite';
import { SECRET } from '../helpers.ts';
import { anchorFiles, approved, copyTo, fwOn, openAt, rbRace, rbWorld, rbWorker, restoreInPlace, snapshot, workerBase } from './rb.ts';

const N = 6;

test(`${N} processes started on a RESTORED database are all refused at open; none pays; restarting them changes nothing`, async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const bak = await snapshot(w); assert.equal((await w.refund(s.id, 750, 'k-use', { approvalId: apr })).status, 'EXECUTED'); w.fw.close();
  restoreInPlace(bak, w.path);
  for (let round = 0; round < 2; round++) {
    const rs = await rbRace(Array.from({ length: N }, (_, i) => ({ ...workerBase(w, s.id), path: w.path, scenario: 'pay', approvalId: apr, idemKey: `k-${round}-${i}` })));
    assert.ok(rs.every((r) => r.opened === false && r.code === 'RESTORE_RECOVERY_REQUIRED'), JSON.stringify(rs));
    assert.equal(rs.reduce((n, r) => n + (r.payCalls ?? 0), 0), 0);
  }
});

test('while recovery has not completed no process can pay (even in recovery mode); after ONE process completes it, new processes open and the kill switch still holds', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const bak = await snapshot(w); await w.refund(s.id, 750, 'k-use', { approvalId: apr }); w.fw.close(); restoreInPlace(bak, w.path);
  const pre = await rbRace(Array.from({ length: N }, (_, i) => ({ ...workerBase(w, s.id), path: w.path, scenario: 'pay', recovery: true, approvalId: apr, idemKey: `k-pre-${i}` })));
  assert.ok(pre.every((r) => r.opened && r.status === 'FAILED_CLOSED' && r.code === 'RESTORE_RECOVERY_REQUIRED' && r.payCalls === 0), JSON.stringify(pre));
  const lock = await rbRace([{ ...workerBase(w, s.id), path: w.path, scenario: 'lockdown', recovery: true }]);
  assert.equal(lock[0].ok, true, JSON.stringify(lock)); assert.equal(lock[0].freshness, 'FRESH');
  const post = await rbRace(Array.from({ length: N }, (_, i) => ({ ...workerBase(w, s.id), path: w.path, scenario: 'pay', approvalId: apr, idemKey: `k-post-${i}` })));
  // Session 3 (DEC-S3-12): the lockdown also invalidates every agent key; the pre-restore key is refused, an administrator re-issues one
  assert.ok(post.every((r) => r.opened && r.code === 'UNAUTHENTICATED' && r.payCalls === 0), JSON.stringify(post));
  w.clock.t = Date.now(); const adm = fwOn(openAt(w.path, w.anchorDir), w); const key2 = adm.fw.rotateAgentKey(w.A.admin, 'orgA', w.agentId); adm.fw.close();
  const post2 = await rbRace(Array.from({ length: N }, (_, i) => ({ ...workerBase(w, s.id), apiKey: key2, path: w.path, scenario: 'pay', approvalId: apr, idemKey: `k-post2-${i}` })));
  assert.ok(post2.every((r) => r.opened && r.code === 'ORG_SUSPENDED' && r.payCalls === 0), JSON.stringify(post2));   // opens normally, but the lockdown kill switch holds
});

test('a long-running process on the ORIGINAL database is refused on its next request once a restored copy has been recovered by another process', async () => {
  const w = rbWorld(); const s = w.session(); const bak = await snapshot(w); await w.refund(s.id, 10, 'k1'); w.fw.close();
  const go2 = path.join(os.tmpdir(), 'aif-go2-' + Math.random().toString(36).slice(2));
  const holder = rbWorker({ ...workerBase(w, s.id), path: w.path, scenario: 'hold-then-pay', args: { customer_id: 7, amount: 5 }, go2File: go2 });
  await holder.waitLine('READY');                                                          // the original is open and CURRENT in that process
  const restored = copyTo(bak, w.path + '.restored');
  const lock = await rbRace([{ ...workerBase(w, s.id), path: restored, scenario: 'lockdown', recovery: true }]); assert.equal(lock[0].ok, true);
  fs.writeFileSync(go2, 'go');
  const r = await holder.result();
  assert.deepEqual([r.opened, r.status, r.code, r.payCalls], [true, 'FAILED_CLOSED', 'RESTORE_RECOVERY_REQUIRED', 0], JSON.stringify(r));
  assert.equal(r.freshness, 'ROLLBACK'); fs.rmSync(go2, { force: true });
});

test('8 processes x 30 concurrent writes on one CURRENT database: no write is refused, the anchor ends exactly at the database generation, verify is FRESH', async () => {
  const w = rbWorld(); const s = w.session(); w.fw.close();
  const g0 = readLineage(new Db({ path: w.path, readOnly: true }))!.gen;
  const rs = await rbRace(Array.from({ length: 8 }, () => ({ ...workerBase(w, s.id), path: w.path, scenario: 'writes', n: 30 })));
  assert.ok(rs.every((r) => r.opened && r.ok === 30 && r.failed === 0), JSON.stringify(rs));
  const lin = readLineage(new Db({ path: w.path, readOnly: true }))!;
  assert.ok(lin.gen >= g0 + 240, `every write advanced the generation (${g0} -> ${lin.gen})`);
  const a = new DatabaseSync(path.join(w.anchorDir, anchorFiles(w.anchorDir)[0]), { readOnly: true }); const row: any = a.prepare('SELECT * FROM anchor').get(); a.close();
  assert.equal(Number(row.gen), lin.gen); assert.equal(row.tx, lin.tx); assert.equal(row.pending_tx, null);
  const v = verifyDatabase(w.path, SECRET, { anchorDir: w.anchorDir }); assert.equal(v.ok, true); assert.equal(v.freshness.status, 'FRESH');
});

test('two CURRENT copies attacked by 8 processes at once (4 per copy) with the SAME approval: at most one payment, the losing copy is refused', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 }, fw: { now: () => Date.now() } }); const s = w.session(); const apr = await approved(w, s.id);   // real clock: the workers use it
  const copy = await snapshot(w); w.fw.close();                                            // identical state: both are "current"
  const rs = await rbRace(Array.from({ length: 8 }, (_, i) => ({ ...workerBase(w, s.id), path: i % 2 ? copy : w.path, scenario: 'pay', approvalId: apr, idemKey: `k-${i}` })));
  const paid = rs.reduce((n, r) => n + (r.payCalls ?? 0), 0);
  assert.equal(paid, 1, JSON.stringify(rs));
  const byCopy = [0, 1].map((k) => rs.filter((_, i) => i % 2 === k));                     // 0 = original file, 1 = the copy
  const winner = byCopy.findIndex((g) => g.some((r) => r.payCalls > 0)); assert.ok(winner >= 0);
  assert.ok(byCopy[1 - winner].every((r) => r.payCalls === 0 && (r.opened === false || r.code === 'RESTORE_RECOVERY_REQUIRED' || r.code === 'FAIL_CLOSED')), 'every process on the losing copy is refused as not-current: ' + JSON.stringify(rs));
  assert.ok(byCopy[winner].filter((r) => r.payCalls === 0).every((r) => r.status !== 'EXECUTED'), JSON.stringify(rs));
  const st = [w.path, copy].map((f) => verifyDatabase(f, SECRET, { anchorDir: w.anchorDir, allowStale: true }).freshness.status).sort();
  assert.ok(st.filter((x) => x === 'FRESH').length <= 1, `at most one copy can be current afterwards: ${st}`);
});
