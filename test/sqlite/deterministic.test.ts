/**
 * Batch 2.1 / D-4: deterministic regression tests for protections that were previously caught only by a unit test or by
 * timing-dependent race tests. Each test forces the dangerous interleaving explicitly (no timing, no randomness).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkApproval } from '../../src/approvals.ts';
import { Db, openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET } from '../helpers.ts';
import { approved, codes, fwOn, openAt, pay, rbWorld } from './rb.ts';

test('approval compare-and-set is the LAST line of defense: with a stale APPROVED read (every other guard passes) the second use is refused', async () => {
  const w = rbWorld({ limits: { dailySpend: 5000 } }); const s = w.session(); const apr = await approved(w, s.id);
  const other = fwOn(openAt(w.path, w.anchorDir), w);                                         // a second Firewall (think: another process) on the same database
  const stale = structuredClone(other.fw.approvals.get('orgA', apr)!); assert.equal(stale.status, 'APPROVED');
  const validate = other.fw.approvals.validate.bind(other.fw.approvals);
  (other.fw.approvals as any).validate = (org: string, id: string, b: any, now: number) =>          // it read the approval BEFORE the first use committed:
    (id === apr ? checkApproval({ root: SECRET }, structuredClone(stale), b, now) : validate(org, id, b, now));   // the same pure rules, applied to the stale record
  (other.fw.executions as any).operations = () => [];                                             // ...and, just as stale, has not seen that the operation was carried out
  assert.equal((await pay(w.fw, w, s.id, 750, 'k-first', apr)).status, 'EXECUTED');               // first use (approval now CONSUMED in the database)
  assert.equal(w.fw.executions.list('orgA').filter((e) => e.state === 'SUCCEEDED').length, 1);  // finished: no in-flight duplicate to hide behind
  const second = await pay(other.fw, w, s.id, 750, 'k-second', apr);                              // new idempotency key, same args, stale APPROVED view
  assert.ok(second.reasons.some((r) => /covers this exact operation/.test(r)), 'the stale view passed every check before the claim');
  assert.notEqual(second.status, 'EXECUTED'); assert.ok(codes(second).includes('APPROVAL_REUSED'), JSON.stringify(codes(second)));   // ...only the compare-and-set refused it
  assert.deepEqual([w.pay.calls.length, other.pay.calls.length], [1, 0]);
  assert.equal(w.fw.approvals.get('orgA', apr)!.status, 'CONSUMED'); other.fw.close(); w.fw.close();
});

test('audit append holds the write lock from read-last to insert: an append from another connection cannot interleave (no fork, no gap)', () => {
  const w = rbWorld(); w.fw.close();
  const a = openAt(w.path, w.anchorDir); const b = openSqliteBackend({ path: w.path, key: SECRET, anchorDir: w.anchorDir, busyTimeoutMs: 50 });
  const n0 = a.audit.query('orgA').length; let interleaved = false; let blocked = false; let armed = true;
  const get = a.db.get.bind(a.db);
  (a.db as any).get = (sql: string, ...p: any[]) => {
    const r = get(sql, ...p);
    if (armed && /FROM audit WHERE org_id=\? ORDER BY seq DESC LIMIT 1/.test(sql)) {           // a has just read the chain head...
      armed = false; try { b.audit.append('orgA', 'other', 'c-b', {}, 2); interleaved = true; } catch { blocked = true; }   // ...another writer tries to slip in
    }
    return r;
  };
  a.audit.append('orgA', 'mine', 'c-a', {}, 1);
  assert.deepEqual({ interleaved, blocked }, { interleaved: false, blocked: true });
  const q = a.audit.query('orgA'); assert.equal(q.length, n0 + 1); assert.deepEqual(q.map((e) => e.seq), q.map((_, i) => i));
  assert.equal(a.audit.verify('orgA').ok, true); a.close(); b.close();
});

test('every transaction takes the write lock UP FRONT (BEGIN IMMEDIATE): no other connection can commit between its first read and its writes', () => {
  const w = rbWorld(); w.fw.close();
  const a = openAt(w.path, w.anchorDir); const b = new Db({ path: w.path, busyTimeoutMs: 50 });
  let other: 'committed' | 'blocked' | undefined;
  a.db.tx(() => {
    a.db.get('SELECT suspended FROM orgs WHERE id=?', 'orgA');                                   // read...
    try { b.run("UPDATE orgs SET name='changed' WHERE id='orgA'"); other = 'committed'; } catch { other = 'blocked'; }   // ...another connection tries to commit...
    a.registry.setOrgSuspended('orgA', true);                                                    // ...then write based on what was read
  });
  assert.equal(other, 'blocked'); assert.equal(a.registry.orgs.get('orgA')!.name, 'Acme'); a.close(); b.close();
});

test('the unlocked freshness check is a consistent view: a commit by another connection BETWEEN its database read and its anchor read is not mistaken for a rollback', () => {
  const w = rbWorld(); w.fw.close();
  const a = openAt(w.path, w.anchorDir); const b = openAt(w.path, w.anchorDir);
  const get = a.db.get.bind(a.db); let armed = true; let interposed = false;
  (a.db as any).get = (sql: string, ...p: any[]) => {
    const r = get(sql, ...p);
    if (armed && sql.includes('FROM aif_lineage WHERE id = 1')) { armed = false; b.audit.append('orgA', 'interleaved', 'c-b', {}, 1); interposed = true; }   // commits + confirms
    return r;                                                                                    // ...a still holds the OLD generation
  };
  const rep = a.restoreState();
  assert.equal(interposed, true); assert.equal(rep.status, 'FRESH', JSON.stringify(rep)); assert.equal(rep.blocked, false);
  (a.db as any).get = get; a.close(); b.close();
});
