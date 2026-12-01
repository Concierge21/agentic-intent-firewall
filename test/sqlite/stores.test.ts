import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ExecutionLedger, TRANSITIONS } from '../../src/index.ts';
import { Db, openSqliteBackend } from '../../src/sqlite/index.ts';
import type { SqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world } from '../helpers.ts';

const DAY = 86_400_000;
const mulberry32 = (seed: number) => () => { let t = (seed += 0x6d2b79f5); t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
/** the standard world, but backed by SQLite (the helper is used unmodified: `fw` options are passed through) */
const sw = (extra: Record<string, unknown> = {}) => {
  const backend = openSqliteBackend({ path: ':memory:', key: SECRET });
  return Object.assign(world({ ...extra, fw: { ...(extra.fw as object), backend } } as any), { backend });
};
const throws = (f: () => unknown): string => { try { f(); return 'no error'; } catch (e: any) { return String(e.message); } };

/* ============ ledger on SQLite: same contract as the in-memory ledger ============ */
test('sqlite ledger: begin() is a one-shot compare-and-set that also enforces expiry', () => {
  const w = sw(); const s = w.session(); const L = w.fw.executions;
  const rec = (id: string, over: Record<string, unknown> = {}) => ({ id, orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 't', argsHash: 'h', sideEffecting: true, correlationId: 'c', authorizedAt: 0, expiresAt: 1000, ...over });
  L.open(rec('x'));
  assert.deepEqual([L.begin('x', 10), L.begin('x', 11), L.begin('nope', 10)], ['ok', 'replayed', 'unknown_token']);
  L.open(rec('y', { expiresAt: 100 })); assert.equal(L.begin('y', 100), 'expired'); assert.equal(L.get('y')!.state, 'PENDING');
  assert.match(throws(() => L.open(rec('x'))), /UNIQUE|constraint/i);                                    // the PRIMARY KEY makes a duplicate id impossible
  assert.match(throws(() => L.open(rec('bad-agent', { agentId: 'agt_nope' }))), /FOREIGN KEY/);          // tenant/agent integrity in the schema
});
test('sqlite ledger: only legal transitions; terminal states are final; stale expectations fail; history is append-only', () => {
  const w = sw(); const s = w.session(); const L = w.fw.executions;
  L.open({ id: 'x', orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 't', argsHash: 'h', sideEffecting: true, correlationId: 'c', authorizedAt: 0, expiresAt: 1000 }); L.begin('x', 1);
  assert.equal(L.transition('x', 'SUCCEEDED', ['PENDING'], 2), false);
  assert.throws(() => L.transition('x', 'PENDING', ['EXECUTING'], 2), /illegal/);
  assert.equal(L.transition('x', 'UNKNOWN', ['EXECUTING'], 2, 'timeout'), true);
  assert.equal(L.transition('x', 'SUCCEEDED', ['UNKNOWN'], 3), true);
  for (const to of ['PENDING', 'EXECUTING', 'FAILED', 'UNKNOWN', 'SUCCEEDED'] as const) assert.throws(() => L.transition('x', to, ['SUCCEEDED'], 4), /illegal/);
  assert.equal(L.transition('x', 'FAILED', ['UNKNOWN'], 4), false);
  assert.deepEqual(L.get('x')!.history.map((h) => h.state), ['PENDING', 'EXECUTING', 'UNKNOWN', 'SUCCEEDED']);
  assert.equal(L.get('x')!.history[2].detail, 'timeout');
  assert.match(throws(() => w.backend.db.run("UPDATE execution_events SET state='PENDING'")), /append-only/);
  assert.match(throws(() => w.backend.db.run("UPDATE executions SET state='BOGUS' WHERE id='x'")), /CHECK/);                // states are constrained by the database too
});
test('sqlite ledger: blocking(), expiry, recovery and pruning', () => {
  const w = sw(); const s = w.session(); const L = w.fw.executions;
  const rec = (id: string, over: Record<string, unknown> = {}) => ({ id, orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 't', argsHash: 'h', sideEffecting: true, correlationId: 'c', authorizedAt: 0, expiresAt: 1000, ...over });
  L.open(rec('a')); L.open(rec('r', { sideEffecting: false, argsHash: 'hr' }));
  assert.equal(L.blocking('orgA', w.agentId, 't', 'h')?.id, 'a'); assert.equal(L.blocking('orgA', w.agentId, 't', 'hr'), undefined);   // reads never block
  assert.equal(L.blocking('orgB', w.agentId, 't', 'h'), undefined);                                                                     // tenant scoped
  assert.equal(L.hasExpiredPending(999), false); assert.equal(L.hasExpiredPending(1000), true);
  assert.equal(L.expirePending(999).length, 0); assert.equal(L.expirePending(1000).length, 2); assert.equal(L.get('a')!.state, 'FAILED'); assert.equal(L.blocking('orgA', w.agentId, 't', 'h'), undefined);
  L.open(rec('e', { argsHash: 'h2' })); L.begin('e', 5); assert.equal(L.recoverStale(5, 6).length, 0); assert.equal(L.recoverStale(6, 7)[0].id, 'e'); assert.equal(L.get('e')!.state, 'UNKNOWN');
  assert.equal(L.blocking('orgA', w.agentId, 't', 'h2')?.state, 'UNKNOWN');
  assert.equal(L.prune(10_000_000, 1000), 2); assert.ok(L.has('e') && !L.has('a'));                                                   // finished only; UNKNOWN is kept
  assert.equal(w.backend.db.get<any>('SELECT COUNT(*) AS n FROM execution_events WHERE exec_id IN (?,?)', 'a', 'r')!.n, 0);          // events removed with their record
});

/* ============ differential test: the two ledgers must behave identically ============ */
for (const seed of [11, 202, 3003]) {
  test(`differential (seed ${seed}): in-memory and SQLite ledgers agree on 400 random operations`, () => {
    const w = sw(); const s = w.session(); const sql = w.fw.executions; const mem = new ExecutionLedger(); const rand = mulberry32(seed);
    const STATES = Object.keys(TRANSITIONS) as Array<keyof typeof TRANSITIONS>; const ids: string[] = []; let now = 0, n = 0;
    const pick = <T>(a: T[]) => a[Math.floor(rand() * a.length)];
    const both = <T>(f: (l: ExecutionLedger | typeof sql) => T): [string, string] => [mem, sql].map((l) => { try { return JSON.stringify(f(l)); } catch (e: any) { return 'ERR ' + String(e.message).replace(/execution transition.*/, 'illegal'); } }) as [string, string];
    for (let step = 0; step < 400; step++) {
      const r = rand(); let cmp: [string, string];
      if (r < 0.25) { const id = 'x' + n++; const rec = { id, orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: pick(['t1', 't2']), argsHash: 'h' + Math.floor(rand() * 3), sideEffecting: rand() < 0.8, correlationId: 'c', authorizedAt: now, expiresAt: now + 1000, amount: rand() < 0.5 ? 10 : undefined }; ids.push(id); cmp = both((l) => l.open(rec)); }
      else if (r < 0.5 && ids.length) { const id = pick(ids); cmp = both((l) => l.begin(id, now)); }
      else if (r < 0.7 && ids.length) { const id = pick(ids), to = pick(STATES), from = STATES.filter(() => rand() < 0.5); cmp = both((l) => l.transition(id, to, from, now, 'd')); }
      else if (r < 0.8) { const t = pick(['t1', 't2']), h = 'h' + Math.floor(rand() * 3); cmp = both((l) => { const b = l.blocking('orgA', w.agentId, t, h); return b && [b.id, b.state]; }); }
      else if (r < 0.88) cmp = both((l) => l.expirePending(now).map((x) => x.id).sort());
      else if (r < 0.93) cmp = both((l) => l.recoverStale(now - 50, now).map((x) => x.id).sort());
      else if (r < 0.96) cmp = both((l) => l.prune(now, 300));
      else { now += Math.floor(rand() * 400); continue; }
      assert.equal(cmp[0], cmp[1], `step ${step} (r=${r.toFixed(3)}, now=${now}): memory=${cmp[0]} sqlite=${cmp[1]}`);
    }
    for (const id of ids) assert.equal(JSON.stringify(mem.get(id)?.state), JSON.stringify(sql.get(id)?.state), `final state of ${id}`);
    assert.deepEqual(mem.list('orgA').map((x) => x.id).sort(), sql.list('orgA').map((x) => x.id).sort());
    assert.equal(mem.hasExpiredPending(now), sql.hasExpiredPending(now));
  });
}

/* ============ spend reservations + idempotency keys ============ */
test('sqlite spend: conditional reservation is atomic, exact (micro-units), per day, and release never goes below zero', () => {
  const b = openSqliteBackend({ path: ':memory:', key: SECRET }); const S = b.spend; const t = 1_760_000_000_000;
  assert.deepEqual([S.reserve('a', 60, t, 100), S.reserve('a', 60, t, 100), S.reserve('a', 40, t, 100), S.reserve('a', 0.000001, t, 100)], [true, false, true, false]);
  assert.equal(S.spentToday('a', t), 100);                                                               // the refused reservations changed nothing
  assert.equal(S.reserve('a', 10, t + DAY, 100), true); assert.equal(S.spentToday('a', t + DAY), 10); assert.equal(S.spentToday('a', t), 100);   // days are independent
  S.release('a', 1000, t); assert.equal(S.spentToday('a', t), 0);                                        // floors at zero
  for (let i = 0; i < 3; i++) S.reserve('f', 0.1, t); assert.equal(S.spentToday('f', t), 0.3);          // float arithmetic would give 0.30000000000000004
  for (let i = 0; i < 3; i++) S.release('f', 0.1, t); assert.equal(S.spentToday('f', t), 0);             // and would drift after releases
  assert.equal(S.reserve('u', 1e9, t), true); assert.equal(S.reserve('u', 5, t, 1e9), false);            // unlimited reservations, then a limit that is already exhausted
  assert.match(throws(() => b.db.run("UPDATE spend SET micro = -1 WHERE agent_id='a'")), /CHECK/);       // the table itself forbids negative balances
  b.close();
});
test('sqlite idempotency: a key can be recorded ONCE (PRIMARY KEY), per org and agent', () => {
  const b = openSqliteBackend({ path: ':memory:', key: SECRET }); const S = b.spend;
  assert.equal(S.idemLookup('o', 'a', 'k'), undefined); S.idemRecord('o', 'a', 'k', 'h1');
  assert.equal(S.idemLookup('o', 'a', 'k'), 'h1');
  assert.match(throws(() => S.idemRecord('o', 'a', 'k', 'h2')), /UNIQUE|constraint/i); assert.equal(S.idemLookup('o', 'a', 'k'), 'h1');   // the second write cannot overwrite the first
  S.idemRecord('o', 'a2', 'k', 'h3'); S.idemRecord('o2', 'a', 'k', 'h4');                                  // other agent / other org: independent namespaces
  assert.deepEqual([S.idemLookup('o', 'a2', 'k'), S.idemLookup('o2', 'a', 'k')], ['h3', 'h4']); b.close();
});

/* ============ approvals ============ */
test('sqlite approvals: de-duplication is enforced by a unique index; consume() is a compare-and-set scoped to the org', () => {
  const w = sw(); const s = w.session(); const A = w.backend.approvals; const approver = { id: 'approverA', orgId: 'orgA', role: 'APPROVER' as const };
  const b = { orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 750 }, policyVersion: 1, requestedBy: 'ownerA', summary: { risk: 'HIGH', reasons: [] as string[] } };
  const a1 = A.create(b, 1000, 60_000), a2 = A.create(b, 1001, 60_000); assert.equal(a1.id, a2.id);       // same exact request, still pending => same approval
  assert.match(throws(() => w.backend.db.run(`INSERT INTO approvals (id,org_id,agent_id,session_id,requested_by,tool,args,policy_version,dedupe_key,binding_hash,status,created_at,expires_at,summary) SELECT 'dup',org_id,agent_id,session_id,requested_by,tool,args,policy_version,dedupe_key,binding_hash,'PENDING',created_at,expires_at,summary FROM approvals WHERE id=?`, a1.id)), /UNIQUE/);
  assert.equal(A.consume(a1.id, 'orgA'), false);                                                          // PENDING is not consumable
  A.decide(a1.id, approver, 'APPROVED', 'ok', 1100);
  assert.equal(A.consume(a1.id, 'orgB'), false);                                                          // wrong org: cannot consume
  assert.deepEqual([A.consume(a1.id, 'orgA'), A.consume(a1.id, 'orgA'), A.consume(a1.id)], [true, false, false]);
  const a3 = A.create(b, 2000, 60_000); assert.notEqual(a3.id, a1.id);                                    // the first is CONSUMED, so a fresh request gets a fresh approval
  assert.equal(A.get('orgB', a3.id), undefined);                                                          // tenant isolation on reads
  A.decide(a3.id, approver, 'APPROVED', 'ok', 2100);
  assert.equal(A.revoke('orgA', a3.id), true); assert.equal(A.consume(a3.id, 'orgA'), false);             // revoked wins
  assert.equal(A.create(b, 5_000_000, 60_000).status, 'PENDING');                                         // an expired pending one is replaced, not reused
});
test('sqlite approvals: arguments survive the database round-trip bit-for-bit, so the cryptographic binding still validates', () => {
  const w = sw(); const s = w.session(); const A = w.backend.approvals; const approver = { id: 'approverA', orgId: 'orgA', role: 'APPROVER' as const };
  const args = { customer_id: 7, amount: 0.1 + 0.2, note: 'caf\u00e9 \u{1F600} "quoted" \\ back\nslash', nested: { z: [1, { b: 2, a: [] }], a: null, big: 2 ** 53 - 1, neg: -0, e: 1e21 } };
  const a = A.create({ orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 'issue_refund', args, policyVersion: 3, requestedBy: 'ownerA', summary: { risk: 'HIGH', reasons: ['x'] } }, 1000, 60_000);
  A.decide(a.id, approver, 'APPROVED', 'ok', 1100);
  const cur = { orgId: 'orgA', agentId: w.agentId, sessionId: s.id, tool: 'issue_refund', args: JSON.parse(JSON.stringify(args)), policyVersion: 3 };
  assert.equal(A.validate('orgA', a.id, cur, 1200).ok, true);
  assert.equal(A.validate('orgA', a.id, { ...cur, args: { ...args, amount: 0.3 } }, 1200).ok, false);     // 0.1+0.2 != 0.3: any change in any parameter invalidates it
  assert.equal(A.validate('orgA', a.id, { ...cur, policyVersion: 4 }, 1200).ok, false);
  const bad = A.validate('orgA', a.id, cur, 70_000); assert.equal(bad.ok === false && bad.code, 'APPROVAL_EXPIRED');
  assert.equal(A.get('orgA', a.id)!.status, 'EXPIRED');                                                    // expiry is persisted
});

/* ============ tenant isolation + constraints in the schema ============ */
test('sqlite schema: tenant isolation, roles, statuses and states are enforced by foreign keys and CHECK constraints', () => {
  const w = sw(); const s = w.session(); const db = w.backend.db;
  assert.match(throws(() => db.run("INSERT INTO sessions (id,org_id,agent_id,user_id,instruction,taint_sources,created_at,expires_at) VALUES ('x','orgB',?,'u','i','[]',0,1)", w.agentId)), /FOREIGN KEY/);        // orgB session for orgA's agent
  assert.match(throws(() => db.run(`INSERT INTO executions (id,org_id,agent_id,session_id,tool,args_hash,side_effecting,correlation_id,state,authorized_at,expires_at) VALUES ('e','orgB',?,?,'t','h',1,'c','PENDING',0,1)`, w.agentId, s.id)), /FOREIGN KEY/);   // orgB execution for orgA's agent
  assert.match(throws(() => db.run(`INSERT INTO approvals (id,org_id,agent_id,session_id,requested_by,tool,args,policy_version,dedupe_key,binding_hash,status,created_at,expires_at,summary) VALUES ('a','orgB',?,?,'u','t','{}',1,'d','b','PENDING',0,1,'{}')`, w.agentId, s.id)), /FOREIGN KEY/);
  assert.match(throws(() => db.run("INSERT INTO users (id,org_id,role) VALUES ('z','orgA','GOD')")), /CHECK/);
  assert.match(throws(() => db.run("UPDATE agents SET status='hacked'")), /CHECK/);
  assert.match(throws(() => db.run("INSERT INTO orgs (id,name,suspended,trusted_domains,defaults,risk_mapping) VALUES ('q','Q',7,'[]','{}','{}')")), /CHECK/);
  assert.match(throws(() => db.run("INSERT INTO orgs (id,name,suspended,trusted_domains,defaults,risk_mapping) VALUES ('q2','Q','maybe','[]','{}','{}')")), /cannot store|datatype/i);   // STRICT: a value of the wrong type is rejected
});

/* ============ SQL injection: all values are bound parameters ============ */
test('sqlite: hostile strings in every lookup are inert (parameterized queries): nothing leaks, nothing is dropped', async () => {
  const w = sw(); const s = w.session(); const b = w.backend;
  const rows = () => ['agents', 'audit', 'approvals', 'sessions', 'orgs', 'users', 'tools'].map((t) => Number(b.db.get<any>(`SELECT COUNT(*) AS n FROM ${t}`)!.n));
  const before = rows();
  const evil = ["' OR '1'='1", "'; DROP TABLE agents; --", '" OR ""="', "x' UNION SELECT key_hash FROM agents --", '%', '\u0000', 'a'.repeat(5000), "\\'"];
  for (const e of evil) {
    assert.equal(b.registry.tool('orgA', e), undefined); assert.equal(b.registry.agents.get(e), undefined); assert.equal(b.registry.sessions.get(e), undefined);
    assert.equal(b.registry.orgs.get(e), undefined); assert.equal(b.registry.users.get(e), undefined);
    assert.equal(b.registry.authenticate('aifk.' + e + '.secret'), null); assert.equal(b.registry.authenticate(`aifk.${w.agentId}.${e}`), null);
    assert.deepEqual(b.audit.query('orgA', { agentId: e, tool: e, decision: e, type: e, correlationId: e }), []);
    assert.equal(b.approvals.get('orgA', e), undefined); assert.equal(b.approvals.consume(e, e), false); assert.equal(b.spend.idemLookup(e, e, e), undefined);
    assert.equal(b.ledger.get(e), undefined); assert.equal(b.ledger.has(e), false); assert.equal(b.ledger.begin(e, 1), 'unknown_token');
    const o = await w.fw.submit({ apiKey: w.apiKey, sessionId: e, tool: e, args: { [e.slice(0, 20)]: e } }); assert.equal(o.status, 'DENIED');
  }
  // hostile strings stored as DATA come back byte-for-byte and break nothing
  const name = "x'); DROP TABLE agents; --";
  w.fw.registerTool(w.A.admin, 'orgA', { name, kind: 'read', adapter: 'crm', params: { id: 'number' } });
  assert.equal(b.registry.tool('orgA', name)!.name, name);
  b.registry.addUser('orgA', "u'; --", 'SECURITY_ENGINEER');                     // Session 2: a session principal must be a real user; hostile id stored as data
  const sess = w.fw.openSession({ orgId: 'orgA', agentId: w.agentId, userId: "u'; --", instruction: "'; DELETE FROM audit; --" });
  assert.equal(b.registry.sessions.get(sess.id)!.userId, "u'; --");
  assert.deepEqual(rows().slice(0, 1), before.slice(0, 1)); assert.ok(rows()[1] >= before[1]);                          // agents intact; audit only ever grew
  assert.equal(w.fw.verifyAudit(w.A.auditor, 'orgA').ok, true);
});

/* ============ transactions: nesting and rollback semantics ============ */
test('sqlite Db.tx: nested units are savepoints; an inner failure undoes only the inner work; an outer failure undoes everything; the handle stays usable', () => {
  const db = new Db({ path: ':memory:' }); db.exec('CREATE TABLE t (a INTEGER) STRICT');
  const all = () => db.all<any>('SELECT a FROM t ORDER BY a').map((r) => Number(r.a));
  db.tx(() => { db.run('INSERT INTO t VALUES (1)'); try { db.tx(() => { db.run('INSERT INTO t VALUES (2)'); throw new Error('inner'); }); } catch { /* handled */ } db.run('INSERT INTO t VALUES (3)'); });
  assert.deepEqual(all(), [1, 3]);
  assert.throws(() => db.tx(() => { db.run('INSERT INTO t VALUES (4)'); db.tx(() => db.run('INSERT INTO t VALUES (5)')); throw new Error('outer'); }), /outer/);
  assert.deepEqual(all(), [1, 3]);                                                                         // the committed inner savepoint was undone with its parent
  db.tx(() => db.run('INSERT INTO t VALUES (6)')); assert.deepEqual(all(), [1, 3, 6]);                      // usable afterwards
  assert.throws(() => db.tx(() => { db.run('INSERT INTO t VALUES (7)'); db.run("INSERT INTO t VALUES ('not an int')"); }));
  assert.deepEqual(all(), [1, 3, 6]); db.close();
});
