/** Criterion 13: what is read once in a transaction, and a signature calculated beforehand, must never outlive a change. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Db } from '../../src/sqlite/db.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts';
import { sha256 } from '../../src/crypto.ts';
import { ANYWHERE, SECRET, world } from '../helpers.ts';
import { tmpDb } from './mp.ts';

test('a row is read once in a transaction, and again after every write, partial rollback and between transactions', () => {
  const f = tmpDb(), db = new Db({ path: f }), other = new Db({ path: f }); db.exec('CREATE TABLE a (id TEXT PRIMARY KEY, v TEXT) STRICT; CREATE TABLE b (id TEXT PRIMARY KEY REFERENCES a(id) ON DELETE CASCADE, v TEXT) STRICT'); db.run("INSERT INTO a VALUES ('x','1')"); db.run("INSERT INTO b VALUES ('x','1')");
  let reads = 0; const prep = (db as any).prep.bind(db); (db as any).prep = (s: string) => { if (/^SELECT/.test(s)) reads++; return prep(s); }; const v = (t = 'a', d = db) => d.one<any>(t, `SELECT * FROM ${t} WHERE id=?`, 'x')?.v;
  db.tx(() => { v(); v(); v(); assert.equal(reads, 1); v('b'); v('b'); assert.equal(reads, 2); db.run("UPDATE a SET v='2' WHERE id='x'"); assert.equal(v(), '2', 'own write'); assert.equal(v('b'), '1'); assert.equal(reads, 3, 'the other table was not written');
    assert.throws(() => db.tx(() => { db.run("UPDATE a SET v='3' WHERE id='x'"); assert.equal(v(), '3'); throw new Error('back'); }), /back/); assert.equal(v(), '2', 'a rolled back part'); db.run("INSERT INTO a VALUES ('x','9') ON CONFLICT(id) DO UPDATE SET v=excluded.v"); assert.equal(v(), '9'); db.run("INSERT OR REPLACE INTO a VALUES ('y','1')"); assert.equal(v(), '9');
    assert.throws(() => { (db.one<any>('a', 'SELECT * FROM a WHERE id=?', 'x') as any).v = 'changed'; }, TypeError, 'nobody changes the kept row'); v('b'); db.run("DELETE FROM a WHERE id='x'"); assert.equal(v(), undefined); assert.equal(v('b'), undefined, 'a deletion that reached another table'); assert.equal(db.one('a', 'SELECT * FROM a WHERE id=?', undefined), undefined); });
  db.run("INSERT INTO a VALUES ('x','1')"); db.tx(() => assert.equal(v(), '1')); other.run("UPDATE a SET v='from outside' WHERE id='x'"); assert.equal(v(), 'from outside', 'outside a transaction it always reads'); other.run("UPDATE a SET v='revoked' WHERE id='x'"); assert.equal(v(), 'revoked', 'also the second time'); other.run("UPDATE a SET v='from outside' WHERE id='x'"); db.tx(() => assert.equal(v(), 'from outside', 'nothing is kept from one transaction to the next'));
  assert.throws(() => db.tx(() => { db.run("UPDATE a SET v='lost' WHERE id='x'"); v(); throw new Error('all back'); }), /all back/); assert.equal(v(), 'from outside'); other.close(); db.close();
});
for (const kind of ['memory', 'sqlite'] as const) test(`[${kind}] a signature calculated beforehand decides nothing else: ended, used, changed and foreign calls are refused as before`, async () => {
  const w = world({ fw: { agentIsolation: ANYWHERE, ...(kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {}) } }), AT = 'exception:x', creds = (w.fw as any).creds; let n = 0;
  const enter = () => { const s = w.session().id, t = w.fw.issueAgentTicket('ownerA', 'orgA', s).ticket, k = new HeldKey(); return { s, k, id: w.fw.enrollAgent(t, { publicKey: k.publicKey, possession: k.possession(sha256(t)) }, AT).credentialId }; }; const ask = (a: ReturnType<typeof enter>, key = a.k) => { const q = { apiKey: '', sessionId: a.s, tool: 'get_customer', args: { id: ++n }, requestId: `rq-once-${n}` }; return { ...q, apiKey: key.proof(a.id, 'submit', PAYLOAD.submit(q), w.clock.t) }; }; const code = (r: any) => (r.status === 'EXECUTED' ? 'EXECUTED' : r.findings[0].code);
  const a = enter(), one = ask(a); assert.equal(code(await w.fw.submit(one, AT)), 'EXECUTED'); assert.equal(code(await w.fw.submit(one, AT)), 'PROOF_REPLAYED'); const two = ask(a); assert.equal(code(await w.fw.submit({ ...two, args: { id: 999 } }, AT)), 'PROOF_MISMATCH');
  assert.equal(code(await w.fw.submit(ask(a, new HeldKey()), AT)), 'UNAUTHENTICATED', 'another key'); const x = ask(a); const cut = x.apiKey.slice(0, -4) + (x.apiKey.endsWith('AAAA') ? 'BBBB' : 'AAAA'); assert.equal(code(await w.fw.submit({ ...x, apiKey: cut }, AT)), 'UNAUTHENTICATED');
  // ended in the moment between the calculation and the decision
  const late = ask(a), calc = creds.calculate.bind(creds); creds.calculate = async (r: unknown) => { await calc(r); w.fw.revokeAgentCredential('adminA', 'orgA', a.id, 'in between'); }; assert.equal(code(await w.fw.submit(late, AT)), 'CREDENTIAL_REVOKED'); creds.calculate = calc;
  const b = enter(); assert.deepEqual((await Promise.all([ask(b), ask(b), ask(b)].map((q) => w.fw.submit(q, AT)))).map(code), ['EXECUTED', 'EXECUTED', 'EXECUTED']); assert.equal(creds.calculated.size, 0, 'each result is used once'); const c = ask(b); creds.one = async () => { throw new Error('database'); }; assert.equal(code(await w.fw.submit(c, AT)), 'EXECUTED', 'without the calculation beforehand it is done in its turn');
});
