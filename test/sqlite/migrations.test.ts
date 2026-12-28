import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Db, MIGRATIONS, checkSchema, migrate, openSqliteBackend } from '../../src/sqlite/index.ts';
import { checksum } from '../../src/sqlite/migrations.ts';
import { SECRET } from '../helpers.ts';
import { race, tmpDb } from './mp.ts';

test('migrations: shipped migrations are FROZEN (editing one changes its checksum and fails this test)', () => {
  assert.deepEqual(MIGRATIONS.map((m) => m.id), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]);                   // migration 4 added with the owner's authorization (Batch 2.1 closure)
  assert.deepEqual(MIGRATIONS.map(checksum), [          // pinned when these migrations first shipped (Batch 2). Never edit them: add migration 4+.
    '9e7cfa211d547474593abbcd2391ade73b843cef8bb32ae3bb9096bfcd8d9b17',
    '29c81fde8405ef1707a5f79bfac7c25af4739fa3a5eafe6d56a1110ec213cd4b',
    '62e9741a091f9d735f6e82772f02cfbf01b5db0988730faa88b8d06e972de455',
    '5807ded06af8b09f5abd4c7d8a3f047320a1174296dbcdbdb22dfda261000415',   // 4: admin_tokens (pinned when it shipped)
    '117bbf17905b04bebf0bdcb51fb170fddd8b2531de99f116d0aaac8e622df472',   // 5: admin_credentials + auth_throttle (Batch 3, owner-authorized)
    'b127713629be5a984acafb36e28fe51ef402f8a320179cbce1f3e91373120a56',   // 6: completion session 1 (intent contracts, session usage, execution intent journal), pinned when written
    '67bcef09825219e524023e71073647d1cce6a3b5d1e4fa94cffb9efd9095e89c',   // 7: completion session 2 (journal outcome/agent, durable counters, org DLP policies), pinned when written
    '87b161155dac5dab499a31b6875d13ad9997d9d7cc350923d7c5800e37c75ad4',   // 9: second factor of administrators, pinned when written (8 is reserved for Q59)
    '46073af5faf8019e43f3119ab392379d94ea40b1ce11c339aeebe74fed93b9fa',   // 10: index for taint that follows the agent, pinned when written
    'fa2e3c92030351962e439dd74e423cd8015dac94aecc1b53b64255a3da6f0382',   // 11: short-lived agent credentials, pinned when written
    'a711d3c2588eb2c5425513d67bb36e08bf87c89f8f40ec86ecc9421e7f0549ec',   // 12: operations (one intention, one effect), pinned when written
    '30b79096567c1ebd4f4ab78d5b09cf1db76147b79e90de8508b4cf9a2caf0104',   // 13: notices of approvals on their way (NTF-1 remediation, R05), pinned when written
  ]);
});

test('migrations: applied once, idempotent, tamper-evident, refuse a newer schema, roll back on failure', () => {
  const p = tmpDb(); const b = openSqliteBackend({ path: p, key: SECRET });
  assert.equal(Number(b.db.get<any>('SELECT COUNT(*) AS n FROM schema_migrations')!.n), MIGRATIONS.length); b.close();
  const db = new Db({ path: p });
  assert.deepEqual(migrate(db).applied, []);                                                           // idempotent
  assert.deepEqual(checkSchema(db), { ok: true, problems: [] });
  db.run("UPDATE schema_migrations SET checksum='tampered' WHERE id=2");
  assert.throws(() => migrate(db), /modified after being applied/);                                     // an edited migration stops startup
  assert.throws(() => openSqliteBackend({ path: p, key: SECRET }), /modified after being applied/);
  assert.equal(checkSchema(db).ok, false);
  db.close();
  const p2 = tmpDb(); const d2 = new Db({ path: p2 }); migrate(d2);
  d2.run("INSERT INTO schema_migrations (id,name,checksum,applied_at) VALUES (99,'from the future','x',0)");
  assert.throws(() => migrate(d2), /newer than the software/); d2.close();                              // a newer database is refused
  const mem = new Db({ path: ':memory:' });                                                             // a failing migration leaves NOTHING behind
  const bad = [{ id: 1, name: 'ok', sql: 'CREATE TABLE t1 (a TEXT) STRICT;' }, { id: 2, name: 'bad', sql: 'CREATE TABLE t2 (a TEXT) STRICT; THIS IS NOT SQL;' }];
  assert.throws(() => migrate(mem, bad));
  assert.equal(mem.get("SELECT name FROM sqlite_master WHERE name='t2'"), undefined);
  assert.deepEqual(mem.all<any>('SELECT id FROM schema_migrations').map((r) => Number(r.id)), [1]);
  mem.close();
});

test('migrations: a newer database is refused BEFORE any pending migration is applied to it', () => {
  const mem = new Db({ path: ':memory:' }); migrate(mem, MIGRATIONS.slice(0, 1));
  mem.run("INSERT INTO schema_migrations (id,name,checksum,applied_at) VALUES (99,'future','x',0)");
  assert.throws(() => migrate(mem), /newer than the software/);
  assert.equal(mem.get("SELECT name FROM sqlite_master WHERE name='audit'"), undefined);               // migrations 2 and 3 were NOT applied
  mem.close();
});

test('migrations: upgrading an existing database keeps its data', () => {
  const p = tmpDb(); const db = new Db({ path: p }); assert.deepEqual(migrate(db, MIGRATIONS.slice(0, 1)).applied, [1]);
  db.run("INSERT INTO orgs (id,name,suspended,trusted_domains,defaults,risk_mapping) VALUES ('acme','Acme',0,'[]','{}','{}')");
  assert.equal(db.get("SELECT name FROM sqlite_master WHERE name='executions'"), undefined);
  assert.deepEqual(migrate(db).applied, [2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13]);                                                      // only the missing ones
  assert.equal(db.get<any>("SELECT name FROM orgs WHERE id='acme'")!.name, 'Acme');
  assert.ok(db.get("SELECT name FROM sqlite_master WHERE name='executions'") && db.get("SELECT name FROM sqlite_master WHERE name='execution_events'"));
  assert.equal(checkSchema(db).ok, true); db.close();
});

test('migrations: a read-only handle refuses an unmigrated or damaged database and never writes', () => {
  const p = tmpDb(); new Db({ path: p }).close();
  assert.throws(() => openSqliteBackend({ path: p, key: SECRET, readOnly: true }), /schema check failed/);
  openSqliteBackend({ path: p, key: SECRET }).close();
  const ro = openSqliteBackend({ path: p, key: SECRET, readOnly: true });
  assert.throws(() => ro.registry.createOrg('x', 'X'), /readonly|read-only/i); ro.close();
});

test('migrations: SIX processes starting against a FRESH database at the same instant all succeed; each migration is applied exactly once', async () => {
  for (let round = 0; round < 6; round++) {
    const p = tmpDb(); const rs = await race(Array.from({ length: 6 }, () => ({ scenario: 'migrate', path: p })));
    assert.ok(rs.every((r) => !r.error), `round ${round}: ${JSON.stringify(rs.filter((r) => r.error))}`);          // before the fix this failed in ~2 of 3 rounds ("table orgs already exists")
    assert.deepEqual(rs.flatMap((r) => r.applied).sort(), [1, 10, 11, 12, 13, 2, 3, 4, 5, 6, 7, 9]);
    const db = new Db({ path: p, readOnly: true }); assert.equal(checkSchema(db).ok, true); db.close();
  }
});
