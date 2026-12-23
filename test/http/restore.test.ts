/**
 * Batch 3: administrator tokens and OLDER-BACKUP restoration, end to end with the production server (src/server-main.ts)
 * and the operations CLI (src/cli.ts). Tokens issued before or after the backup, and tokens revoked after it, must never be
 * accepted again after a restore; the server must refuse a restored database until recovery has run; recovery revokes every
 * admin token; this holds for several concurrent server processes and across restarts; nothing is silently revalidated.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { SECRET, exceptionFile } from '../helpers.ts';
import { PW, WEAK, apiWorld, call, codesOf } from './harness.ts';
import { startServer, stopAll } from './mp.ts';
import type { Srv } from './mp.ts';

const MAIN = path.resolve(import.meta.dirname, '../../src/server-main.ts');
const CLI = path.resolve(import.meta.dirname, '../../src/cli.ts');
const envFor = (db: string, anchorDir: string) => ({ ...process.env, AIF_DB_PATH: db, AIF_ANCHOR_DIR: anchorDir, AIF_SIGNING_KEY: SECRET, AIF_HTTP_PORT: '0', AIF_HTTP_HOST: '127.0.0.1', AIF_REQUIRE_SECOND_FACTOR: '0' /* about restoring; the duty is tested in test/host/second-factor.test.ts */ });
const cli = (db: string, anchorDir: string, ...args: string[]) => { const r = spawnSync(process.execPath, ['--no-warnings', CLI, ...args], { env: envFor(db, anchorDir), encoding: 'utf8' }); return { status: r.status, out: r.stdout, err: r.stderr, json: (() => { try { return JSON.parse(r.stdout); } catch { return undefined; } })() }; };
let player = 'agt_none';                                                 // the agent this test program plays
const main = (db: string, anchorDir: string) => startServer({}, MAIN, { ...envFor(db, anchorDir), AIF_DEVELOPMENT_EXCEPTION_FILE: exceptionFile(path.dirname(db), [player]) });
const refusesToStart = async (db: string, anchorDir: string) => { try { const s = await main(db, anchorDir); await stopAll([s]); return false; } catch (e: any) { return /refusing to start/.test(e.err ?? e.message) ? (e.code ?? true) : (e.message as string); } };

/** A populated database with tokens of every kind, then an online backup, then changes AFTER the backup. */
async function scenario() {
  const w = await apiWorld({ backend: 'sqlite', fw: { now: Date.now } });
  const before = { admin: await w.login('adminA'), auditor: await w.login('auditorA'), adminB: await w.login('adminB'), api: w.auth.issueApiToken('orgA', 'engineerA', 'ci', 86_400_000).token };
  const sid = await w.openSession();
  const backup = w.dbPath + '.backup-' + Date.now();
  const b = cli(w.dbPath, w.anchorDir, 'backup', '--to', backup); assert.equal(b.status, 0, b.err + b.out); assert.equal(b.json.verified, true);
  // after the backup: a logout (revocation), a new session, a password change, a disabled user
  assert.equal((await w.req('POST', '/v1/auth/logout', { token: before.auditor })).status, 200);
  const after = { analyst: await w.login('analystA') };
  const oldAnalystPw = PW.analystA;
  assert.equal((await w.req('POST', '/v1/auth/password', { token: after.analyst, body: { currentPassword: oldAnalystPw, newPassword: 'changed after the backup!' } })).status, 200);
  after.analyst = (await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: 'changed after the backup!' } })).json.data.token;
  assert.equal((await w.req('POST', '/v1/admin/users/approver2A/disable', { token: before.admin })).status, 200);
  await w.close();
  return { w, before, after, backup, sid, oldAnalystPw, all: [before.admin, before.auditor, before.adminB, before.api, after.analyst] };
}
const assertAllRejected = async (servers: Srv[], tokens: string[]) => {
  const rs = await Promise.all(servers.flatMap((s) => tokens.flatMap((t) => [0, 1, 2].map(() => call(s.base, 'GET', '/v1/auth/session', { token: t })))));
  assert.ok(rs.every((r) => r.status === 401), JSON.stringify(rs.map((r) => r.status)));
};

test('restore with the CLI (restore --from): every admin token issued before OR after the backup is dead afterwards, on several concurrent server processes and across restarts', async () => {
  const s = await scenario(); const { w } = s; player = w.agentId; let servers: Srv[] = [];
  try {
    const r = cli(w.dbPath, w.anchorDir, 'restore', '--from', s.backup);
    assert.equal(r.status, 0, r.err + r.out); assert.equal(r.json.freshnessBefore, 'ROLLBACK'); assert.equal(r.json.freshnessAfter, 'FRESH');
    assert.ok(r.json.lockdown.adminTokensRevoked >= 4, `revoked ${r.json.lockdown.adminTokensRevoked}`);
    servers = await Promise.all([main(w.dbPath, w.anchorDir), main(w.dbPath, w.anchorDir)]);
    await assertAllRejected(servers, s.all);
    const sub = await call(servers[0].base, 'POST', '/v1/agent/submit', { token: w.apiKey, body: { sessionId: s.sid, tool: 'get_customer', args: { id: 1 } } });
    // Session 3 (criterion 6): the restore lockdown also invalidates every agent key (a key rotated away or revoked after the
    // backup must not come back), so the pre-restore key is refused at authentication...
    assert.equal(sub.status, 401, 'the pre-restore agent key is dead after the restore lockdown');
    // the documented limitation: password changes and disabling done AFTER the backup are forgotten by the restored copy
    const oldPw = await call(servers[1].base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: s.oldAnalystPw } });
    assert.equal(oldPw.status, 200, 'LIMITATION (documented): the pre-backup password works again until an operator resets it');
    const disabled = await call(servers[1].base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approver2A', password: PW.approver2A } });
    assert.equal(disabled.status, 200, 'LIMITATION (documented): a user disabled after the backup is enabled again until an operator disables them');
    const fresh = await call(servers[0].base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: PW.adminA } }); assert.equal(fresh.status, 200);
    const t = fresh.json.data.token;
    // ...a key re-issued by an administrator opens nothing by itself, and while the kill switch of the lockdown is on nobody gets a ticket
    const reissued = await call(servers[0].base, 'POST', `/v1/agents/${w.agentId}/rotate-key`, { token: t, body: { confirmPassword: PW.adminA } });
    assert.equal(reissued.status, 200, JSON.stringify(reissued.json));
    const sub2 = await call(servers[1].base, 'POST', '/v1/agent/submit', { token: reissued.json.data.apiKey, body: { sessionId: s.sid, tool: 'get_customer', args: { id: 1 } } });
    assert.deepEqual(codesOf(sub2), ['LEGACY_KEY_REFUSED']); const tk = await call(servers[1].base, 'POST', `/v1/sessions/${s.sid}/ticket`, { token: t, body: { confirmPassword: PW.adminA } }); assert.equal(tk.status, 409, tk.text); assert.match(tk.json.error.message, /kill switch/, 'the restore lockdown turned the kill switch on');
    assert.ok((await call(servers[1].base, 'GET', '/v1/audit?type=admin.restore.lockdown', { token: t })).json.data.entries.length === 1);
    await stopAll(servers, 'SIGTERM'); servers = await Promise.all([main(w.dbPath, w.anchorDir), main(w.dbPath, w.anchorDir)]);
    await assertAllRejected(servers, s.all);
    assert.equal((await call(servers[1].base, 'GET', '/v1/auth/session', { token: t })).status, 200, 'a token issued after recovery keeps working across the restart');
  } finally { await stopAll(servers); }
});

test('a naively restored database (file copied back) is refused by the server, by every process and at a different path; manual recovery with `cli lockdown` revokes every token', async () => {
  const s = await scenario(); const { w } = s; let servers: Srv[] = [];
  try {
    for (const sfx of ['-wal', '-shm']) fs.rmSync(w.dbPath + sfx, { force: true });
    fs.copyFileSync(s.backup, w.dbPath);
    const refused = await Promise.all([refusesToStart(w.dbPath, w.anchorDir), refusesToStart(w.dbPath, w.anchorDir), refusesToStart(w.dbPath, w.anchorDir)]);
    assert.deepEqual(refused, [2, 2, 2], 'fail closed: exit code 2, "refusing to start", in every process');
    const elsewhere = path.join(path.dirname(w.dbPath), 'moved.db'); fs.copyFileSync(s.backup, elsewhere);
    assert.equal(await refusesToStart(elsewhere, w.anchorDir), 2, 'the same old copy at another path is refused too');
    const l = cli(w.dbPath, w.anchorDir, 'lockdown'); assert.equal(l.status, 0, l.err + l.out); assert.ok(l.json.lockdown.adminTokensRevoked >= 4);
    servers = [await main(w.dbPath, w.anchorDir), await main(w.dbPath, w.anchorDir)];
    await assertAllRejected(servers, s.all);
  } finally { await stopAll(servers); }
});

test('while a database awaits recovery, the API never authenticates anyone: logins, tokens and health all fail closed (no revalidation of old tokens)', async () => {
  const s = await scenario(); const { w } = s;
  for (const sfx of ['-wal', '-shm']) fs.rmSync(w.dbPath + sfx, { force: true });
  fs.copyFileSync(s.backup, w.dbPath);
  const backend = openSqliteBackend({ path: w.dbPath, key: SECRET, anchorDir: w.anchorDir, recovery: true });
  assert.equal(backend.restoreState().blocked, true);
  const fw = new Firewall({ signingKey: SECRET, backend }); const auth = new AdminAuth(fw, SECRET, { hasher: new PasswordHasher(WEAK) });
  const api = createApi({ fw, auth }); const a = await api.listen(0); const base = `http://127.0.0.1:${a.port}`;
  try {
    assert.throws(() => auth.authenticate(s.before.admin), (e: any) => e.code === 'UNAVAILABLE', 'the library refuses too, not only the HTTP layer');
    for (const t of s.all) { const r = await call(base, 'GET', '/v1/auth/session', { token: t }); assert.equal(r.status, 503, `${r.status}`); }
    assert.equal((await call(base, 'GET', '/v1/agent/approvals/apr_0000000000000000', { token: w.apiKey })).status, 503, 'agent credentials are not checked against a stale copy either');
    const r = await call(base, 'POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: PW.adminA } });
    assert.equal(r.status, 503, 'no login on a database that cannot be proven current'); assert.ok(!JSON.stringify(r.json).includes('aift.'));
    assert.equal((await call(base, 'GET', '/v1/health')).status, 503);
    const sub = await call(base, 'POST', '/v1/agent/submit', { token: w.apiKey, body: { sessionId: s.sid, tool: 'get_customer', args: { id: 1 } } });
    assert.equal(sub.status, 503); assert.equal(sub.json.error.code, 'UNAVAILABLE', 'refused at the credential check, before the engine (which would also refuse: RESTORE_RECOVERY_REQUIRED)');
    const direct = await fw.authorize({ apiKey: w.apiKey, sessionId: s.sid, tool: 'get_customer', args: { id: 1 } }); assert.deepEqual(codesOf({ json: { data: direct } } as any), ['RESTORE_RECOVERY_REQUIRED']);
  } finally { await api.close(); }
});
