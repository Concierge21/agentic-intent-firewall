/**
 * Batch 3: administrator provisioning with the CLI and the production server binary (src/server-main.ts), production Argon2id.
 * Bootstrap of the first SUPER_ADMIN, password sources (0600 file or stdin, never argv), API tokens printed once, revocation.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SECRET, TOOLS } from '../helpers.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { call, tmpDir } from './harness.ts';
import { startServer, stopAll } from './mp.ts';

const CLI = path.resolve(import.meta.dirname, '../../src/cli.ts'); const MAIN = path.resolve(import.meta.dirname, '../../src/server-main.ts');
const setup = () => { const d = tmpDir(); const db = path.join(d, 'aif.db'); const anchorDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-anchor-')); return { d, db, anchorDir, env: { ...process.env, AIF_DB_PATH: db, AIF_ANCHOR_DIR: anchorDir, AIF_SIGNING_KEY: SECRET, AIF_HTTP_PORT: '0' } }; };
const run = (env: NodeJS.ProcessEnv, args: string[], input?: string) => { const r = spawnSync(process.execPath, ['--no-warnings', CLI, ...args], { env, input, encoding: 'utf8' }); let json; try { json = JSON.parse(r.stdout); } catch { /* not json */ } return { status: r.status, out: r.stdout, err: r.stderr, json }; };
const pwFile = (dir: string, pw: string, mode = 0o600) => { const f = path.join(dir, 'pw-' + Math.random().toString(36).slice(2)); fs.writeFileSync(f, pw + '\n', { mode }); fs.chmodSync(f, mode); return f; };

test('CLI bootstrap -> production server -> login with production Argon2id; API token printed once, works, and is revoked; passwords never come from argv or appear in output', async () => {
  const s = setup(); let srv;
  try {
    const PW = 'first super admin passphrase';
    assert.equal(run(s.env, ['bootstrap', '--org', 'acme', '--user', 'root', '--password-file', pwFile(s.d, PW, 0o644)]).status, 1, 'a group/world-readable password file is refused');
    assert.match(run(s.env, ['bootstrap', '--org', 'acme', '--user', 'root', '--password-file', pwFile(s.d, 'short')]).err, /at least 12/);
    const b = run(s.env, ['bootstrap', '--org', 'acme', '--org-name', 'Acme Ltd', '--user', 'root', '--password-file', pwFile(s.d, PW)]);
    assert.equal(b.status, 0, b.err); assert.ok(!b.out.includes(PW) && !b.err.includes(PW));
    assert.match(run(s.env, ['bootstrap', '--org', 'acme', '--user', 'root2', '--password-file', pwFile(s.d, PW)]).err, /exists/, 'bootstrap only once per org');
    const add = run(s.env, ['add-admin', '--org', 'acme', '--user', 'auditor1', '--role', 'AUDITOR'], 'auditor stdin passphrase\n');
    assert.equal(add.status, 0, add.err);
    const tok = run(s.env, ['issue-token', '--org', 'acme', '--user', 'auditor1', '--label', 'siem', '--ttl-days', '7']);
    assert.equal(tok.status, 0, tok.err); assert.match(tok.json.token, /^aift\.tok_[0-9a-f]{18}\./); assert.match(tok.json.warning, /ONCE/);
    srv = await startServer({}, MAIN, s.env);
    assert.match(srv.err(), /"tls":false/, 'the server says plainly that it does not terminate TLS');
    const login = await call(srv.base, 'POST', '/v1/auth/login', { body: { orgId: 'acme', userId: 'root', password: PW } });
    assert.equal(login.status, 200); assert.equal(login.json.data.role, 'SUPER_ADMIN');
    assert.equal((await call(srv.base, 'POST', '/v1/auth/login', { body: { orgId: 'acme', userId: 'auditor1', password: 'auditor stdin passphrase' } })).status, 200, 'password given on stdin');
    const st = await call(srv.base, 'GET', '/v1/status', { token: tok.json.token });
    assert.equal(st.status, 200); assert.deepEqual([st.json.data.passwordHashing.algorithm, st.json.data.passwordHashing.m, st.json.data.passwordHashing.t, st.json.data.passwordHashing.p], ['argon2id', 19456, 2, 1]);
    assert.deepEqual(st.json.data.adapters, [], 'the production binary registers no adapter: nothing pretends to be configured');
    assert.equal(run(s.env, ['revoke-tokens', '--org', 'acme', '--user', 'auditor1']).json.revoked, 2);
    assert.equal((await call(srv.base, 'GET', '/v1/status', { token: tok.json.token })).status, 401, 'revoked by the CLI while the server runs');
    assert.match(srv.err(), /"event":"request"/); assert.ok(!srv.err().includes(PW) && !srv.err().includes(tok.json.token), 'the access log holds no secret');
  } finally { if (srv) await stopAll([srv], 'SIGTERM'); }
});

test('the production server refuses to start without its required configuration or with a weak signing key', async () => {
  const s = setup();
  for (const [env, re] of [[{ ...s.env, AIF_ANCHOR_DIR: '' }, /AIF_ANCHOR_DIR/], [{ ...s.env, AIF_SIGNING_KEY: 'changeme-changeme-changeme-changeme' }, /placeholder|signing key/], [{ ...s.env, AIF_ANCHOR_DIR: s.d }, /must not be the database directory/]] as Array<[NodeJS.ProcessEnv, RegExp]>) {
    const r = spawnSync(process.execPath, ['--no-warnings', MAIN], { env, encoding: 'utf8', timeout: 20_000 });
    assert.notEqual(r.status, 0); assert.match(r.stderr, re);
  }
});

test('CLI agent-report: says which agents the isolation rule stops and what each needs, and changes nothing', () => {
  const s = setup(); const fw = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: s.db, key: SECRET, anchorDir: s.anchorDir }) });
  fw.registry.createOrg('o', 'O', { trustedDomains: [] }); fw.registry.addUser('o', 'adm', 'ORG_ADMIN'); for (const t of TOOLS) fw.registerTool('adm', 'o', t);
  const [out, room, fresh] = ['outside', 'in-a-room', 'new'].map((name) => fw.registerAgent('adm', 'o', { name, grants: { get_customer: {} } }));
  assert.throws(() => fw.agentCalledFrom(out.apiKey, 'same-account')); assert.throws(() => fw.agentCalledFrom(room.apiKey, 'same-account')); fw.agentRoomVerified(room.apiKey, true, ''); const before = fw.audit.query('o').length; fw.close();
  const r = run(s.env, ['agent-report']); assert.equal(r.status, 0, r.err); assert.equal(r.json.agentsToMove, 1); const of = (id: string) => r.json.agents.find((a: any) => a.agentId === id);
  assert.equal(of(out.agentId).lastOutside.place, 'same-account'); assert.match(of(out.agentId).todo, /^move it/); assert.match(of(room.agentId).todo, /^nothing/); assert.match(of(fresh.agentId).todo, /not used yet/); assert.ok(!r.out.includes(out.apiKey));
  const again = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: s.db, key: SECRET, anchorDir: s.anchorDir }) }); assert.equal(again.audit.query('o').length, before); again.close();
});
