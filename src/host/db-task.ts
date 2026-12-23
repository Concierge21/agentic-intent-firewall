/**
 * Database work done by the Host Manager in a separate short-lived process:
 *   db-task.ts check full|quick   health check before the backend may start (prints one JSON line)
 *   db-task.ts setup              first run: keys, database, first organization and its administrator (reads JSON on stdin)
 *   db-task.ts backup <folder>    encrypted copy, opened again and verified before it counts (safe while AIF runs)
 *   db-task.ts agents             prepares the internal agents: two engine users without a password, their own key, their settings file
 * Paths come from AIF_HOME. The password is read from stdin, used once and never written anywhere.
 */
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { loadSigningKey } from '../config.ts';
import { Keyring } from '../keyring.ts';
import { Firewall } from '../gateway.ts';
import { AdminAuth, PasswordHasher } from '../http/index.ts';
import path from 'node:path';
import { createBackupKey, openSealed, readBackupKey, sealFile } from '../sealed-backup.ts';
import { Db, RollbackGuard, backupDatabase, checkSchema, openSqliteBackend, verifyDatabase } from '../sqlite/index.ts';
import { ensureDirs, pathsFor, writePrivate } from './config.ts';

export interface DbHealth { ok: boolean; mode: string; detail: string; executions?: { unknown: number; executing: number; pending: number }; freshness?: string }
const p = pathsFor(); const out = (v: unknown) => process.stdout.write(JSON.stringify(v) + '\n');
const env = { AIF_SIGNING_KEY_FILE: p.signingKey };

function check(mode: string): DbHealth {
  if (!fs.existsSync(p.db)) return { ok: false, mode, detail: 'the database file is missing' };
  if (mode === 'full') {
    const r = verifyDatabase(p.db, loadSigningKey(env), { anchorDir: p.anchors, keyring: Keyring.load(p.keyring) });
    const pendingOnly = r.schema.pending.length > 0;          // an AIF upgrade: the backend applies the migrations when it opens the database
    const broken = r.orgs.filter((o) => !o.auditOk || !o.policyOk).map((o) => o.orgId);
    const why = r.integrity !== 'ok' ? 'the database file is damaged' : r.freshness.status !== 'FRESH' ? `the database cannot be proven current (${r.freshness.status}): ${r.freshness.detail}` : broken.length ? `the audit or policy chain does not verify for: ${broken.join(', ')}` : !r.schema.ok && !pendingOnly ? r.schema.problems.join('; ') : '';
    return { ok: !why, mode, detail: why || 'file integrity, freshness, schema, audit and policy chains verified', executions: r.executions, freshness: r.freshness.status };
  }
  const db = new Db({ path: p.db, readOnly: true }); const g = new RollbackGuard(db, { anchorDir: p.anchors });
  try {
    const q = String((db.get<any>('PRAGMA quick_check(1)') ?? {}).quick_check ?? 'unknown'); const f = g.report(); const s = checkSchema(db);
    const upgrade = s.problems.every((x) => /^migration \d+ not applied$/.test(x));
    const why = q !== 'ok' ? 'the database file is damaged' : f.status !== 'FRESH' ? `the database cannot be proven current (${f.status}): ${f.detail}` : !s.ok && !upgrade ? s.problems.join('; ') : '';
    const n = (x: string) => Number(db.get<any>('SELECT COUNT(*) AS n FROM executions WHERE state=?', x)?.n ?? 0);
    return { ok: !why, mode, detail: why || 'file structure, freshness and schema verified', freshness: f.status, ...(why ? {} : { executions: { unknown: n('UNKNOWN'), executing: n('EXECUTING'), pending: n('PENDING') } }) };
  } finally { g.closeAnchor(); db.close(); }
}

async function backupTo(dir: string): Promise<DbHealth & { file?: string }> {
  if (path.resolve(dir) === path.resolve(p.anchors)) throw new Error('backups must not go into the anchor folder');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); if (!fs.existsSync(p.backupKey)) createBackupKey(p.backupKey);
  const key = readBackupKey(p.backupKey); const work = fs.mkdtempSync(path.join(path.dirname(p.db), 'backup-work-'));      // readable copies stay beside the live database
  try {
    const s = fs.statfsSync(dir), size = fs.statSync(p.db).size; if (Number(s.bavail) * Number(s.bsize) < size * 3 + 50e6) throw new Error('not enough free disk space for a backup');
    const plain = path.join(work, 'copy.db'), again = path.join(work, 'opened.db'), name = `aif-${new Date().toISOString().replace(/[-:.]/g, '').toLowerCase()}.aifbak`, tmp = path.join(dir, `${name}.partial`);
    const db = new Db({ path: p.db, readOnly: true }); try { await backupDatabase(db, plain); } finally { db.close(); }
    sealFile(plain, tmp, key);
    try {
      openSealed(tmp, again, key); const r = verifyDatabase(again, loadSigningKey(env), { anchorDir: p.anchors, allowStale: true, keyring: Keyring.load(p.keyring) });
      if (!r.ok) throw new Error('the copy does not verify, so it was not kept'); fs.renameSync(tmp, path.join(dir, name));
    } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
    return { ok: true, mode: 'backup', detail: 'encrypted, opened again and verified', file: path.join(dir, name) };
  } finally { fs.rmSync(work, { recursive: true, force: true }); }          // only the folder made above
}

async function setup(): Promise<void> {
  const chunks: Buffer[] = []; for await (const c of process.stdin) chunks.push(c as Buffer);
  const q = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { orgId: string; orgName: string; userId: string; password: string };
  if (fs.existsSync(p.at('setup-complete'))) throw new Error('AIF is already set up');
  ensureDirs(p);
  if (!fs.existsSync(p.signingKey)) writePrivate(p.signingKey, randomBytes(48).toString('base64') + '\n');
  if (!fs.existsSync(p.keyring + '/keyring.json')) Keyring.init(p.keyring);
  const key = loadSigningKey(env); const keyring = Keyring.load(p.keyring);
  const backend = openSqliteBackend({ path: p.db, key, keyring, anchorDir: p.anchors });
  try {
    const fw = new Firewall({ signingKey: key, keyring, backend }); const hasher = new PasswordHasher();
    const auth = new AdminAuth(fw, key, { hasher }); const others = backend.db.all<any>('SELECT id FROM orgs WHERE id<>?', q.orgId);
    if (others.length) throw new Error('this database already contains another organization');
    // An earlier attempt may have stopped after creating the account but before setup was marked complete: finish it with the password typed now.
    if (fw.registry.orgs.has(q.orgId)) await auth.setPasswordCli(q.orgId, q.userId, q.password); else await auth.bootstrap(q);
  } finally { backend.close(); }
  writePrivate(p.at('setup-complete'), JSON.stringify({ at: new Date().toISOString(), orgId: q.orgId, userId: q.userId }) + '\n');
}

/** The agents read the protected organization as an analyst; the kill switch uses its own user, and only after a person approved. Neither can sign in. */
function agents(): DbHealth & { file: string } {
  const dir = p.at('agents'), file = path.join(dir, 'cycle.json'), key = path.join(dir, 'ops.key'); fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); if (!fs.existsSync(p.backupKey)) createBackupKey(p.backupKey);
  const { orgId } = JSON.parse(fs.readFileSync(p.at('setup-complete'), 'utf8')); const signingKey = loadSigningKey(env), keyring = Keyring.load(p.keyring); const backend = openSqliteBackend({ path: p.db, key: signingKey, keyring, anchorDir: p.anchors });
  try { const r = new Firewall({ signingKey, keyring, backend }).registry; for (const [u, role] of [['svc-aif-ops', 'SECURITY_ANALYST'], ['svc-aif-breaker', 'SECURITY_ENGINEER']] as const) { const x = r.users.get(u); if (!x) r.addUser(orgId, u, role); else if (x.orgId !== orgId || x.role !== role) throw new Error(`the user name ${u} is reserved for AIF's own agents but is used otherwise`); } } finally { backend.close(); }
  if (!fs.existsSync(key)) writePrivate(key, randomBytes(32).toString('hex'));
  writePrivate(file, JSON.stringify({ dbPath: p.db, anchorDir: p.anchors, targetKeyFile: p.signingKey, keyringDir: p.keyring, backupKeyFile: p.backupKey, opsKeyFile: key, opsDir: path.join(dir, 'state'), orgId, reader: 'svc-aif-ops', breaker: 'svc-aif-breaker' }, null, 1) + '\n');
  return { ok: true, mode: 'agents', detail: 'ready', file };
}

try {
  if (process.argv[2] === 'agents') out(agents());
  else if (process.argv[2] === 'check') out(check(process.argv[3] === 'full' ? 'full' : 'quick'));
  else if (process.argv[2] === 'setup') { await setup(); out({ ok: true }); }
  else if (process.argv[2] === 'backup' && process.argv[3]) out(await backupTo(process.argv[3]));
  else throw new Error('usage: db-task.ts check full|quick | setup | backup <folder>');
  process.exit(0);
} catch (e) { out({ ok: false, mode: process.argv[3] ?? '', detail: String((e as Error).message).slice(0, 400) }); process.exit(0); }
