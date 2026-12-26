#!/usr/bin/env node
/**
 * Operational tooling for the SQLite backend: migrate | status | verify | backup | restore | lockdown | anchor-status,
 * and (Batch 3) administrator provisioning: bootstrap | add-admin | set-password | issue-token | revoke-tokens | reset-second-factor.
 * Passwords are read from --password-file (mode 0600) or stdin, NEVER from the command line; a token is printed once.
 * AIF_BACKUP_KEY_FILE (or --backup-key-file): `backup` then writes an ENCRYPTED file, and `restore` opens one.
 * (The HTTP server is src/server-main.ts.) Config: AIF_DB_PATH, AIF_ANCHOR_DIR (REQUIRED here: the rollback anchor directory, outside the
 * database directory and its backups), AIF_SIGNING_KEY_FILE (preferred) or AIF_SIGNING_KEY, AIF_DB_SYNC=FULL|NORMAL.
 */
import { modeTooOpen } from './platform.ts';
import fs from 'node:fs';
import path from 'node:path';
import { loadSigningKey } from './config.ts';
import { LATEST, RollbackGuard, backupDatabase, checkAnchorDir, openSqliteBackend, postRestoreLockdown, verifyDatabase } from './sqlite/index.ts';
import { Db } from './sqlite/db.ts';
import { Firewall } from './gateway.ts';
import { AdminAuth, PasswordHasher } from './http/index.ts';
import { Keyring, keyringFromEnv } from './keyring.ts';
import { SealedBackupError, isSealed, openSealed, readBackupKey, sealFile } from './sealed-backup.ts';
import type { KeyPurpose } from './keyring.ts';
import type { Role } from './types.ts';

const [cmd, ...rest] = process.argv.slice(2);
const flag = (n: string) => { const i = rest.indexOf('--' + n); return i >= 0 ? rest[i + 1] : undefined; };
const has = (n: string) => rest.includes('--' + n);
const dbPath = () => { const p = flag('db') ?? process.env.AIF_DB_PATH; if (!p) throw new Error('set AIF_DB_PATH (or --db <file>)'); return p; };
const anchorDir = () => {
  const d = process.env.AIF_ANCHOR_DIR;
  if (!d) throw new Error('set AIF_ANCHOR_DIR: the rollback-anchor directory (outside the database directory, never backed up or restored together with the database)');
  const dir = path.resolve(d);
  if (path.dirname(path.resolve(dbPath())) === dir) throw new Error('AIF_ANCHOR_DIR must not be the database directory: a restore of that directory would roll the anchor back too');
  return dir;
};
const sync = () => (process.env.AIF_DB_SYNC === 'NORMAL' ? 'NORMAL' : 'FULL') as 'FULL' | 'NORMAL';
const out = (o: unknown) => console.log(JSON.stringify(o, null, 2));
const need = (n: string) => { const v = flag(n); if (!v) throw new Error(`--${n} is required`); return v; };
/** The password comes from --password-file (must not be group/world readable) or stdin; never from argv, never echoed. */
async function readPassword(): Promise<string> {
  const f = flag('password-file');
  if (f) { const st = fs.statSync(f); if (modeTooOpen(st.mode, 0o077)) throw new Error(`${f} is accessible by group/others; chmod 600 it`); return fs.readFileSync(f, 'utf8').replace(/\r?\n$/, ''); }
  if (process.stdin.isTTY) process.stderr.write('password (input is not hidden; prefer --password-file): ');
  const chunks: Buffer[] = []; for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
}
const backupKey = () => flag('backup-key-file') ?? process.env.AIF_BACKUP_KEY_FILE;
const kr = () => keyringFromEnv() ?? undefined;     // Session 3: verification of keyring-signed history needs the keyring
const open = (recovery = false) => openSqliteBackend({ path: dbPath(), key: loadSigningKey(), keyring: kr(), synchronous: sync(), anchorDir: anchorDir(), recovery });

async function main() {
  switch (cmd) {
    case 'migrate': { const b = open(); out({ schemaVersion: LATEST, freshness: b.restoreState().status, message: 'database is at the current schema' }); b.close(); break; }
    case 'status':
    case 'verify': {        // --allow-stale: check the integrity of an OLDER file (e.g. a backup) without failing on freshness
      const v = verifyDatabase(dbPath(), loadSigningKey(), { anchorDir: anchorDir(), allowStale: has('allow-stale'), keyring: kr() }); out(v); process.exitCode = v.ok ? 0 : 2; break;
    }
    case 'agent-report': {     // changes nothing: which agents are stopped by the isolation rule, and what each one needs
      const b = open(); const fw = new Firewall({ signingKey: loadSigningKey(), keyring: kr(), backend: b }); const agents: unknown[] = [];
      const ids = (t: 'orgs' | 'agents') => (b.db.all(`SELECT id FROM ${t} ORDER BY id`) as Array<{ id: string }>).map((r) => r.id);
      for (const org of ids('orgs')) {
        const seen = (fw.audit.query(org) as any[]).filter((e) => e.data?.agentId); const last = (id: string, re: RegExp) => seen.filter((e) => e.data.agentId === id && re.test(e.type)).at(-1);
        for (const a of ids('agents').map((i) => fw.registry.agents.get(i)!)) if (a.orgId === org && a.status !== 'revoked') { const room = last(a.id, /^agent\.room_verified$/), off = last(a.id, /^agent\.not_isolated$/), any = last(a.id, /^(decision|execution|exec\.rejected|request\.replayed|agent\.(not_isolated|room_verified|room_refused|outbound)|session\.opened)$/); const t = (e: any) => (e ? new Date(e.ts).toISOString() : null);
          agents.push({ org, agentId: a.id, name: a.name, status: a.status, lastActivity: t(any), lastVerifiedRoom: t(room), lastOldKeyUse: t(last(a.id, /^agent\.legacy_key_used$/) ?? seen.filter((e) => e.data.agentId === a.id && e.data.code === 'LEGACY_KEY_REFUSED').at(-1)), lastOutside: off ? { at: t(off), place: off.data.place } : null, todo: room && (!off || seen.indexOf(off) < seen.indexOf(room)) ? 'nothing: it works in an agent room' : any ? 'move it into an agent room: docs/platform/AGENT_ROOM.md, part "Moving existing agents"' : 'not used yet: start it in an agent room' }); }
      }
      out({ agentsToMove: agents.filter((a: any) => a.todo.startsWith('move')).length, agents }); fw.close(); break;
    }
    case 'anchor-status': {
      const d = new Db({ path: dbPath(), readOnly: true }); const g = new RollbackGuard(d, { anchorDir: anchorDir() });
      out({ dir: anchorDir(), dirProblem: checkAnchorDir(anchorDir(), false), report: g.report(), events: g.events() }); g.closeAnchor(); d.close(); break;
    }
    case 'backup': {
      const dest = flag('to'); if (!dest) throw new Error('usage: backup --to <new file>');
      if (path.dirname(path.resolve(dest)) === anchorDir()) throw new Error('do not write backups into the anchor directory');
      const b = open();
      const kf = backupKey(); const key = kf ? readBackupKey(kf) : undefined; if (key && fs.existsSync(dest)) { b.close(); throw new Error('backup destination already exists; refusing to overwrite'); }
      const plain = key ? `${path.resolve(dbPath())}.sealing-${process.pid}` : dest;       // the readable copy stays beside the live database, never at the destination
      try {
        const r = await backupDatabase(b.db, plain); b.close();
        const v = verifyDatabase(plain, loadSigningKey(), { anchorDir: anchorDir(), keyring: kr() }); if (key && v.ok) sealFile(plain, dest, key);
        out({ backup: dest, encrypted: !!key, bytes: r.bytes, verified: v.ok, report: v }); process.exitCode = v.ok ? 0 : 2;
      } finally { if (key) for (const s of ['', '-wal', '-shm']) fs.rmSync(plain + s, { force: true }); }
      break;
    }
    case 'restore': {       // STOP every AIF process first. Copies the backup into place (atomic rename) and runs the lockdown in one step.
      const given = flag('from'); if (!given) throw new Error('usage: restore --from <backup file>');
      let from = given; const opened = `${path.resolve(dbPath())}.opening-${process.pid}`;
      if (isSealed(given)) { const kf = backupKey(); if (!kf) throw new SealedBackupError('this backup is encrypted: set AIF_BACKUP_KEY_FILE (or --backup-key-file)'); openSealed(given, opened, readBackupKey(kf)); from = opened; }
      try {
      const integrity = verifyDatabase(from, loadSigningKey(), { anchorDir: anchorDir(), allowStale: true, keyring: kr() });
      if (!integrity.ok) { out({ refused: 'the backup does not verify (integrity, schema or signatures)', report: integrity }); process.exitCode = 2; break; }
      const target = dbPath(); const tmp = `${target}.restoring-${process.pid}`;
      fs.copyFileSync(from, tmp); fs.chmodSync(tmp, 0o600);
      const fd = fs.openSync(tmp, 'r+'); fs.fsyncSync(fd); fs.closeSync(fd);
      for (const s of ['-wal', '-shm']) fs.rmSync(target + s, { force: true });
      fs.renameSync(tmp, target);
      const b = open(true); const before = b.restoreState();
      const lock = postRestoreLockdown(b, Date.now()); const after = b.restoreState(); b.close();
      out({ restored: target, from: given, freshnessBefore: before.status, lockdown: lock, freshnessAfter: after.status, next: 'reconcile downstream systems for the gap period; settle every UNKNOWN operation and close every payment history gap with evidence (docs/platform/IDEMPOTENCY.md), then lift each organization\'s kill switch' });
      } finally { for (const s of ['', '-wal', '-shm']) fs.rmSync(opened + s, { force: true }); }
      break;
    }
    case 'lockdown': {      // run on a database that was RESTORED / copied / is unanchored, before it serves anything
      const b = open(true); const before = b.restoreState();
      out({ freshnessBefore: before, lockdown: postRestoreLockdown(b, Date.now()), freshnessAfter: b.restoreState().status, next: 'reconcile downstream systems for the gap period; settle every UNKNOWN operation and close every payment history gap with evidence (docs/platform/IDEMPOTENCY.md), then lift each organization\'s kill switch' }); b.close(); break;
    }
    case 'bootstrap': case 'add-admin': case 'set-password': case 'issue-token': case 'issue-ticket': case 'revoke-tokens': case 'reset-second-factor': {
      const b = open(); const key = loadSigningKey(); const fw = new Firewall({ signingKey: key, keyring: kr(), backend: b });
      const hasher = new PasswordHasher(); const auth = new AdminAuth(fw, key, { hasher });
      try {
        const org = need('org'), user = need('user');
        if (cmd === 'bootstrap') { await auth.bootstrap({ orgId: org, orgName: flag('org-name') ?? org, userId: user, password: await readPassword() }); out({ bootstrapped: org, superAdmin: user, next: 'log in with POST /v1/auth/login' }); }
        else if (cmd === 'add-admin') { await auth.addUserCli({ orgId: org, userId: user, role: need('role') as Role, password: await readPassword() }); out({ created: user, org, role: flag('role') }); }
        else if (cmd === 'set-password') out({ passwordSet: user, tokensRevoked: await auth.setPasswordCli(org, user, await readPassword()) });
        else if (cmd === 'issue-token') {
          const days = Number(flag('ttl-days') ?? '30'); const t = auth.issueApiToken(org, user, flag('label') ?? 'cli', days * 86_400_000);
          out({ token: t.token, tokenId: t.tokenId, expiresAt: new Date(t.expiresAt).toISOString(), warning: 'shown ONCE; only its hash is stored. Keep it in a secret manager; revoke with revoke-tokens or POST /v1/auth/tokens/<id>/revoke' });
        } else if (cmd === 'issue-ticket') {     // for whoever administers this computer: the launcher's one-time ticket, written to a private file
          const f = path.resolve(need('out')); const t = fw.issueAgentTicket(user, org, need('session')); fs.rmSync(f, { force: true }); fs.writeFileSync(f, t.ticket, { mode: 0o600, flag: 'wx' }); out({ ticketFile: f, ticketId: t.ticketId, expiresAt: new Date(t.expiresAt).toISOString(), note: 'one use' });
        } else if (cmd === 'reset-second-factor') out({ secondFactorRemoved: auth.resetSecondFactorCli(org, user), user, org, note: 'every sign-in of this user has ended; the password stays' });
        else out({ revoked: auth.revokeAllCli(org, user), user, org });
      } finally { await hasher.close(); fw.close(); }
      break;
    }
    case 'keys': {          // Session 3: key custody is the keyring directory, administered here, never through the HTTP admin API
      const dir = flag('dir') ?? process.env.AIF_KEYRING_DIR; if (!dir) throw new Error('set AIF_KEYRING_DIR (or --dir <directory>)');
      const sub = rest[0]; const purpose = flag('purpose') as KeyPurpose;
      if (sub === 'init') { const kr = Keyring.init(dir, { includeLegacyKey: has('include-legacy-key') ? loadSigningKey() : undefined }); out({ initialized: dir, keys: kr.describe() }); }
      else if (sub === 'status') { const kr = Keyring.load(dir); out({ recovery: kr.recovery, keys: kr.describe() }); }
      else if (sub === 'add') { const k = Keyring.load(dir).addPurpose(purpose); out({ added: purpose, active: k.kid, note: 'decisions made before this moment are no longer accepted: approve again' }); }
      else if (sub === 'rotate') { const kr = Keyring.load(dir); const k = kr.rotate(purpose); out({ rotated: purpose, active: k.kid }); }
      else if (sub === 'revoke') { const kr = Keyring.load(dir); kr.revoke(String(flag('kid')), String(flag('reason') ?? '')); out({ revoked: flag('kid') }); }
      else if (sub === 'compromise') { const kr = Keyring.load(dir); const since = flag('since'); out(kr.compromise(purpose, String(flag('reason') ?? ''), since ? Date.parse(since) : undefined)); }
      else if (sub === 'repair') out({ repaired: Keyring.repair(dir, purpose, String(flag('keep'))) });
      else throw new Error('usage: cli.ts keys <init [--include-legacy-key]|status|add --purpose approval|rotate --purpose P|revoke --kid K --reason R|compromise --purpose P --reason R [--since ISO]|repair --purpose P --keep KID> [--dir D]');
      break;
    }
    default: console.error('usage: cli.ts <migrate|status|verify [--allow-stale]|agent-report|anchor-status|backup --to FILE|restore --from FILE|lockdown|bootstrap --org O --user U [--org-name N]|add-admin --org O --user U --role R|set-password --org O --user U|issue-token --org O --user U [--label L] [--ttl-days N]|issue-ticket --org O --user U --session S --out FILE|revoke-tokens --org O --user U|reset-second-factor --org O --user U> [--db FILE] [--password-file F]'); process.exitCode = 1;
  }
}
main().catch((e) => { console.error('error:', e.message); process.exit(1); });
