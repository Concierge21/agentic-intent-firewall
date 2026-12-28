import fs from 'node:fs';
import type { Keyring } from '../keyring.ts';
import { backup } from 'node:sqlite';
import type { Backend } from '../ports.ts';
import { randomId } from '../crypto.ts';
import { argsKey, filedUnder, unclearKey } from '../operations.ts';
import type { ExecState } from '../types.ts';
import { Db } from './db.ts';
import { LATEST, checkSchema, migrate } from './migrations.ts';
import { SqliteApprovals, SqliteAudit, SqliteAuth, SqliteCredentials, SqliteIncidents, SqliteCounters, SqliteDlpPolicies, SqliteOutgoing, SqliteIntents, SqliteLedger, SqliteNotices, SqlitePolicies, SqliteRegistry, SqliteSpendIdem } from './stores.ts';
import { RestoreRecoveryRequired, RollbackGuard, defaultAnchorDir } from './anchor.ts';
import type { FreshnessReport } from './anchor.ts';

export { Db, publishNewDatabaseFile, ensureWal } from './db.ts';
export { MIGRATIONS, LATEST, migrate, checkSchema } from './migrations.ts';
export { RestoreRecoveryRequired, RollbackGuard, defaultAnchorDir, checkAnchorDir, readLineage } from './anchor.ts';
export type { Freshness, FreshnessReport } from './anchor.ts';
export interface SqliteBackend extends Backend { db: Db; guard?: RollbackGuard; restoreState(): FreshnessReport }

export interface OpenOptions {
  path: string; key: Buffer | string;
  /** Session 3: purpose-separated audit signing key (src/keyring.ts). Without it, the legacy single-key format. */
  keyring?: Keyring;
  synchronous?: 'FULL' | 'NORMAL'; readOnly?: boolean; busyTimeoutMs?: number;
  /** Directory of rollback anchors (default: $AIF_ANCHOR_DIR, else ~/.aif/anchors). Must NOT be backed up/restored with the database. */
  anchorDir?: string;
  /**
   * Open a database whose freshness cannot be established (restored, copied, unanchored, anchor missing/corrupt) so that
   * an operator can run postRestoreLockdown(). Enforcement on it stays refused until that recovery has completed.
   * Without this flag such a database is refused at open (RestoreRecoveryRequired).
   */
  recovery?: boolean;
}

/**
 * Persistent backend on node:sqlite (EXPERIMENTAL in Node 22: the API may change and Node prints an ExperimentalWarning).
 * Opening applies pending migrations (unless readOnly). Several processes on the same host may open the same file:
 * WAL + BEGIN IMMEDIATE serialize their writes, and all security-critical state is read fresh inside each transaction.
 * Import this module ONLY when you want SQLite: `src/index.ts` never loads node:sqlite, so in-memory mode stays dependency-free.
 */
export function openSqliteBackend(o: OpenOptions): SqliteBackend {
  const db = new Db({ path: o.path, synchronous: o.synchronous, readOnly: o.readOnly, busyTimeoutMs: o.busyTimeoutMs });
  let guard: RollbackGuard | undefined;
  try {
    if (o.path === ':memory:') { if (!o.readOnly) migrate(db); }                      // nothing on disk to roll back
    else if (o.readOnly) {
      const c = checkSchema(db); if (!c.ok) throw new Error('schema check failed: ' + c.problems.join('; '));
      guard = new RollbackGuard(db, { anchorDir: o.anchorDir ?? defaultAnchorDir(), busyTimeoutMs: o.busyTimeoutMs });   // report only; a read-only handle never enforces
    } else {
      guard = new RollbackGuard(db, { anchorDir: o.anchorDir ?? defaultAnchorDir(), busyTimeoutMs: o.busyTimeoutMs });
      let rep = guard.report();
      if (rep.status === 'NEW') { migrate(db); guard.initNew(); rep = guard.report(); }
      if (rep.status === 'FRESH') { db.guard = guard; migrate(db); guard.completeHistory(); }                   // migrations on an anchored database are guarded writes
      else {
        if (!o.recovery) throw new RestoreRecoveryRequired(rep);
        migrate(db); db.guard = guard;                                                   // recovery mode: every normal write is refused by the guard
      }
    }
  } catch (e) { guard?.closeAnchor(); db.close(); throw e; }
  const fresh: FreshnessReport = { status: 'FRESH', blocked: false, detail: 'in-memory database (no file to roll back)' };
  return {
    kind: 'sqlite', db, guard, readOnly: !!o.readOnly,
    registry: new SqliteRegistry(db), policies: new SqlitePolicies(db), approvals: new SqliteApprovals(db, o.key, o.keyring), audit: new SqliteAudit(db, o.key, o.keyring),
    ledger: new SqliteLedger(db), spend: new SqliteSpendIdem(db), incidents: new SqliteIncidents(db), auth: new SqliteAuth(db), intents: new SqliteIntents(db), counters: new SqliteCounters(db), dlpPolicies: new SqliteDlpPolicies(db), outgoing: new SqliteOutgoing(db), notices: new SqliteNotices(db), credentials: new SqliteCredentials(db),
    tx: (fn) => db.tx(fn), txDurable: (fn) => db.txGroup(fn), close: () => db.close(),
    restoreState: () => (guard ? guard.reportCached() : fresh),   // S3: read-side gate, at most once per event-loop turn
  };
}
/** Factory for `setDefaultBackend`: every new Firewall in the process gets its own private in-memory SQLite database. */
export const sqliteMemoryFactory = (key: Buffer | string): Backend => openSqliteBackend({ path: ':memory:', key });

/** Online, consistent snapshot using SQLite's backup API (safe while the service is running). Refuses to overwrite. */
export async function backupDatabase(db: Db, dest: string): Promise<{ bytes: number }> {
  if (fs.existsSync(dest)) throw new Error('backup destination already exists; refusing to overwrite');
  await backup(db.raw, dest);
  fs.chmodSync(dest, 0o600);
  return { bytes: fs.statSync(dest).size };
}

export interface VerifyReport {
  ok: boolean; integrity: string;
  /** Rollback check against the anchor. A database that is not FRESH fails verification unless allowStale is set (for backup files). */
  freshness: FreshnessReport; schema: { ok: boolean; problems: string[]; latest: number; pending: number[] };
  orgs: Array<{ orgId: string; auditOk: boolean; auditEntries: number; auditHead?: string; policyOk: boolean; reason?: string }>;
  executions: { unknown: number; executing: number; pending: number };
}
/** Verifies a database or backup WITHOUT modifying it: SQLite integrity, migration checksums, every org's audit chain and policy chain. */
export function verifyDatabase(path: string, key: Buffer | string, opts: { anchorDir?: string; allowStale?: boolean; keyring?: Keyring } = {}): VerifyReport {
  const b = new Db({ path, readOnly: true });
  const g = new RollbackGuard(b, { anchorDir: opts.anchorDir ?? defaultAnchorDir() });
  try {
    const integrity = String((b.get<Record<string, any>>('PRAGMA integrity_check') ?? {}).integrity_check ?? 'unknown');
    const schema = checkSchema(b);
    // An OLDER schema (some trailing migrations not yet applied, nothing edited or unknown) is what a backup taken before an
    // upgrade looks like: acceptable with allowStale (it is migrated on restore), never as the current database.
    const pending = schema.problems.length > 0 && schema.problems.every((x) => /^migration \d+ not applied$/.test(x)) && !schema.problems.includes('migration 1 not applied')
      ? schema.problems.map((x) => Number(x.split(' ')[1])) : [];
    const schemaUsable = schema.ok || pending.length > 0;
    const audit = new SqliteAudit(b, key, opts.keyring), policies = new SqlitePolicies(b);
    const orgIds = schemaUsable ? b.all<Record<string, any>>('SELECT DISTINCT org_id FROM audit UNION SELECT id FROM orgs').map((r) => String(r.org_id ?? r.id)) : [];
    const orgs = orgIds.map((orgId) => { const v = audit.verify(orgId); return { orgId, auditOk: v.ok, auditEntries: v.checked, auditHead: audit.head(orgId)?.hash, policyOk: policies.verify(orgId), reason: v.reason }; });
    const n = (s: string) => schemaUsable ? Number(b.get<Record<string, any>>(`SELECT COUNT(*) AS n FROM executions WHERE state=?`, s)?.n ?? 0) : 0;
    const freshness = g.report();
    return { ok: integrity === 'ok' && (schema.ok || (!!opts.allowStale && pending.length > 0)) && orgs.every((o) => o.auditOk && o.policyOk) && (opts.allowStale || freshness.status === 'FRESH'), integrity, freshness, schema: { ...schema, latest: LATEST, pending }, orgs, executions: { unknown: n('UNKNOWN'), executing: n('EXECUTING'), pending: n('PENDING') } };
  } finally { g.closeAnchor(); b.close(); }
}

/** Brings the operations of an older copy up to what the history outside it knows. Runs before unused authorizations expire: one that is unused here may have run since. */
function takeOverHistory(b: SqliteBackend, now: number): { taken: number; gaps: number } {
  let contradicts = ''; const { entries, missing: lost } = b.guard ? b.guard.history() : { entries: [], missing: 'this database has no anchor' }; const db = b.db, l = b.ledger; let taken = 0, gaps = 0;
  const known = (org: string) => db.get('SELECT 1 AS x FROM orgs WHERE id=?', org) !== undefined;
  for (const e of entries) {
    if ('gap' in e) {
      if (!known(e.gap.orgId)) continue; const here = l.gaps(e.gap.orgId).find((g) => g.id === e.gap.id);
      if (!here) l.openGap(e.gap); else if (here.closedAt === undefined && e.gap.closedAt !== undefined) l.closeGap(e.gap.orgId, e.gap.id, e.gap.closedBy!, e.gap.evidence!, e.gap.closedAt);
      continue;
    }
    const o = e.operation; if (!known(o.orgId)) continue;
    const here = l.operationOf(o.executionId), to = o.state === 'OPEN' ? 'UNKNOWN' as const : o.state;          // it was under way when this history ends
    if (!here) { if (to === 'NOT_SENT') continue; const s = b.registry.tool(o.orgId, o.tool); l.addOperation({ ...o, state: to }, s ? filedUnder(s, o) : [argsKey(o.tool, o.detailsHash), unclearKey(undefined, o.amount)]); taken++; }
    else if (here.state !== to && !(o.state === 'OPEN' && here.state !== 'OPEN')) {
      const x = l.get(o.executionId); const go = (s: ExecState, from: ExecState[], sent = true) => l.transition(o.executionId, s, from, o.updatedAt, 'taken over from the history outside the database', !sent);
      if (x && x.state !== 'SUCCEEDED' && x.state !== 'FAILED') {
        if (to === 'NOT_SENT') go('FAILED', ['PENDING'], false);
        else {
          if (x.state === 'PENDING') l.begin(x.id, x.authorizedAt);
          if (to === 'UNKNOWN' || to === 'NOT_DONE') go('UNKNOWN', ['EXECUTING']);
          if (to === 'DONE') go('SUCCEEDED', ['EXECUTING', 'UNKNOWN']); else if (to === 'NOT_DONE') go('FAILED', ['UNKNOWN']); else if (to === 'REFUSED') go('FAILED', ['EXECUTING']);
        }
      } else if (!l.moveOperation(o.executionId, to, o.updatedAt) && to === 'NOT_DONE') { l.moveOperation(o.executionId, 'UNKNOWN', o.updatedAt); l.moveOperation(o.executionId, to, o.updatedAt); }
      const got = l.operationOf(o.executionId)!.state; if (got === to) taken++; else contradicts = `operation ${o.executionId} is ${got} in the restored database and ${to} in the history outside it`;
    }
    if (o.answer) l.operationAnswered(o.executionId, o.answer);
    for (const r of e.evidence.slice(l.evidenceOf(o.executionId).length)) l.addEvidence(o.executionId, r);
  }
  const missing = [lost, contradicts].filter(Boolean).join('; ');
  if (missing) for (const o of db.all<Record<string, any>>('SELECT id FROM orgs')) {
    const until = Number(db.get<Record<string, any>>('SELECT COALESCE(MAX(ts), 0) AS t FROM audit WHERE org_id=?', o.id)!.t); l.openGap({ id: randomId('gap', 8), orgId: String(o.id), reason: missing.slice(0, 500), knownUntil: until, foundAt: now }); gaps++;
  }
  return { taken, gaps };
}

/**
 * MANDATORY after restoring an OLDER backup. A restored database has forgotten everything that happened after the backup:
 * approvals consumed since then are APPROVED again, idempotency keys are gone, spend is understated, executions are missing.
 * This puts every organization behind the kill switch, revokes every open approval, expires every unused authorization and
 * marks interrupted executions UNKNOWN, all in one transaction, and records it in each org's audit chain.
 * Payments and other operations it has forgotten are taken over from the history outside the database (src/sqlite/anchor.ts). Where that history is not
 * available, the gap is recorded and no payment runs until a person has closed it with evidence (docs/platform/IDEMPOTENCY.md).
 * An operator must then reconcile downstream systems for the gap period before lifting each kill switch.
 */
export function postRestoreLockdown(backend: SqliteBackend, now: number): { orgs: number; approvalsRevoked: number; pendingExpired: number; executingToUnknown: number; adminTokensRevoked: number; agentKeysRevoked: number; operationsTakenOver: number; historyGaps: number } {
  const db = backend.db;
  const run = <T>(fn: () => T): T => (db.guard ? db.recoveryTx(fn, 'restore.lockdown', { at: now }) : db.tx(fn));   // re-anchors THIS file as the authoritative state
  return run(() => {
    const orgs = db.all<Record<string, any>>('SELECT id FROM orgs').map((r) => String(r.id));
    let approvalsRevoked = 0;
    for (const o of orgs) { backend.registry.setOrgSuspended(o, true); approvalsRevoked += backend.approvals.revokeOpen(o); }
    const { taken: operationsTakenOver, gaps: historyGaps } = takeOverHistory(backend, now);
    // What the copy calls unfinished may have been sent since: nobody knows. The approvals are revoked, so none of them is sent now.
    if (db.get("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='approval_notices'")) db.run("UPDATE approval_notices SET state='UNKNOWN', code='RESTORED', updated_at=? WHERE state IN ('PENDING','DELIVERING')", now);
    const pendingExpired = backend.ledger.expirePending(Number.MAX_SAFE_INTEGER).length;
    const executing = backend.ledger.recoverStale(Number.MAX_SAFE_INTEGER, now);
    // Batch 3: an older copy has also forgotten every admin-token revocation made after it was taken, so EVERY admin token
    // (login session or CLI token) is revoked: everyone must authenticate again. (Password changes and credential disabling made
    // after the backup are forgotten too and are NOT undone here: see HANDOFF, restore procedure.)
    const hasTokens = db.get("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='admin_tokens'") !== undefined;
    const adminTokensRevoked = hasTokens ? db.run("UPDATE admin_tokens SET revoked_at=MAX(?, created_at), revoked_by='system:restore-lockdown' WHERE revoked_at IS NULL", now) : 0;
    // Session 3 (criterion 6): the copy has also forgotten agent-key rotations and revocations made after it was taken, so a key
    // that was rotated away (or revoked as compromised) would be accepted again. Every agent key is invalidated (it can never
    // match again) and every epoch bumped: an administrator must re-issue each agent's key (rotateAgentKey) before it works.
    const agentKeysRevoked = db.run("UPDATE agents SET key_hash='restore-revoked:' || id, epoch=epoch+1 WHERE key_hash NOT LIKE 'restore-revoked:%'");
    // An older copy has forgotten which tickets, credentials and proofs were used or revoked since: none of them counts any more, and time starts here
    const has11 = db.get("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='agent_credentials'") !== undefined;
    if (has11) for (const o of orgs) { backend.credentials.dropTickets({ orgId: o }, now); backend.credentials.revoke({ orgId: o }, 'restored from backup', now); backend.credentials.setTime(o, now); }
    for (const o of orgs) backend.audit.append(o, 'admin.restore.lockdown', 'restore', { note: 'database restored from backup: kill switch ON, open approvals revoked, unused authorizations expired, interrupted executions marked UNKNOWN, every admin token revoked, every agent key invalidated (re-issue each). Operations made since were taken over from the history outside the database; where that was not possible a gap is on record and payments wait until it is closed with evidence. Reconcile downstream systems and re-check administrator passwords changed since the backup before lifting.', approvalsRevoked, pendingExpired, executingToUnknown: executing.length, adminTokensRevoked, agentKeysRevoked, operationsTakenOver, historyGaps }, now);
    return { orgs: orgs.length, approvalsRevoked, pendingExpired, executingToUnknown: executing.length, adminTokensRevoked, agentKeysRevoked, operationsTakenOver, historyGaps };
  });
}
