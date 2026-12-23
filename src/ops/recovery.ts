/**
 * Platform v1: recovery points. A file that exists is UNVERIFIED. It becomes VERIFIED only after a restore into a throwaway
 * directory produced a database that opens, passes every integrity check, REFUSES the credentials that were valid when it was
 * taken, and enforces again after an operator re-issues a key. There is no function here that writes to the live database.
 */
import { agentIn } from '../owner/protocol.ts';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { backupDatabase, openSqliteBackend, postRestoreLockdown, verifyDatabase } from '../sqlite/index.ts';
import type { SqliteBackend } from '../sqlite/index.ts';
import { Firewall, SimulatedAdapter } from '../index.ts';
import { hashOf } from '../crypto.ts';
import type { Keyring } from '../keyring.ts';
import { openSealed, sealFile } from '../sealed-backup.ts';

export interface Manifest { id: string; at: number; file: string; bytes: number; sha256: string; auditHeads: Array<{ orgId: string; entries: number; head: string }>; uncertainExecutions: number; trustBoundary: 'same-host'; needs: string[]; manifestHash: string }
export const fileSha = (p: string): string => createHash('sha256').update(fs.readFileSync(p)).digest('hex');
export const TARGETS = { rpoMs: 24 * 3_600_000, rtoMs: 15 * 60_000 };

export async function createPoint(b: SqliteBackend, key: string, dir: string, now: number, keyring?: Keyring, seal?: Buffer): Promise<Manifest> {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  // an ISO-style id, not a bare millisecond number: the DLP reads about 10% of those as card numbers
  const id = `rp-${new Date(now).toISOString().replace(/[-:.]/g, '').toLowerCase()}`; const work = seal ? fs.mkdtempSync(path.join(dir, 'work-')) : dir, plain = path.join(work, `${id}.db`), file = seal ? path.join(dir, `${id}.aifbak`) : plain;
  try {
  const { bytes } = await backupDatabase(b.db, plain);
  const v = verifyDatabase(plain, key, { keyring, allowStale: true, anchorDir: fs.mkdtempSync(path.join(os.tmpdir(), 'aif-rp-anchor-')) });
  if (!v.ok) throw new Error('snapshot failed verification');
  if (seal) sealFile(plain, file, seal);
  const m = { id, at: now, file: path.basename(file), bytes, sha256: fileSha(file), auditHeads: v.orgs.map((o) => ({ orgId: o.orgId, entries: o.auditEntries, head: o.auditHead ?? '' })), uncertainExecutions: v.executions.unknown + v.executions.executing, trustBoundary: 'same-host' as const,
    needs: ['the AIF signing key or keyring (not in the recovery point)', 'a new anchor directory', 'an administrator to lift the kill switch after reconciliation'] };
  const full = { ...m, manifestHash: hashOf(m) };
  fs.writeFileSync(path.join(dir, `${id}.json`), JSON.stringify(full), { mode: 0o600, flag: 'wx' });
  return full;
  } finally { if (seal) fs.rmSync(work, { recursive: true, force: true }); }          // only the folder made above, with the readable copy
}
/** A readable copy of the point at `to`. An encrypted one needs the backup key. */
export function openPoint(src: string, to: string, seal?: Buffer): void { if (!src.endsWith('.aifbak')) return fs.copyFileSync(src, to); if (!seal) throw new Error('the recovery point is encrypted and no backup key was given'); openSealed(src, to, seal); }
export function readPoint(dir: string, id: string): Manifest {
  if (!/^rp-\d{8}t\d{9}z$/.test(id)) throw new Error('invalid recovery point id');
  const m = JSON.parse(fs.readFileSync(path.join(dir, `${id}.json`), 'utf8')) as Manifest; const { manifestHash, ...rest } = m;
  if (hashOf(rest) !== manifestHash) throw new Error('manifest altered');
  return m;
}
export interface RestoreTest { point: string; ok: boolean; steps: Array<{ step: string; ok: boolean }>; durationMs: number; uncertainKept: number }
/** Restores a COPY into a fresh temporary directory. `probe` is a tool-less read of one agent id known to exist at backup time. */
export async function testRestore(dir: string, id: string, key: string, now: number, keyring?: Keyring, seal?: Buffer): Promise<RestoreTest> {
  const t0 = performance.now(); const steps: RestoreTest['steps'] = []; let uncertainKept = 0;
  const step = (s: string, ok: boolean) => { steps.push({ step: s, ok }); return ok; };
  const done = (): RestoreTest => ({ point: id, ok: steps.length >= 8 && steps.every((s) => s.ok), steps, durationMs: Math.round(performance.now() - t0), uncertainKept });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-restore-test-'));
  try {
    const m = readPoint(dir, id); const src = path.join(dir, m.file);
    if (!step('the file hash matches the manifest', fs.existsSync(src) && fileSha(src) === m.sha256)) return done();
    const db = path.join(tmp, 'restored.db'); openPoint(src, db, seal);
    const anchorDir = path.join(tmp, 'anchors');
    let refused = false; try { openSqliteBackend({ path: db, key, keyring, anchorDir }).close(); } catch { refused = true; }
    step('a restored copy is refused without the recovery procedure', refused);
    const b = openSqliteBackend({ path: db, key, keyring, anchorDir, recovery: true });
    const lock = postRestoreLockdown(b, now); step('the recovery lockdown ran', lock.orgs > 0);
    const fw = new Firewall({ signingKey: key, keyring, backend: b, now: () => now });
    try {
      const orgs = b.db.all<{ id: string }>('SELECT id FROM orgs').map((o) => o.id);
      step('every organization is behind the kill switch', orgs.every((o) => fw.registry.orgs.get(o)?.suspended === true));
      step('no credential from before the backup is valid', Number(b.db.get<any>("SELECT COUNT(*) AS n FROM agents WHERE key_hash NOT LIKE 'restore-revoked:%'")!.n) + Number(b.db.get<any>('SELECT COUNT(*) AS n FROM agent_credentials WHERE revoked_at IS NULL')!.n) + Number(b.db.get<any>('SELECT COUNT(*) AS n FROM agent_tickets WHERE used_at IS NULL AND dropped_at IS NULL')!.n) === 0);
      step('history up to the backup is complete', m.auditHeads.every((h) => { const e = b.db.get<any>('SELECT hash FROM audit WHERE org_id=? AND seq=?', h.orgId, h.entries - 1); return h.entries === 0 || e?.hash === h.head; }) && orgs.every((o) => b.audit.verify(o).ok));
      uncertainKept = Number(b.db.get<any>("SELECT COUNT(*) AS n FROM executions WHERE state='UNKNOWN'")!.n);
      step('uncertain executions stay UNKNOWN and are not retried', uncertainKept >= m.uncertainExecutions);
      // proof of life: a synthetic organization on the restored database enforces (one allow, one refusal)
      const sim = new SimulatedAdapter('rp'); fw.registerAdapter(sim); fw.registry.createOrg('_restore_probe', 'probe'); fw.registry.addUser('_restore_probe', '_probe_admin', 'ORG_ADMIN');
      fw.registerTool('_probe_admin', '_restore_probe', { name: 'probe_read', kind: 'read', adapter: 'rp', params: {}, outputTrust: 'TRUSTED_SYSTEM' });
      fw.publishPolicy('_probe_admin', '_restore_probe', [], 'probe');
      const a = fw.registerAgent('_probe_admin', '_restore_probe', { name: 'probe', grants: { probe_read: {} } }); const s = fw.openSession({ orgId: '_restore_probe', agentId: a.agentId, userId: '_probe_admin', instruction: 'probe' });
      const probe = agentIn(fw, { ticket: fw.issueAgentTicket('_probe_admin', '_restore_probe', s.id).ticket, now: () => now });
      const yes = await probe.submit({ apiKey: '', sessionId: s.id, tool: 'probe_read', args: {} }); const no = await probe.submit({ apiKey: '', sessionId: s.id, tool: 'probe_other', args: {} });
      step('the restored engine enforces (one allowed, one refused)', yes.status === 'EXECUTED' && no.status === 'DENIED' && sim.calls.length === 1);
    } finally { fw.close(); }
  } catch (e) { step(`restore error: ${(e as Error).name}`, false); }
  finally { fs.rmSync(tmp, { recursive: true, force: true }); }          // only the directory this function created
  return done();
}
