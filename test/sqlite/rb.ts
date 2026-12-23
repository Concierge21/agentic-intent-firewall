/** Helpers for the Batch 2.1 rollback-protection tests (D-1). Every test uses its OWN anchor directory. */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { backupDatabase, openSqliteBackend } from '../../src/sqlite/index.ts';
import type { SqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world } from '../helpers.ts';
import { tmpDb } from './mp.ts';

export const RB_WORKER = path.resolve(import.meta.dirname, '../workers/rollback-worker.ts');
export const anchorDirTmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'aif-anchor-'));          // created 0700
export const codes = (r: { findings: Array<{ code: string }> }) => r.findings.map((f) => f.code);
export const openAt = (file: string, anchorDir: string, o: Record<string, unknown> = {}) => openSqliteBackend({ path: file, key: SECRET, anchorDir, ...o }) as SqliteBackend;

/** The standard test world on a FILE database with its own anchor directory. */
export const rbWorld = (extra: Record<string, unknown> = {}, anchorDir = anchorDirTmp()) => {
  const p = tmpDb(); const backend = openAt(p, anchorDir);
  return Object.assign(world({ ...extra, fw: { ...(extra.fw as object), backend } } as any), { path: p, backend, anchorDir });
};
export type RW = ReturnType<typeof rbWorld>;

/** A Firewall on another backend, sharing the world's adapters' recorded calls via a fresh pay adapter. */
export const fwOn = (backend: SqliteBackend, w: RW) => {
  const fw = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend });
  const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) });
  fw.registerAdapter(pay); for (const a of [w.crm, w.mail, w.net]) fw.registerAdapter(a);
  return { fw, pay };
};
/** Online backup (the documented way). */
export const snapshot = async (w: RW, dest = w.path + '.bak-' + Math.random().toString(36).slice(2)) => { await backupDatabase(w.backend.db, dest); return dest; };
/** Restore a file over `target` (contents replaced IN PLACE, same inode) after the target's users have stopped. */
export const restoreInPlace = (from: string, target: string) => { for (const s of ['-wal', '-shm']) fs.rmSync(target + s, { force: true }); fs.copyFileSync(from, target); };
export const copyTo = (from: string, to: string) => { for (const s of ['', '-wal', '-shm']) fs.rmSync(to + s, { force: true }); fs.copyFileSync(from, to); return to; };
export const pay = (fw: Firewall, w: RW, sessionId: string, amount: number, idemKey: string, approvalId?: string) =>
  fw.submit({ apiKey: w.apiKey, sessionId, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey: idemKey, approvalId } as any);
/** An approved (not yet used) 750 refund on world w. */
export const approved = async (w: RW, sessionId: string, key = 'k-approve') => {
  const p = await w.refund(sessionId, 750, key); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId!, 'APPROVED', 'ok'); return p.approvalId!;
};
export const anchorFiles = (dir: string) => fs.readdirSync(dir).filter((f) => f.endsWith('.anchor.db'));

/* ---------------- child processes ---------------- */
export function rbWorker(cfg: Record<string, unknown>) {
  const child = spawn(process.execPath, ['--no-warnings', RB_WORKER, JSON.stringify(cfg)], { stdio: ['ignore', 'pipe', 'pipe'] });
  const lines: string[] = []; let buf = ''; let err = ''; const waiters: Array<[string, (l: string) => void]> = [];
  child.stdout!.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); lines.push(l); for (const w of [...waiters]) if (l.startsWith(w[0])) { waiters.splice(waiters.indexOf(w), 1); w[1](l); } } });
  child.stderr!.on('data', (d) => { err += d; });
  const exited = new Promise<number | null>((res) => child.on('exit', (c) => res(c)));
  const waitLine = (prefix: string, ms = 30_000) => new Promise<string>((res, rej) => {
    const hit = lines.find((l) => l.startsWith(prefix)); if (hit) return res(hit);
    const t = setTimeout(() => rej(new Error(`worker never printed '${prefix}'. stdout=${lines.join(' | ')} stderr=${err.slice(0, 600)}`)), ms);
    waiters.push([prefix, (l) => { clearTimeout(t); res(l); }]);
  });
  return { child, exited, waitLine, result: async (ms = 60_000) => JSON.parse((await waitLine('RESULT ', ms)).slice(7)) };
}
/** Start N workers, wait until all are READY, release them together. */
export async function rbRace(cfgs: Array<Record<string, unknown>>): Promise<any[]> {
  const goFile = path.join(os.tmpdir(), 'aif-go-' + Math.random().toString(36).slice(2));
  const ps = cfgs.map((c) => rbWorker({ ...c, goFile }));
  await Promise.all(ps.map((p) => p.waitLine('READY')));
  fs.writeFileSync(goFile, 'go');
  const out = await Promise.all(ps.map((p) => p.result()));
  await Promise.all(ps.map((p) => p.exited)); fs.rmSync(goFile, { force: true });
  return out;
}
export const workerBase = (w: RW, sessionId: string) => ({ key: SECRET, anchorDir: w.anchorDir, apiKey: w.apiKey, sessionId });
