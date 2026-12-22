/**
 * "Only one of these may run" locks, held by the operating system. An exclusive SQLite transaction on a small lock file is
 * released by the OS the moment its process ends, however it ends, so there is no stale-lock or reused-pid problem.
 */
import { DatabaseSync } from 'node:sqlite';
export interface Lock { release(): void }
export function acquireLock(file: string): Lock | null {
  const db = new DatabaseSync(file);
  try { db.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE'); } catch (e) { db.close(); if (/locked|busy/i.test((e as Error).message)) return null; throw e; }
  return { release: () => { try { db.exec('ROLLBACK'); } catch { /* already gone */ } db.close(); } };
}
export async function waitLock(file: string, ms: number): Promise<Lock | null> {
  const end = Date.now() + ms;
  for (;;) { const l = acquireLock(file); if (l || Date.now() > end) return l; await new Promise((r) => setTimeout(r, 150)); }
}
