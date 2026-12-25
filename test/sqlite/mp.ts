import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world } from '../helpers.ts';

export const WORKER = path.resolve(import.meta.dirname, '../workers/worker.ts');
export const tmpDb = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aif-')), 'aif.db');

const begins = (l: string, prefix: string | string[]) => [prefix].flat().some((x) => l.startsWith(x));
export interface Proc { child: ChildProcess; lines: string[]; waitLine(prefix: string | string[], ms?: number): Promise<string>; result(ms?: number): Promise<any>; exited: Promise<number | null> }
export function startWorker(cfg: Record<string, unknown>): Proc {
  const child = spawn(process.execPath, ['--no-warnings', WORKER, JSON.stringify(cfg)], { stdio: ['ignore', 'pipe', 'pipe'] });
  const lines: string[] = []; const waiters: Array<{ prefix: string | string[]; res: (l: string) => void }> = []; let buf = ''; let err = '';
  child.stdout!.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); lines.push(l); for (const w of [...waiters]) if (begins(l, w.prefix)) { waiters.splice(waiters.indexOf(w), 1); w.res(l); } } });
  child.stderr!.on('data', (d) => { err += d; });
  const exited = new Promise<number | null>((res) => child.on('exit', (code) => res(code)));
  const waitLine = (prefix: string | string[], ms = 30_000) => new Promise<string>((res, rej) => {
    const hit = lines.find((l) => begins(l, prefix)); if (hit) return res(hit);
    const t = setTimeout(() => rej(new Error(`worker never printed '${prefix}'. stdout=${lines.join(' | ')} stderr=${err.slice(0, 500)}`)), ms);
    waiters.push({ prefix, res: (l) => { clearTimeout(t); res(l); } });
  });
  return { child, lines, waitLine, exited, result: async (ms = 60_000) => JSON.parse((await waitLine('RESULT ', ms)).slice(7)) };
}
/** Starts N workers, waits until ALL are ready, then releases them at the same instant (tight barrier). */
export async function race(cfgs: Array<Record<string, unknown>>): Promise<any[]> {
  const goFile = path.join(path.dirname(String(cfgs[0].path)), 'go-' + Math.random().toString(36).slice(2));
  const ps = cfgs.map((c) => startWorker({ ...c, goFile }));
  await Promise.all(ps.map((p) => p.waitLine('READY')));
  fs.writeFileSync(goFile, 'go');
  const out = await Promise.all(ps.map((p) => p.result()));
  await Promise.all(ps.map((p) => p.exited));
  return out;
}

/**
 * race(), but no payment ends before EVERY worker has either been answered or has begun to pay. Whatever is allowed to overlap
 * therefore does overlap, on a slow computer too. `paying`: payments under way at that one moment; `answered`: answers given while they were.
 */
export async function raceHeld(cfgs: Array<Record<string, unknown>>): Promise<{ paying: number; answered: any[]; results: any[] }> {
  const dir = path.dirname(String(cfgs[0].path)), id = Math.random().toString(36).slice(2), goFile = path.join(dir, 'go-' + id), payFile = path.join(dir, 'pay-' + id);
  const ps = cfgs.map((c) => startWorker({ timeoutMs: 60_000, ...c, goFile, payFile }));
  try {
    await Promise.all(ps.map((p) => p.waitLine('READY')));
    fs.writeFileSync(goFile, 'go');
    const first = await Promise.all(ps.map((p) => p.waitLine(['PAYING', 'RESULT '])));
    const answered = first.filter((l) => l.startsWith('RESULT ')).map((l) => JSON.parse(l.slice(7)));
    fs.writeFileSync(payFile, 'pay');
    const results = await Promise.all(ps.map((p) => p.result())); await Promise.all(ps.map((p) => p.exited));
    return { paying: cfgs.length - answered.length, answered, results };
  } finally { for (const p of ps) if (p.child.exitCode === null) p.child.kill('SIGKILL'); }
}

/** The standard test world on a FILE database with the REAL clock (child processes cannot share a fake clock). */
export const mpWorld = (extra: Record<string, unknown> = {}) => {
  const p = tmpDb(); const backend = openSqliteBackend({ path: p, key: SECRET, busyTimeoutMs: 20_000 });
  return Object.assign(world({ ...extra, fw: { ...(extra.fw as object), now: () => Date.now(), backend } } as any), { path: p, backend });
};
export type MW = ReturnType<typeof mpWorld>;
export const base = (w: MW, sessionId: string) => ({ path: w.path, key: SECRET, apiKey: w.apiKey, sessionId });
