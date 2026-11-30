/** Helpers for multi-process HTTP tests: start/stop real server processes on one SQLite database. Never leaves processes behind. */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { SECRET } from '../helpers.ts';

const WORKER = path.resolve(import.meta.dirname, '../workers/http-server-worker.ts');
export interface Srv { proc: ChildProcess; base: string; port: number; exited: Promise<number | null>; out: () => string; err: () => string }
const all = new Set<ChildProcess>();
process.on('exit', () => { for (const p of all) try { p.kill('SIGKILL'); } catch { /* gone */ } });

export async function startServer(cfg: Record<string, unknown>, script = WORKER, env?: Record<string, string>): Promise<Srv> {
  const args = script === WORKER ? ['--no-warnings', script, JSON.stringify({ key: SECRET, ...cfg })] : ['--no-warnings', script];
  const proc = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'], env: env ?? process.env }); all.add(proc);
  let out = '', err = ''; proc.stdout!.on('data', (d) => (out += d)); proc.stderr!.on('data', (d) => (err += d));
  const exited = new Promise<number | null>((r) => proc.on('exit', (c) => { all.delete(proc); r(c); }));
  const deadline = Date.now() + 30_000;
  for (;;) {
    const m = /LISTENING (\d+)/.exec(out) ?? /"event":"listening".*?"port":(\d+)/.exec(err);
    if (m) { const port = Number(m[1]); return { proc, base: `http://127.0.0.1:${port}`, port, exited, out: () => out, err: () => err }; }
    if (proc.exitCode !== null || /REFUSED/.test(out)) { await exited; throw Object.assign(new Error('server refused to start: ' + (out + err).slice(0, 400)), { code: proc.exitCode, out, err }); }
    if (Date.now() > deadline) { proc.kill('SIGKILL'); throw new Error('server did not start: ' + err.slice(0, 400)); }
    await new Promise((r) => setTimeout(r, 10));
  }
}
export async function stopAll(ss: Srv[], signal: NodeJS.Signals = 'SIGKILL') { for (const s of ss) if (s.proc.exitCode === null) s.proc.kill(signal); await Promise.all(ss.map((s) => s.exited)); }
export const ledgerLines = (f: string) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
