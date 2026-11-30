/** Start N init-worker processes, release them at the same instant, collect their RESULTs. Never leaves workers behind. */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const WORKER = path.resolve(import.meta.dirname, '../workers/init-worker.ts');
export async function stampede(n: number, cfg: Record<string, unknown>) {
  const goFile = path.join(os.tmpdir(), 'aif-init-go-' + Math.random().toString(36).slice(2));
  const ps = Array.from({ length: n }, () => {
    const c = spawn(process.execPath, ['--no-warnings', WORKER, JSON.stringify({ ...cfg, goFile })], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = ''; c.stdout!.on('data', (d) => (out += d));
    return { c, out: () => out, exit: new Promise((r) => c.on('exit', r)) };
  });
  const deadline = Date.now() + 30_000;
  while (!ps.every((x) => x.out().includes('READY'))) { if (Date.now() > deadline) { ps.forEach((x) => x.c.kill('SIGKILL')); throw new Error('workers not ready'); } await new Promise((r) => setTimeout(r, 2)); }
  fs.writeFileSync(goFile, 'go');
  const timer = setTimeout(() => ps.forEach((x) => x.c.kill('SIGKILL')), 60_000);        // never leave workers behind
  await Promise.all(ps.map((x) => x.exit)); clearTimeout(timer); fs.rmSync(goFile, { force: true });
  return ps.map((x) => { const l = x.out().split('\n').find((s) => s.startsWith('RESULT ')); return l ? JSON.parse(l.slice(7)) : { ok: false, error: 'no result (killed?)' }; });
}

