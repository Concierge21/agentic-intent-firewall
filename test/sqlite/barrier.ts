/** Start N copies of a worker script, release them at the same instant, collect their RESULT lines. Never leaves workers behind. */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export async function barrier(worker: string, cfgs: Array<Record<string, unknown>>, killAfterMs = 60_000): Promise<any[]> {
  const goFile = path.join(os.tmpdir(), 'aif-go-' + Math.random().toString(36).slice(2));
  const ps = cfgs.map((cfg) => {
    const c = spawn(process.execPath, ['--no-warnings', worker, JSON.stringify({ ...cfg, goFile })], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = ''; c.stdout!.on('data', (d) => (out += d)); c.stderr!.on('data', (d) => (err += d));
    return { c, out: () => out, err: () => err, exit: new Promise((r) => c.on('exit', r)) };
  });
  const deadline = Date.now() + 30_000;
  while (!ps.every((x) => x.out().includes('READY'))) {
    if (Date.now() > deadline || ps.some((x) => x.c.exitCode !== null)) { ps.forEach((x) => x.c.kill('SIGKILL')); throw new Error('workers not ready: ' + ps.map((x) => x.err()).join(' | ').slice(0, 500)); }
    await new Promise((r) => setTimeout(r, 2));
  }
  fs.writeFileSync(goFile, 'go');
  const timer = setTimeout(() => ps.forEach((x) => x.c.kill('SIGKILL')), killAfterMs);
  await Promise.all(ps.map((x) => x.exit)); clearTimeout(timer); fs.rmSync(goFile, { force: true });
  return ps.map((x) => { const l = x.out().split('\n').find((s) => s.startsWith('RESULT ')); return l ? JSON.parse(l.slice(7)) : { ok: false, error: 'no result: ' + x.err().slice(0, 300) }; });
}
