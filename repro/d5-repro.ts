/**
 * D-5 reproduction: N processes create the SAME brand-new database file at the same instant (barrier), R rounds.
 *   node --no-warnings repro/d5-repro.ts <coreDir> [processes=8] [rounds=30] [mode=db|backend]
 *   mode db      -> each process runs `new Db({ path, busyTimeoutMs: 20000 })` (the constructor that failed)
 *   mode backend -> each process runs openSqliteBackend (constructor + migrations + rollback anchor)
 * Prints failures with their error and how long the failing call took (a failure far below the 20 s busy timeout means
 * SQLite returned SQLITE_BUSY WITHOUT waiting on the lock).
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const core = path.resolve(process.argv[2] ?? '.'); const N = Number(process.argv[3] ?? 8); const R = Number(process.argv[4] ?? 30); const mode = process.argv[5] ?? 'db';
const child = `
const fs = await import('node:fs'); const [p, go, mode, core] = process.argv.slice(1);
const { Db } = await import(core + '/src/sqlite/db.ts'); const sq = mode === 'backend' ? await import(core + '/src/sqlite/index.ts') : null;
process.stdout.write('READY\\n'); while (!fs.existsSync(go)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
const t0 = performance.now();
try { const h = mode === 'backend' ? sq.openSqliteBackend({ path: p, key: 'd5-repro-signing-key-0123456789abcdef', busyTimeoutMs: 20000 }) : new Db({ path: p, busyTimeoutMs: 20000 });
  const jm = (mode === 'backend' ? h.db : h).raw.prepare('PRAGMA journal_mode').get().journal_mode; h.close(); console.log('RESULT ' + JSON.stringify({ ok: true, ms: performance.now() - t0, jm }));
} catch (e) { console.log('RESULT ' + JSON.stringify({ ok: false, ms: performance.now() - t0, error: String(e.message).slice(0, 80), errcode: e.errcode ?? e.code })); }`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-d5-')); process.env.AIF_ANCHOR_DIR = path.join(tmp, 'anchors');
let failedRounds = 0, failures = 0; const errors = new Map<string, number[]>(); const modes = new Map<string, number>();
for (let r = 0; r < R; r++) {
  const p = path.join(tmp, `r${r}.db`), go = path.join(tmp, `go${r}`);
  const ps = Array.from({ length: N }, () => { const c = spawn(process.execPath, ['--no-warnings', '--input-type=module', '-e', child, p, go, mode, core], { stdio: ['ignore', 'pipe', 'pipe'], env: process.env }); let out = ''; c.stdout.on('data', (d) => (out += d)); return { c, get out() { return out; }, done: new Promise((res) => c.on('exit', res)) }; });
  while (!ps.every((x) => x.out.includes('READY'))) await new Promise((res) => setTimeout(res, 2));
  fs.writeFileSync(go, 'go'); await Promise.all(ps.map((x) => x.done));
  const rs = ps.map((x) => JSON.parse(x.out.split('\n').find((l) => l.startsWith('RESULT '))!.slice(7)));
  const bad = rs.filter((x) => !x.ok); if (bad.length) failedRounds++; failures += bad.length;
  for (const b of bad) { const k = `${b.error} (${b.errcode})`; errors.set(k, [...(errors.get(k) ?? []), Math.round(b.ms)]); }
  for (const g of rs.filter((x) => x.ok)) modes.set(g.jm, (modes.get(g.jm) ?? 0) + 1);
}
console.log(`core=${core} mode=${mode} processes=${N} rounds=${R}`);
console.log(`failed rounds: ${failedRounds}/${R}; failed opens: ${failures}/${N * R}; journal modes after open: ${JSON.stringify([...modes])}`);
for (const [k, ms] of errors) console.log(`  ${ms.length} x "${k}"  elapsed ms: min ${Math.min(...ms)} max ${Math.max(...ms)}`);
fs.rmSync(tmp, { recursive: true, force: true });
