// Session 3 profiling hook, loaded in EVERY process via NODE_OPTIONS=--import (so multi-process workers are measured too).
// Measures wall time inside the group-commit flush, the outer COMMIT path and the rollback-guard hooks, plus event-loop delay.
// Instrumentation only: wraps prototypes, changes no behaviour. Output: one JSON line per process on stderr.
import { monitorEventLoopDelay } from 'node:perf_hooks';
const R = process.env.AIF_REPO;
const { RollbackGuard } = await import(R + '/src/sqlite/anchor.ts');
const { Db } = await import(R + '/src/sqlite/db.ts');
const st = {}; const t0 = performance.now(); const h = monitorEventLoopDelay({ resolution: 1 }); h.enable();
const wrap = (proto, m, label = m) => { const o = proto[m]; if (typeof o !== 'function') return; proto[m] = function (...a) { const t = performance.now(); try { return o.apply(this, a); } finally { const s = (st[label] ??= { n: 0, ms: 0 }); s.n++; s.ms += performance.now() - t; } }; };
for (const m of ['check', 'prepare', 'finalizeNow']) wrap(RollbackGuard.prototype, m, 'guard.' + m);
wrap(Db.prototype, 'flushGroup', 'Db.flushGroup');
process.on('exit', () => { const wall = performance.now() - t0; const o = { pid: process.pid, worker: process.argv.includes('--worker'), wallMs: Math.round(wall), eventLoopDelayP99Ms: +(h.percentile(99) / 1e6).toFixed(1) };
  for (const [k, s] of Object.entries(st)) o[k] = { n: s.n, totalMs: Math.round(s.ms), avgMs: +(s.ms / s.n).toFixed(3), shareOfWall: +(s.ms / wall).toFixed(2) };
  process.stderr.write('PROFILE ' + JSON.stringify(o) + '\n'); });
