// Session 3 profiling: time spent in each rollback-guard hook and in the main COMMIT during the benchmark.
const R = process.env.AIF_REPO!;
const { RollbackGuard } = await import(R + '/src/sqlite/anchor.ts');
const { Db } = await import(R + '/src/sqlite/db.ts');
const st: Record<string, { n: number; ms: number }> = {};
const wrap = (proto: any, m: string, label = m) => { const o = proto[m]; proto[m] = function (...a: any[]) { const t = performance.now(); try { return o.apply(this, a); } finally { const s = (st[label] ??= { n: 0, ms: 0 }); s.n++; s.ms += performance.now() - t; } }; };
for (const m of ['check', 'prepare', 'finalizeNow', 'report']) wrap(RollbackGuard.prototype, m);
wrap(Db.prototype, 'flushGroup'); wrap(Db.prototype, 'tx', 'Db.tx(all depths)');
process.on('exit', () => { for (const [k, s] of Object.entries(st)) console.error(k.padEnd(20), 'n', String(s.n).padStart(6), 'total ms', s.ms.toFixed(0).padStart(6), 'avg ms', (s.ms / s.n).toFixed(3)); });
process.argv.splice(2, 0, ...process.argv.splice(2));
await import(R + '/bench/latency-s2.ts');
