// Session 3 profiling: time and count per SQL statement over the benchmark workload (sqlite, concurrency from argv).
const R = process.env.AIF_REPO!;
const { Db } = await import(R + '/src/sqlite/db.ts');
const stat: Record<string, { n: number; ms: number }> = {};
for (const m of ['get', 'all', 'run'] as const) {
  const o = (Db.prototype as any)[m];
  (Db.prototype as any)[m] = function (sql: string, ...p: any[]) { const t = performance.now(); try { return o.call(this, sql, ...p); } finally { const k = m + ' ' + sql.replace(/\s+/g, ' ').slice(0, 110); const s = (stat[k] ??= { n: 0, ms: 0 }); s.n++; s.ms += performance.now() - t; } };
}
process.on('exit', () => { const tot = Object.values(stat).reduce((a, s) => a + s.ms, 0); console.error('TOTAL sql ms', tot.toFixed(0)); for (const [k, s] of Object.entries(stat).sort((a, b) => b[1].ms - a[1].ms).slice(0, 22)) console.error(s.ms.toFixed(0).padStart(6), String(s.n).padStart(7), k); });
process.argv.splice(2, 0, ...process.argv.splice(2));
await import(R + '/bench/latency-s2.ts');
