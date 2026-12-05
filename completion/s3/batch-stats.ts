// Session 3 profiling: group-commit batch sizes and time inside flushes during the benchmark.
const R = process.env.AIF_REPO!;
const { Db } = await import(R + '/src/sqlite/db.ts');
const sizes: number[] = []; let inFlush = 0;
const o = (Db.prototype as any).flushGroup;
(Db.prototype as any).flushGroup = function () { sizes.push(this.queue.length); const t = performance.now(); try { return o.call(this); } finally { inFlush += performance.now() - t; } };
const t0 = performance.now();
process.on('exit', () => { const s = sizes.filter((x) => x > 0).sort((a, b) => a - b); const sum = s.reduce((a, b) => a + b, 0); console.error(JSON.stringify({ batches: s.length, fns: sum, avg: +(sum / s.length).toFixed(2), p50: s[Math.floor(s.length / 2)], p90: s[Math.floor(s.length * 0.9)], max: s[s.length - 1], flushMsTotal: +inFlush.toFixed(0), wallMs: +(performance.now() - t0).toFixed(0), flushMsPerFn: +(inFlush / sum).toFixed(3) })); });
process.argv.splice(2, 0, ...process.argv.splice(2));
await import(R + '/bench/latency-s2.ts');
