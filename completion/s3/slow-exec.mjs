// Session 3 profiling (preload with NODE_OPTIONS=--import): logs SQLite exec() calls slower than 15 ms, per process.
import { DatabaseSync } from 'node:sqlite';
const o = DatabaseSync.prototype.exec; const agg = {};
DatabaseSync.prototype.exec = function (sql) { const t = performance.now(); try { return o.call(this, sql); } finally { const ms = performance.now() - t; const k = sql.slice(0, 30); const a = (agg[k] ??= { n: 0, slow: 0, ms: 0, max: 0 }); a.n++; a.ms += ms; a.max = Math.max(a.max, ms); if (ms > 15) a.slow++; } };
process.on('exit', () => { const top = Object.entries(agg).filter(([, a]) => a.slow > 0 || a.max > 5).map(([k, a]) => `${k.padEnd(30)} n=${a.n} slow>15ms=${a.slow} max=${a.max.toFixed(1)} total=${a.ms.toFixed(0)}`); if (top.length) process.stderr.write(`[pid ${process.pid}]\n` + top.join('\n') + '\n'); });
