// Session 3 profiling: which call sites start durable (top-level, writing) transactions outside group commit.
const R = process.env.AIF_REPO!;
const { RollbackGuard } = await import(R + '/src/sqlite/anchor.ts');
const sites: Record<string, number> = {};
const o = RollbackGuard.prototype.prepare;
RollbackGuard.prototype.prepare = function () {
  const st = new Error().stack!.split('\n').map((l) => l.trim()).filter((l) => /src\/(gateway|containment|sqlite\/stores|audit|registry)\.ts|bench\//.test(l)).slice(0, 3).map((l) => l.replace(/^at /, '').replace(/\(.*\/((src|bench)\/[^:]+):(\d+).*\)/, '$1:$3')).join(' < ');
  sites[st] = (sites[st] ?? 0) + 1; return o.call(this);
};
process.on('exit', () => { for (const [k, n] of Object.entries(sites).sort((a, b) => b[1] - a[1]).slice(0, 15)) console.error(String(n).padStart(6), k); });
process.argv.splice(2, 0, ...process.argv.splice(2));
await import(R + '/bench/latency-s2.ts');
