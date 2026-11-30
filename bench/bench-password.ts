/**
 * Argon2id benchmark (Batch 3). Production parameters m=19456 KiB, t=2, p=1, 32-byte output, @noble/hashes 2.4.0.
 *   node --no-warnings bench/bench-password.ts
 * Measures: single hash/verify latency in the worker pool; throughput and latency under concurrency; the event-loop lag the
 * server would see, comparing the worker pool with running argon2idAsync directly on the main thread.
 * A sandbox measurement, NOT a production performance claim: re-measure on the target hardware.
 */
import os from 'node:os';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { OWASP_MIN, PasswordHasher } from '../src/auth/password.ts';

const pct = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };
const fmt = (a: number[]) => `p50 ${pct(a, 50).toFixed(0)} / p95 ${pct(a, 95).toFixed(0)} / max ${Math.max(...a).toFixed(0)} ms`;
async function lagWhile<T>(f: () => Promise<T>): Promise<{ maxLag: number; ms: number }> {
  let maxLag = 0, last = performance.now();
  const iv = setInterval(() => { const n = performance.now(); maxLag = Math.max(maxLag, n - last - 5); last = n; }, 5);
  const t0 = performance.now(); await f(); const ms = performance.now() - t0; clearInterval(iv); return { maxLag, ms };
}
console.log(`environment: node ${process.version}, ${os.cpus().length} vCPU (${os.cpus()[0]?.model.trim()}), ${os.platform()}/${os.arch()}, availableParallelism ${os.availableParallelism()}`);
console.log(`parameters: argon2id v=0x13 m=${OWASP_MIN.m} KiB t=${OWASP_MIN.t} p=${OWASP_MIN.p} dkLen=32 salt=16`);
const h = new PasswordHasher({ maxQueue: 64 });
await h.warm();
const stored = await h.hash('benchmark password one');
const single: number[] = [], verify: number[] = [];
for (let i = 0; i < 10; i++) { let t = performance.now(); await h.hash('benchmark password ' + i); single.push(performance.now() - t); t = performance.now(); await h.verify('benchmark password one', stored); verify.push(performance.now() - t); }
console.log(`sequential (pool of ${(h as any).size} thread(s)): hash ${fmt(single)}; verify ${fmt(verify)}`);
for (const n of [4, 16]) {
  const lat: number[] = [];
  const r = await lagWhile(() => Promise.all(Array.from({ length: n }, async () => { const t = performance.now(); await h.verify('wrong password', stored); lat.push(performance.now() - t); })));
  console.log(`concurrent ${n}: ${(n / (r.ms / 1000)).toFixed(2)} verifications/s; latency ${fmt(lat)}; event-loop max lag ${r.maxLag.toFixed(1)} ms`);
}
await h.close();
const salt = new Uint8Array(16).fill(7);
const main = await lagWhile(() => Promise.all(Array.from({ length: 4 }, () => argon2idAsync('x', salt, { t: 2, m: OWASP_MIN.m, p: 1, dkLen: 32, maxmem: OWASP_MIN.m * 1024 + 1048576 }))));
console.log(`for comparison, argon2idAsync on the MAIN thread (default asyncTick 10 ms), 4 concurrent: ${(4 / (main.ms / 1000)).toFixed(2)}/s, event-loop max lag ${main.maxLag.toFixed(1)} ms`);
