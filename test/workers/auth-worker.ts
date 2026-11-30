/**
 * Child-process worker for the migration-5 / login-throttle tests. Usage: node auth-worker.ts '<json config>'
 * Prints READY, waits for cfg.goFile, then makes cfg.attempts throttleTake() calls against the shared database and prints
 * RESULT with how many were granted. A failure is a RESULT, not a crash.
 */
import fs from 'node:fs';
import { openSqliteBackend } from '../../src/sqlite/index.ts';

const cfg = JSON.parse(process.argv[2]);
process.stdout.write('READY\n');
while (!fs.existsSync(cfg.goFile)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
let out: Record<string, unknown>;
try {
  const b = openSqliteBackend({ path: cfg.path, key: cfg.key, anchorDir: cfg.anchorDir, busyTimeoutMs: 20_000 });
  let granted = 0, refused = 0;
  for (let i = 0; i < cfg.attempts; i++) {
    const r = b.auth!.throttleTake(cfg.scopes, cfg.windowMs, cfg.now);
    if (r.ok) granted++; else refused++;
  }
  b.close(); out = { ok: true, granted, refused };
} catch (e: any) { out = { ok: false, error: String(e.message).slice(0, 160) }; }
process.stdout.write('RESULT ' + JSON.stringify(out) + '\n');
process.exit(0);
