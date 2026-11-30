/**
 * Child-process worker for the D-5 / migration-4 tests. Usage: node init-worker.ts '<json config>'
 * Prints READY, waits for cfg.goFile, then opens the database (mode 'db' = raw Db constructor, 'backend' = openSqliteBackend)
 * and prints RESULT with what it observed. Opening is the measured step: a failure is a RESULT, not a crash.
 */
import fs from 'node:fs';
import { Db, openSqliteBackend, readLineage } from '../../src/sqlite/index.ts';

const cfg = JSON.parse(process.argv[2]);
process.stdout.write('READY\n');
while (!fs.existsSync(cfg.goFile)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
const t0 = performance.now();
let out: Record<string, unknown>;
try {
  if (cfg.mode === 'db') {
    const db = new Db({ path: cfg.path, busyTimeoutMs: 20_000 });
    out = { ok: true, journal: (db.raw.prepare('PRAGMA journal_mode').get() as any).journal_mode }; db.close();
  } else {
    const b = openSqliteBackend({ path: cfg.path, key: cfg.key, anchorDir: cfg.anchorDir, busyTimeoutMs: 20_000 });
    const migrations = b.db.all<any>('SELECT id FROM schema_migrations ORDER BY id').map((r) => Number(r.id));
    out = { ok: true, journal: (b.db.raw.prepare('PRAGMA journal_mode').get() as any).journal_mode, lineage: readLineage(b.db)?.lineage, freshness: b.restoreState().status, migrations };
    b.close();
  }
} catch (e: any) { out = { ok: false, error: String(e.message).slice(0, 160), code: e.code }; }
process.stdout.write('RESULT ' + JSON.stringify({ ...out, ms: Math.round(performance.now() - t0) }) + '\n');
process.exit(0);
