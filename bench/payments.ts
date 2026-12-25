/**
 * How long does one payment take, with how many earlier ones? Real engine on SQLite, simulated provider without delay, one at a time.
 *   node bench/payments.ts [earlier payments, default 0] [folder of another AIF version, to compare; it must have its node_modules]
 * Alternate the versions and repeat: one run alone says little.
 */
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { pathToFileURL } from 'node:url';
const fill = Number(process.argv[2] ?? 0), core = path.resolve(process.argv[3] ?? path.join(import.meta.dirname, '..')), load = (f: string) => import(pathToFileURL(path.join(core, f)).href);
const { world, SECRET } = await load('test/helpers.ts'), { openSqliteBackend } = await load('src/sqlite/index.ts');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-pay-')), b = openSqliteBackend({ path: path.join(dir, 'a.db'), key: SECRET, anchorDir: fs.mkdtempSync(path.join(os.tmpdir(), 'aif-pay-anchor-')) });
const w = world({ fw: { now: () => Date.now(), backend: b, rateLimitPerMinute: 1e9, loopThreshold: 1e9 } }), s = w.session().id, hex = (i: number) => i.toString(16).padStart(64, '0');
if (fill) {
  b.db.tx(() => { for (let i = 0; i < fill; i++) b.db.run("INSERT INTO operations (execution_id,org_id,tool,op_key,rule,scope_id,occurrence,attempt,provider_key,details_hash,agent_id,session_id,state,opened_at,updated_at) VALUES (?,'orgA','issue_refund',?,'all','',1,1,?,'h','x','x','DONE',1,1)", 'f' + i, hex(i), hex(i)); });
  b.db.get('PRAGMA wal_checkpoint(TRUNCATE)');        // otherwise the first calls pay for writing the filling to the file
}
const ms: number[] = [];
for (let i = 0; i < 1300; i++) { const t = performance.now(), r = await w.refund(s, 5 + i / 1e4, 'k' + i); if (r.status !== 'EXECUTED') throw new Error(JSON.stringify(r)); if (i >= 300) ms.push(performance.now() - t); }
ms.sort((x, y) => x - y); console.log(JSON.stringify({ version: path.basename(core), earlier: fill, payments: ms.length, p50: +ms[500].toFixed(2), p95: +ms[950].toFixed(2), p99: +ms[990].toFixed(2) })); w.fw.close();
