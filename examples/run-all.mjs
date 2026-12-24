/** npm run test:examples: every example and the example scenario, each in its own process. */
import { spawnSync } from 'node:child_process'; import fs from 'node:fs'; import path from 'node:path';
const here = import.meta.dirname, dirs = fs.readdirSync(here).filter((n) => /^\d\d-/.test(n)).sort();
const jobs = [...dirs.map((n) => [n, path.join(here, n, 'index.ts')]), ['custom-scenario.json', path.join(here, '../src/lab/run.ts'), path.join(here, 'custom-scenario.json')]];
let failed = 0;
for (const [name, ...args] of jobs) {
  const r = spawnSync(process.execPath, ['--no-warnings', ...args], { encoding: 'utf8', timeout: 60_000 }); const ok = r.status === 0; if (!ok) failed++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (!ok) console.log(r.stdout + r.stderr);
}
console.log(`${jobs.length - failed} of ${jobs.length} examples passed`); process.exitCode = failed || dirs.length < 3 ? 1 : 0;
