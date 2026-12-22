/** AIF Attack Lab.  node src/lab/server.ts            live on http://127.0.0.1:8787 (loopback only)
 *                   node src/lab/server.ts --export f  a self-contained page with one recorded run */
import fs from 'node:fs'; import http from 'node:http'; import path from 'node:path'; import { execFileSync } from 'node:child_process';
import { SCENARIOS, runLab, runScenario } from './scenarios.ts';
const root = path.resolve(import.meta.dirname, '../..'); const page = fs.readFileSync(path.join(root, 'lab/page.html'), 'utf8');
let commit = 'unknown'; try { commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim(); } catch { /* not a git checkout */ }
const render = async (live: boolean) => { const d = JSON.stringify({ live, at: new Date().toISOString(), commit, results: await runLab() }).replace(/</g, '\\u003c'); return page.replace('/*DATA*/', () => d); };
const out = process.argv.indexOf('--export');
if (out > 0) { fs.writeFileSync(process.argv[out + 1], await render(false)); }
else http.createServer(async (q, r) => {
  const host = String(q.headers.host ?? ''); if (!/^(127\.0\.0\.1|localhost):\d+$/.test(host) || q.method !== 'GET') { r.writeHead(403).end(); return; }      // refuses DNS rebinding
  const m = /^\/run\/([a-z-]{3,40})$/.exec(q.url ?? ''); const s = m && SCENARIOS.find((x) => x.id === m[1]);
  if (s) { r.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(await runScenario(s))); return; }
  if (q.url === '/') { r.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-frame-options': 'DENY' }).end(await render(true)); return; }
  r.writeHead(404).end();
}).listen(Number(process.env.PORT ?? 8787), '127.0.0.1', function (this: http.Server) { process.stdout.write(`AIF Attack Lab: http://127.0.0.1:${(this.address() as any).port}\n`); });
