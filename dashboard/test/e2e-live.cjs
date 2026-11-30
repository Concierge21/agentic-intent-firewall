/**
 * Batch 7.2 end-to-end browser test of the LIVE dashboard (Chromium via Playwright).
 * Runs the real AIF API (dashboard/dev/demo-backend.ts: unmodified release code, simulated adapters, synthetic data)
 * behind the dashboard server, plus a deliberately broken fake backend. Synthetic accounts only.
 *   node dashboard/test/e2e-live.cjs <screenshot dir>
 */
const { chromium, devices } = require('playwright');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'); const path = require('node:path'); const os = require('node:os');
const ROOT = path.resolve(__dirname, '..', '..'); const SHOTS = process.argv[2] || path.join(os.tmpdir(), 'aif-shots'); fs.mkdirSync(SHOTS, { recursive: true });
const results = []; const ok = (n, c, x = '') => { results.push(`${c ? 'PASS' : 'FAIL'}  ${n}${x ? '  (' + x + ')' : ''}`); return c; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];
function run(args, env = {}, waitFor = 'READY', timeout = 90_000) {
  const k = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); procs.push(k); let out = '';
  k.stdout.on('data', (d) => (out += d)); k.stderr.on('data', (d) => (out += d));
  return new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('timeout starting ' + args.join(' ') + '\n' + out)), timeout); const chk = () => { if (out.includes(waitFor)) { clearTimeout(t); res({ k, out: () => out }); } }; k.stdout.on('data', chk); chk(); });
}
async function waitFor(fn, ms, step = 500) { const end = Date.now() + ms; while (Date.now() < end) { try { if (await fn()) return true; } catch {} await sleep(step); } return false; }

(async () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-e2e-')); const BPORT = 18801, DPORT = 4181, FPORT = 18802, FDPORT = 4182;
  const startBackend = () => run(['--no-warnings', 'dashboard/dev/demo-backend.ts', '--port', String(BPORT), '--dir', DIR, '--quiet-traffic']);
  let be = await startBackend();
  await run(['dashboard/serve.mjs', String(DPORT)], { AIF_API_URL: `http://127.0.0.1:${BPORT}` }, 'AIF Command Center');
  await run(['dashboard/test/fake-backend.mjs', String(FPORT)], {}, 'fake backend');
  await run(['dashboard/serve.mjs', String(FDPORT)], { AIF_API_URL: `http://127.0.0.1:${FPORT}` }, 'AIF Command Center');
  const creds = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-credentials.json'), 'utf8')); const cred = (u) => creds.find((c) => c.userId === u);
  const st = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-state.json'), 'utf8'));
  const B = `http://127.0.0.1:${BPORT}`, D = `http://127.0.0.1:${DPORT}`;
  const apiLogin = async (u) => (await (await fetch(B + '/v1/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ orgId: cred(u).orgId, userId: u, password: cred(u).password }) })).json()).data.token;
  const apiGet = async (tok, p) => (await (await fetch(B + p, { headers: { authorization: `Bearer ${tok}` } })).json()).data;

  const browser = await chromium.launch(); const errs = [];
  const watch = (p, reqs) => { p.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errs.push(m.text()); }); p.on('pageerror', (e) => errs.push(e.message)); if (reqs) p.on('request', (r) => reqs.push(`${r.method()} ${r.url()}`)); };
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }); const p = await ctx.newPage(); const reqs = []; watch(p, reqs);
  let token = null; p.on('response', async (r) => { if (r.url().endsWith('/v1/auth/login') && r.status() === 200) { try { token = (await r.json()).data.token; } catch {} } });
  const login = async (pg, u, pw) => { await pg.fill('#orgId', cred(u)?.orgId ?? 'x'); await pg.fill('#userId', u); await pg.fill('#password', pw ?? cred(u).password); await pg.click('#loginbtn'); };
  const live = (pg) => pg.waitForSelector('[data-banner]', { timeout: 20000 });
  const go = async (pg, r) => { await pg.click(`.sidebar [data-route="${r}"]`); await pg.waitForTimeout(400); };

  // 1. sign-in screen and failed login
  await p.goto(D + '/', { waitUntil: 'networkidle' });
  ok('backend configured: page opens on the sign-in screen', (await p.evaluate(() => window.__AIF_MODE__())) === 'login');
  ok('sign-in screen shows backend reachable (public health)', await waitFor(async () => /Reachable/.test(await p.textContent('#loginbackend')), 5000));
  await p.screenshot({ path: path.join(SHOTS, '01-sign-in.png') });
  await login(p, 'nw-root', 'definitely-wrong-password'); await p.waitForSelector('#loginerror', { timeout: 15000 });
  ok('wrong password: generic error, still on the sign-in screen', /invalid credentials/.test(await p.textContent('#loginerror')) && (await p.evaluate(() => window.__AIF_MODE__())) === 'login');
  ok('password field is cleared after a submit', (await p.inputValue('#password')) === '');

  // 2. successful login, live command center, counts equal backend records
  await login(p, 'nw-root'); await live(p); await p.waitForTimeout(1500);
  ok('login: live mode', (await p.evaluate(() => window.__AIF_MODE__())) === 'live');
  const tk = await apiLogin('nw-root'); const now = Date.now();
  const decs = await apiGet(tk, `/v1/audit?type=decision&from=${now - 7 * 86400000}&limit=5000`); const cnt = { ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 }; decs.entries.forEach((e) => cnt[e.data.decision]++);
  const tiles = (await p.$$eval('[data-section="decisions"] .v', (x) => x.map((e) => Number(e.textContent.replace(/,/g, '')))));
  ok('Command Center tiles equal the backend decision records', JSON.stringify(tiles) === JSON.stringify([decs.entries.length, cnt.ALLOW, cnt.BLOCK, cnt.REQUIRE_APPROVAL]), `ui ${tiles} vs api ${[decs.entries.length, cnt.ALLOW, cnt.BLOCK, cnt.REQUIRE_APPROVAL]}`);
  const aps = await apiGet(tk, '/v1/approvals'); const exs = await apiGet(tk, '/v1/executions');
  ok('pending-approval badge equals backend pending approvals', (await p.textContent('#navpending')).trim() === String(aps.filter((a) => a.status === 'PENDING').length));
  // Batch 7.3: the engine records no currency, so amounts are no longer prefixed with '$' (and the card must contain none)
  ok('UNKNOWN executions shown equal the ledger', (await p.textContent('[data-section="finance"]')).includes(`${exs.filter((e) => e.state === 'UNKNOWN').length} · `) && !(await p.textContent('[data-section="finance"]')).includes('$'));
  ok('blocked amounts honestly UNAVAILABLE', /Blocked transaction amounts\s*UNAVAILABLE/.test((await p.textContent('[data-section="finance"]')).replace(/\s+/g, ' ')));
  ok('no DEMO DATA anywhere in live mode', !(await p.content()).includes('DEMO DATA'));
  ok('connection chip shows LIVE with a time', /LIVE · \d\d:\d\d:\d\d/.test(await p.textContent('#conn')));
  ok('adapters reported as simulated (not claimed live)', /4 not live/.test(await p.textContent('[data-section="status"]')));
  await p.screenshot({ path: path.join(SHOTS, '02-live-command-center.png') }); await p.screenshot({ path: path.join(SHOTS, '03-live-command-center-full.png'), fullPage: true });

  // 3. every live screen
  const allowedSrc = new Set(['LIVE', 'STALE', 'UNAVAILABLE', 'ERROR', 'DISCONNECTED', 'LOADING']);
  const shots = { activity: '04-live-agent-activity.png', threats: '05-live-threat-monitoring.png', approvals: '06-live-approvals.png', agents: '07-live-agents.png', finance: '08-live-financial-protection.png', audit: '09-live-audit-center.png', settings: '10-live-settings.png' };
  for (const [r, f] of Object.entries(shots)) {
    await go(p, r); const srcs = await p.$$eval('.src', (x) => x.map((e) => e.textContent));
    ok(`${r}: renders with per-section source labels`, srcs.every((s) => allowedSrc.has(s)) && (r === 'settings' || srcs.includes('LIVE')), srcs.join(','));
    ok(`${r}: no horizontal overflow`, !(await p.evaluate(() => document.documentElement.scrollWidth > innerWidth)));
    if (r === 'activity') { const e = await p.$('#acttable tr[data-exp]'); if (e) { await e.click(); await p.waitForTimeout(200); } ok('activity: row expands with decision explanation', await p.$$eval('#acttable tr.detail:not([hidden])', (x) => x.length === 1 && /Policy version/.test(x[0].textContent)));
      const n0 = await p.$$eval('#acttable tr[data-exp]:not([hidden])', (x) => x.length); await p.click('.toolbar .chip[data-f="BLOCK"]'); await p.waitForTimeout(150); const n1 = await p.$$eval('#acttable tr[data-exp]:not([hidden])', (x) => x.length);
      ok('activity: decision filter narrows the live rows', n1 > 0 && n1 < n0 && n1 === cnt.BLOCK, `${n0} -> ${n1}`); }
    if (r === 'approvals') ok('approvals: approve/reject disabled (no write actions)', await p.$$eval('button', (b) => b.filter((x) => /Approve|Reject/.test(x.textContent)).every((x) => x.disabled)));
    if (r === 'audit') ok('audit: chain verification shown from /v1/audit/verify', await p.$eval('[data-verify]', (e) => e.dataset.verify === 'true'));
    if (r === 'agents') ok('agents: real agent names shown, no key material in the page', (await p.textContent('#agtable')).includes('RefundBot-EU') && !(await p.content()).includes(st.agents['northwind-demo'][0].key));
    await p.screenshot({ path: path.join(SHOTS, f), fullPage: true });
  }

  // 4. security of the browser side
  ok('nothing stored in localStorage / sessionStorage / cookies', await p.evaluate(() => localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''));
  ok('session token never appears in the DOM', !!token && !(await p.content()).includes(token) && !(await p.content()).includes(token.split('.')[2]));
  ok('password never appears in the DOM', !(await p.content()).includes(cred('nw-root').password));
  const nonGet = reqs.filter((r) => !r.startsWith('GET ')).map((r) => r.replace(D, ''));
  ok('the dashboard sent no write requests (only GET + login)', nonGet.every((r) => r === 'POST /v1/auth/login'), nonGet.join(', '));
  ok('all requests go to the dashboard origin (no direct backend calls)', reqs.every((r) => r.split(' ')[1].startsWith(D)));

  // 5. live refresh: new backend records appear without a reload
  await go(p, 'command'); const before = Number((await p.textContent('[data-section="decisions"] .v')).replace(/,/g, '')); const t1 = await p.textContent('#conn');
  await p.screenshot({ path: path.join(SHOTS, '11-refresh-before.png'), clip: { x: 0, y: 0, width: 1440, height: 420 } });
  const ag = st.agents['northwind-demo'][0]; const sid = (await (await fetch(B + '/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tk}` }, body: JSON.stringify({ agentId: ag.id, instruction: 'e2e synthetic' }) })).json()).data.sessionId;
  for (let i = 0; i < 3; i++) await fetch(B + '/v1/agent/submit', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${ag.key}` }, body: JSON.stringify({ sessionId: sid, tool: 'get_customer', args: { id: 9000 + i } }) });
  const grew = await waitFor(async () => Number((await p.textContent('[data-section="decisions"] .v')).replace(/,/g, '')) === before + 3, 25000);
  ok('automatic poll picks up 3 new decisions within one interval (no reload)', grew, `before ${before}`);
  ok('last-update time advanced', (await p.textContent('#conn')) !== t1);
  await p.screenshot({ path: path.join(SHOTS, '12-refresh-after.png'), clip: { x: 0, y: 0, width: 1440, height: 420 } });
  await fetch(B + '/v1/agent/submit', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${ag.key}` }, body: JSON.stringify({ sessionId: sid, tool: 'get_customer', args: { id: 9100 } }) });
  await p.click('#refreshnow'); ok('Refresh now fetches immediately', await waitFor(async () => Number((await p.textContent('[data-section="decisions"] .v')).replace(/,/g, '')) === before + 4, 6000));

  // 6. backend unreachable -> DISCONNECTED / STALE (data kept, labelled), then recovery
  be.k.kill('SIGKILL'); await sleep(500);
  await p.click('#refreshnow');
  ok('backend down: DISCONNECTED banner and chip', await waitFor(async () => !!(await p.$('[data-banner="disconnected"]')) && /DISCONNECTED/.test(await p.textContent('#conn')), 30000));
  ok('backend down: last data kept and labelled STALE, never replaced by demo data', (await p.$$eval('.src', (x) => x.map((e) => e.textContent))).includes('STALE') && !(await p.content()).includes('DEMO DATA'));
  await p.screenshot({ path: path.join(SHOTS, '13-disconnected-stale.png') });
  be = await startBackend();
  ok('backend back: recovers to LIVE automatically', await waitFor(async () => !!(await p.$('[data-banner="live"]')), 75000, 1000));
  await p.screenshot({ path: path.join(SHOTS, '14-recovered-live.png'), clip: { x: 0, y: 0, width: 1440, height: 420 } });

  // 7. session revoked on the backend -> back to sign-in, live data dropped
  execFileSync(process.execPath, ['--no-warnings', 'src/cli.ts', 'revoke-tokens', '--org', 'northwind-demo', '--user', 'nw-root'], { cwd: ROOT, env: { ...process.env, AIF_DB_PATH: path.join(DIR, 'aif.db'), AIF_ANCHOR_DIR: path.join(DIR, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(DIR, 'signing.key') } });
  await p.click('#refreshnow').catch(() => {});
  ok('revoked/expired session: returns to sign-in with an explanation', await waitFor(async () => (await p.evaluate(() => window.__AIF_MODE__())) === 'login' && /session ended/i.test(await p.textContent('body')), 30000));
  ok('after expiry no live record remains in the page', !(await p.content()).includes('RefundBot-EU'));
  await p.screenshot({ path: path.join(SHOTS, '15-session-expired.png') });

  // 8. RBAC: the auditor sees audit data but approvals / agents are UNAVAILABLE for the role
  await login(p, 'nw-auditor'); await live(p); await p.waitForTimeout(1200);
  await go(p, 'approvals'); ok('auditor: approvals UNAVAILABLE (permission), not empty or fake', /UNAVAILABLE/.test(await p.textContent('[data-section="approvals"]')) && /approval:decide/.test(await p.innerHTML('[data-section="approvals"]')));
  await p.screenshot({ path: path.join(SHOTS, '16-rbac-auditor-approvals-unavailable.png') });
  await go(p, 'audit'); ok('auditor: audit log LIVE', (await p.$$eval('.src', (x) => x.map((e) => e.textContent))).includes('LIVE'));
  await p.click('#usermenu'); await p.click('#signout'); ok('sign out returns to the sign-in screen', await waitFor(async () => (await p.evaluate(() => window.__AIF_MODE__())) === 'login', 8000));

  // 9. tenant isolation in the UI
  await login(p, 'co-admin'); await live(p); await p.waitForTimeout(1500); await go(p, 'agents'); await p.waitForTimeout(800);
  const html = await p.content();
  ok('other tenant: only its own agents, no northwind data in the page', html.includes('ContosoHelpdesk') && !/SupportResolver-01|RefundBot-EU|ResearchScout|DataSteward|northwind/.test(html));
  await p.screenshot({ path: path.join(SHOTS, '17-tenant-contoso-agents.png') });
  await p.click('#usermenu'); await p.click('#signout');

  // 10. malformed / failing / empty / timeout responses (fake backend)
  const f = await ctx.newPage(); watch(f); await f.goto(`http://127.0.0.1:${FDPORT}/`, { waitUntil: 'networkidle' });
  await f.fill('#orgId', 'fake-org'); await f.fill('#userId', 'fake-admin'); await f.fill('#password', 'synthetic-password-1'); await f.click('#loginbtn'); await live(f);
  await f.waitForTimeout(12500);                                               // executions request times out after 10s
  const secState = async (s) => (await f.$eval(`[data-section="${s}"]`, (e) => e.textContent));
  ok('malformed decisions page: ERROR, no numbers invented', /ERROR|could not be loaded/.test(await secState('distribution')) && !/TOTAL/.test(await secState('distribution')));
  ok('failing sources: PARTIAL DATA banner, not LIVE', !!(await f.$('[data-banner="partial"]')) && !(await f.$('[data-banner="live"]')) && /PARTIAL/.test(await f.textContent('#conn')));
  ok('timeout on executions: section DISCONNECTED (not zero, not demo)', /DISCONNECTED|backend unreachable/.test(await secState('finance')));
  await f.screenshot({ path: path.join(SHOTS, '18-errors-command-center.png'), fullPage: true });
  await f.click('.sidebar [data-route="threats"]'); await f.waitForTimeout(400);
  ok('incidents HTTP 500: ERROR', /ERROR|could not be loaded/.test(await secState('incidents')));
  await f.click('.sidebar [data-route="approvals"]'); await f.waitForTimeout(400);
  ok('empty approval list: LIVE empty state', /No pending approvals/.test(await secState('approvals')) && (await f.$$eval('[data-section="approvals"] .src', (x) => x.map((e) => e.textContent))).includes('LIVE'));
  await f.close();

  // 11. responsive layouts (live)
  for (const [name, opts, shot] of [['tablet', { viewport: { width: 900, height: 1180 }, deviceScaleFactor: 2 }, '19-live-tablet.png'], ['phone', devices['iPhone 13'], '20-live-mobile.png']]) {
    const c2 = await browser.newContext(opts); const m = await c2.newPage(); watch(m); await m.goto(D + '/', { waitUntil: 'networkidle' }); await login(m, 'nw-secops'); await live(m); await m.waitForTimeout(1500);
    ok(`${name}: no horizontal overflow (live)`, !(await m.evaluate(() => document.documentElement.scrollWidth > innerWidth)));
    await m.screenshot({ path: path.join(SHOTS, shot) });
    if (name === 'phone') { await m.click('#hamb'); await m.waitForTimeout(300); ok('phone: navigation drawer works in live mode', await m.isVisible('.sidebar.show')); await m.screenshot({ path: path.join(SHOTS, '21-live-mobile-drawer.png') });
      await m.click('.sidebar [data-route="finance"]'); await m.waitForTimeout(500); ok('phone: financial screen fits', !(await m.evaluate(() => document.documentElement.scrollWidth > innerWidth))); await m.screenshot({ path: path.join(SHOTS, '22-live-mobile-finance.png'), fullPage: true }); }
    await c2.close();
  }
  ok('no console errors or page errors', errs.length === 0, JSON.stringify(errs).slice(0, 300));
  console.log(results.join('\n')); console.log(`${results.filter((r) => r.startsWith('PASS')).length}/${results.length} passed`);
  await browser.close(); procs.forEach((k) => k.kill('SIGKILL')); process.exit(results.every((r) => r.startsWith('PASS')) ? 0 : 1);
})().catch((e) => { console.error(e); console.log(results.join('\n')); procs.forEach((k) => k.kill('SIGKILL')); process.exit(2); });
