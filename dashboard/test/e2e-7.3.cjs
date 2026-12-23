/**
 * Batch 7.3 end-to-end browser test (Chromium via Playwright): live data completeness and monitoring.
 * Runs the REAL AIF API (dashboard/dev/demo-backend.ts: release code + Batch 7.3 read-only views, simulated adapters,
 * synthetic data) behind the dashboard server, plus two deliberately broken fixtures. Every figure on screen is checked
 * against an INDEPENDENT read of the API made by this test. Synthetic accounts only.
 *   node dashboard/test/e2e-7.3.cjs <screenshot dir>
 */
const { chromium, devices } = require('playwright');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'); const path = require('node:path'); const os = require('node:os');
const ROOT = path.resolve(__dirname, '..', '..'); const SHOTS = process.argv[2] || path.join(os.tmpdir(), 'aif-shots-73'); fs.mkdirSync(SHOTS, { recursive: true });
const results = []; const ok = (n, c, x = '') => { results.push(`${c ? 'PASS' : 'FAIL'}  ${n}${x !== '' ? '  (' + x + ')' : ''}`); return c; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];
function run(args, env = {}, waitFor = 'READY', timeout = 120_000) {
  const k = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); procs.push(k); let out = '';
  k.stdout.on('data', (d) => (out += d)); k.stderr.on('data', (d) => (out += d));
  return new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('timeout starting ' + args.join(' ') + '\n' + out)), timeout); const chk = () => { if (out.includes(waitFor)) { clearTimeout(t); res({ k, out: () => out }); } }; k.stdout.on('data', chk); chk(); });
}
async function waitFor(fn, ms, step = 400) { const end = Date.now() + ms; while (Date.now() < end) { try { if (await fn()) return true; } catch {} await sleep(step); } return false; }
const fmtAmount = (n) => n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 6 });
const TTL = 30_000;

(async () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-e2e73-')); const BPORT = 18811, DPORT = 4191, FPORT = 18812, FDPORT = 4192, OPORT = 18813, ODPORT = 4193;
  const startBackend = () => run(['--no-warnings', 'dashboard/dev/demo-backend.ts', '--port', String(BPORT), '--dir', DIR, '--quiet-traffic', '--approval-ttl-ms', String(TTL), '--rate-limit', '5000']);
  let be = await startBackend(); const seededAt = Date.now();
  await run(['dashboard/serve.mjs', String(DPORT)], { AIF_API_URL: `http://127.0.0.1:${BPORT}`, AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  await run(['dashboard/test/fake-backend-7.3.mjs', String(FPORT)], {}, 'fake backend 7.3');
  await run(['dashboard/serve.mjs', String(FDPORT)], { AIF_API_URL: `http://127.0.0.1:${FPORT}`, AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  await run(['dashboard/test/fake-backend.mjs', String(OPORT)], {}, 'fake backend');
  await run(['dashboard/serve.mjs', String(ODPORT)], { AIF_API_URL: `http://127.0.0.1:${OPORT}`, AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  const creds = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-credentials.json'), 'utf8')); const cred = (u) => creds.find((c) => c.userId === u);
  const st = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-state.json'), 'utf8'));
  const B = `http://127.0.0.1:${BPORT}`, D = `http://127.0.0.1:${DPORT}`;
  const apiLogin = async (u) => (await (await fetch(B + '/v1/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ orgId: cred(u).orgId, userId: u, password: cred(u).password }) })).json()).data.token;
  const apiGet = async (tok, p) => (await (await fetch(B + p, { headers: { authorization: `Bearer ${tok}` } })).json()).data;
  const apiWalk = async (tok, p, limit = 500) => { const out = []; let c = null; do { const d = await apiGet(tok, `${p}${p.includes('?') ? '&' : '?'}limit=${limit}${c ? `&cursor=${c}` : ''}`); out.push(...d.items); c = d.nextCursor; } while (c); return out; };
  const tk = await apiLogin('nw-root');

  // extra synthetic traffic (more than one page of decisions) by the first agent only; NightlyReporter never acts
  const ag = st.agents['northwind-demo'][0];
  const sid = (await (await fetch(B + '/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tk}` }, body: JSON.stringify({ agentId: ag.id, instruction: 'e2e 7.3 synthetic' }) })).json()).data.sessionId;
  for (let i = 0; i < 240; i++) await fetch(B + '/v1/agent/submit', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${ag.key}` }, body: JSON.stringify({ sessionId: sid, tool: 'get_customer', args: { id: 20_000 + i } }) });

  const browser = await chromium.launch(); const errs = [];
  const watch = (p, reqs, resps) => { p.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errs.push(m.text()); }); p.on('pageerror', (e) => errs.push(e.message)); if (reqs) p.on('request', (r) => reqs.push(`${r.method()} ${r.url()}`)); if (resps) p.on('response', (r) => resps.push(`${r.status()} ${r.url()}`)); };
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }); const p = await ctx.newPage(); const reqs = [], resps = []; watch(p, reqs, resps);
  let token = null; p.on('response', async (r) => { if (r.url().endsWith('/v1/auth/login') && r.status() === 200) { try { token = (await r.json()).data.token; } catch {} } });
  const login = async (pg, u) => { await pg.fill('#orgId', cred(u).orgId); await pg.fill('#userId', u); await pg.fill('#password', cred(u).password); await pg.click('#loginbtn'); };
  const live = (pg) => pg.waitForSelector('[data-banner]', { timeout: 30000 });
  const go = async (pg, r) => { await pg.click(`.sidebar [data-route="${r}"]`); await pg.waitForTimeout(500); };
  const meta = async (pg, sel) => pg.$eval(`${sel} .listmeta`, (e) => ({ count: Number(e.dataset.count), total: Number(e.dataset.total), text: e.textContent }));

  await p.goto(D + '/', { waitUntil: 'networkidle' }); await login(p, 'nw-root'); await live(p); await p.waitForTimeout(2000);

  // 1. exact aggregates: tiles = an independent walk of every decision record in the range
  const now = Date.now();
  const allDec = await apiWalk(tk, `/v1/audit?type=decision&from=${now - 7 * 86400000}`.replace('/v1/audit', '/v1/monitor/audit'));
  const legacy = await apiGet(tk, `/v1/audit?type=decision&from=${now - 7 * 86400000}&limit=5000`);
  const cnt = { ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 }; allDec.forEach((e) => cnt[e.data.decision]++);
  const tiles = await p.$$eval('[data-section="decisions"] .v', (x) => x.map((e) => Number(e.textContent.replace(/,/g, ''))));
  ok('Command Center tiles equal every decision record (walked page by page through the API)', JSON.stringify(tiles) === JSON.stringify([allDec.length, cnt.ALLOW, cnt.BLOCK, cnt.REQUIRE_APPROVAL]), `ui ${tiles} vs api ${[allDec.length, cnt.ALLOW, cnt.BLOCK, cnt.REQUIRE_APPROVAL]}`);
  ok('the walk agrees with the older /v1/audit route and has more than one page (> 300 decisions)', legacy.total === allDec.length && allDec.length > 300, `${allDec.length} / ${legacy.total}`);
  ok('aggregate basis shown as exact (not a sample)', /exact count over every decision record/.test(await p.textContent('[data-basis]')));
  const stats = await apiGet(tk, `/v1/monitor/decisions?from=${now - 7 * 86400000}&to=${now}&bucket=day`);
  ok('trend buckets add up to the total (server aggregate)', stats.buckets.reduce((a, b) => a + b.total, 0) === stats.decisions.total);
  ok('no currency symbol in the live Command Center', !(await p.textContent('.content')).includes('$'));
  await p.screenshot({ path: path.join(SHOTS, 'desktop-01-command-center.png'), fullPage: true });

  // 2. Agent Activity: pagination in the UI, server-side filter, totals
  await go(p, 'activity');
  let m = await meta(p, '#acttable');
  ok('activity: first page = 100 rows, total = every decision in range', m.count === 100 && m.total === allDec.length && (await p.$$eval('#acttable tr[data-exp]', (x) => x.length)) === 100, JSON.stringify(m));
  await p.click('[data-more="activity"]');
  ok('activity: "Load older" loads the next 100', await waitFor(async () => (await meta(p, '#acttable')).count === 200, 10000));
  const seqs = await p.$$eval('#acttable tr[data-exp]', (x) => x.map((e) => Number(e.dataset.exp.slice(3))));
  ok('activity: 200 rows, strictly newest first, no duplicates, exactly the newest 200 records', seqs.length === 200 && new Set(seqs).size === 200 && seqs.every((s, i) => i === 0 || s < seqs[i - 1]) && JSON.stringify(seqs) === JSON.stringify(allDec.slice(0, 200).map((e) => e.seq)));
  await p.click('.toolbar .chip[data-f="BLOCK"]');
  ok('activity: BLOCK filter is applied by the server: rows and total = every BLOCK decision', await waitFor(async () => { const x = await meta(p, '#acttable'); return x.total === cnt.BLOCK && x.count === Math.min(cnt.BLOCK, 100) && (await p.$$eval('#acttable tr[data-exp]:not([hidden])', (r) => r.length)) === Math.min(cnt.BLOCK, 100); }, 10000), `BLOCK ${cnt.BLOCK}`);
  await p.screenshot({ path: path.join(SHOTS, 'desktop-02-activity-blocked-filter.png'), fullPage: true });
  await p.click('.toolbar .chip[data-f="ALL"]'); await waitFor(async () => (await meta(p, '#acttable')).total === allDec.length, 10000);
  await p.screenshot({ path: path.join(SHOTS, 'desktop-02-activity.png'), fullPage: true });

  // 3. Agents: the full registry, including an agent with no activity
  await go(p, 'agents');
  const reg = await apiGet(tk, '/v1/monitor/agents');
  const agText = await p.textContent('#agtable');
  ok('agents: every registered agent is listed (registry total)', (await meta(p, '#agtable')).total === reg.total && reg.total === 5 && reg.items.every((a) => agText.includes(a.name)), `registry ${reg.total}`);
  ok('agents: the never-active agent is shown, with no activity', await p.$eval('#agtable', (t) => [...t.querySelectorAll('tr[data-exp]')].some((r) => /NightlyReporter/.test(r.textContent) && /none in range/.test(r.textContent))));
  const fin0 = await apiGet(tk, '/v1/monitor/finance?days=7');
  const rbRow = await p.$eval('#agtable', (t, id) => [...t.querySelectorAll('tr[data-exp]')].find((r) => r.textContent.includes(id))?.textContent ?? '', st.agents['northwind-demo'][1].id);
  ok('agents: spend counter today = the engine counter', rbRow.includes(fmtAmount(fin0.spendCounter.perAgent.find((a) => a.agentId === st.agents['northwind-demo'][1].id).today)));
  await p.screenshot({ path: path.join(SHOTS, 'desktop-05-agents.png'), fullPage: true });

  // 4. Financial Protection: engine counter, ledger states, refused requests
  await go(p, 'finance');
  const fin = await apiGet(tk, '/v1/monitor/finance?days=7');
  const finText = await p.textContent('.content');
  ok('finance: engine spend counter tile = API counter', (await p.textContent('.content .stat .v')).trim() === fmtAmount(fin.spendCounter.totalToday), `${fin.spendCounter.totalToday}`);
  const states = await p.$$eval('[data-section="ledger-states"] tbody tr', (r) => r.map((x) => [...x.children].map((c) => c.textContent.trim())));
  ok('finance: ledger by state = API (counts and recorded amounts)', states.every((r) => fin.ledger.byState[r[0]] && Number(r[1].replace(/,/g, '')) === fin.ledger.byState[r[0]].count && r[3] === fmtAmount(fin.ledger.byState[r[0]].amount)), JSON.stringify(states));
  ok('finance: blocked amounts UNAVAILABLE, refused count shown, retention stated', /Blocked transaction amounts\s*UNAVAILABLE/.test(finText.replace(/\s+/g, ' ')) && /pruned/.test(finText) && /no currency is recorded/.test(finText));
  ok('finance: no currency symbol anywhere', !finText.includes('$'));
  await p.screenshot({ path: path.join(SHOTS, 'desktop-06-financial-protection.png'), fullPage: true });

  // 5. Threat Monitoring
  await go(p, 'threats');
  const inc = await apiGet(tk, '/v1/monitor/incidents?limit=1');
  ok('threats: open-incident tile = API count over ALL incidents', Number((await p.$$eval('.content .stat .v', (x) => x[0].textContent)).replace(/,/g, '')) === (inc.counts.byStatus.OPEN ?? 0), String(inc.counts.byStatus.OPEN));
  ok('threats: incident list total = API total', (await meta(p, '[data-section="incidents"]')).total === inc.total);
  await p.screenshot({ path: path.join(SHOTS, 'desktop-03-threat-monitoring.png'), fullPage: true });

  // 6. Audit Center: pagination and server-side type filter
  await go(p, 'audit');
  m = await meta(p, '#audtable'); const head = await apiGet(tk, '/v1/monitor/audit?limit=1');
  ok('audit: 100 of TOTAL with the chain head, "Load older" present', m.count === 100 && m.total >= head.total - 5 && /chain head #\d+/.test(m.text) && !!(await p.$('[data-more="audit"]')), JSON.stringify(m));
  await p.click('[data-more="audit"]'); await waitFor(async () => (await meta(p, '#audtable')).count === 200, 10000);
  const aseq = await p.$$eval('#audtable tbody tr td:first-child', (x) => x.map((e) => Number(e.textContent.slice(1))));
  ok('audit: 200 entries, strictly descending, no duplicates', aseq.length === 200 && new Set(aseq).size === 200 && aseq.every((s, i) => i === 0 || s < aseq[i - 1]));
  ok('audit: chain verification shown', await p.$eval('[data-verify]', (e) => e.dataset.verify === 'true'));
  await p.selectOption('#audtype', 'auth.login.succeeded');
  ok('audit: type filter applied by the server (all rows of that type; total = API total)', await waitFor(async () => { const x = await meta(p, '#audtable'); const api = (await apiGet(tk, '/v1/monitor/audit?type=auth.login.succeeded&limit=1')).total; const types = await p.$$eval('#audtable tbody tr', (r) => r.map((e) => e.dataset.type)); return x.total === api && types.length === Math.min(api, 100) && types.every((t) => t === 'auth.login.succeeded'); }, 10000));
  await p.selectOption('#audtype', ''); await waitFor(async () => (await meta(p, '#audtable')).count === 100, 10000);
  await p.screenshot({ path: path.join(SHOTS, 'desktop-07-audit-center.png'), fullPage: true });

  // 7. Approvals: effective status (the engine's expiry rule)
  await sleep(Math.max(0, seededAt + TTL + 2000 - Date.now()));
  const rb = st.agents['northwind-demo'][1];
  const sid2 = (await (await fetch(B + '/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tk}` }, body: JSON.stringify({ agentId: rb.id, instruction: 'e2e 7.3 approval', intentContract: { objective: 'e2e 7.3 approval', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] } }) })).json()).data.sessionId;
  await fetch(B + '/v1/agent/submit', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${rb.key}` }, body: JSON.stringify({ sessionId: sid2, tool: 'issue_refund', args: { customer_id: 77, amount: 345.5 }, idempotencyKey: 'e2e73-held' }) });
  await go(p, 'approvals'); await p.click('#refreshnow'); await p.waitForTimeout(2500);
  const stored = (await apiGet(tk, '/v1/approvals')).filter((a) => a.status === 'PENDING').length;
  const eff = (await apiGet(tk, '/v1/monitor/approvals?limit=1')).counts;
  ok('approvals: some stored PENDING approvals are past expiry (test precondition)', eff.storedPendingButExpired > 0 && stored > eff.byEffectiveStatus.PENDING, `stored ${stored}, effective ${eff.byEffectiveStatus.PENDING}`);
  ok('approvals: pending badge and tile = EFFECTIVE pending (expired ones not counted)', (await p.textContent('#navpending')).trim() === String(eff.byEffectiveStatus.PENDING) && (await p.$$eval('.content .stat .v', (x) => x[0].textContent.trim())) === String(eff.byEffectiveStatus.PENDING));
  ok('approvals: expired ones shown as EXPIRED (stored PENDING)', /EXPIRED\s*\(stored PENDING\)/.test(await p.textContent('[data-section="approval-history"]')));
  ok('approvals: the held refund shows the amount the engine recorded', (await p.textContent('[data-section="approvals"]')).includes(fmtAmount(345.5)));
  ok('approvals: approve / reject disabled', await p.$$eval('button', (b) => b.filter((x) => /Approve|Reject/.test(x.textContent)).every((x) => x.disabled)));
  await p.screenshot({ path: path.join(SHOTS, 'desktop-04-approvals.png'), fullPage: true });
  await go(p, 'settings'); await p.screenshot({ path: path.join(SHOTS, 'desktop-08-settings.png'), fullPage: true });

  // 8. browser security
  ok('nothing in localStorage / sessionStorage / cookies', await p.evaluate(() => localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''));
  ok('session token and password never in the DOM', !!token && !(await p.content()).includes(token) && !(await p.content()).includes(token.split('.')[2]) && !(await p.content()).includes(cred('nw-root').password));
  const nonGet = reqs.filter((r) => !r.startsWith('GET ')).map((r) => r.replace(D, ''));
  ok('no write requests (only GET + login)', nonGet.every((r) => r === 'POST /v1/auth/login'), nonGet.join(', '));
  ok('all requests to the dashboard origin', reqs.every((r) => r.split(' ')[1].startsWith(D)));
  ok('monitor views were used (no compatibility mode with this backend)', reqs.some((r) => r.includes('/v1/monitor/decisions')) && !(await p.$('[data-compat]')));
  ok('no DEMO DATA in live mode', !(await p.content()).includes('DEMO DATA'));

  // 9. disconnection and recovery with paginated lists loaded
  await go(p, 'activity'); await p.click('[data-more="activity"]'); await waitFor(async () => (await meta(p, '#acttable')).count === 200, 10000);
  be.k.kill('SIGKILL'); await sleep(500); await p.click('#refreshnow');
  ok('backend down: DISCONNECTED, loaded rows kept and labelled STALE (never demo data)', await waitFor(async () => !!(await p.$('[data-banner="disconnected"]')) && (await meta(p, '#acttable')).count === 200 && (await p.$$eval('.src', (x) => x.map((e) => e.textContent))).includes('STALE') && !(await p.content()).includes('DEMO DATA'), 30000));
  await p.screenshot({ path: path.join(SHOTS, 'desktop-09-disconnected-stale.png') });
  be = await startBackend();
  ok('backend back: LIVE again, the same 200 rows reloaded', await waitFor(async () => !!(await p.$('[data-banner="live"]')) && (await meta(p, '#acttable')).count === 200, 80000, 1000));

  // 10. session revoked on the backend -> sign-in, data dropped
  execFileSync(process.execPath, ['--no-warnings', 'src/cli.ts', 'revoke-tokens', '--org', 'northwind-demo', '--user', 'nw-root'], { cwd: ROOT, env: { ...process.env, AIF_DB_PATH: path.join(DIR, 'aif.db'), AIF_ANCHOR_DIR: path.join(DIR, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(DIR, 'signing.key') } });
  await p.click('#refreshnow').catch(() => {});
  ok('revoked session: back to sign-in, no live record left in the page', await waitFor(async () => (await p.evaluate(() => window.__AIF_MODE__())) === 'login' && !(await p.content()).includes('NightlyReporter'), 30000));

  // 11. RBAC: sections a role cannot read are UNAVAILABLE and are NOT requested (no 403 noise in the audit log)
  for (const [u, unavailable, livePage] of [['nw-auditor', [['agents', 'agent:suspend'], ['approvals', 'approval:decide']], 'audit'], ['nw-approver', [['activity', 'audit:read'], ['audit', 'audit:read']], 'approvals']]) {
    const c = await browser.newContext({ viewport: { width: 1440, height: 900 } }); const q = await c.newPage(); const rs = []; watch(q, null, rs);
    await q.goto(D + '/', { waitUntil: 'networkidle' }); await login(q, u); await live(q); await q.waitForTimeout(1500);
    for (const [r, perm] of unavailable) { await go(q, r); const html = await q.innerHTML('.content'); ok(`${u}: ${r} UNAVAILABLE (${perm})`, /UNAVAILABLE/.test(html) && html.includes(perm)); }
    await go(q, livePage); ok(`${u}: ${livePage} LIVE`, (await q.$$eval('.src', (x) => x.map((e) => e.textContent))).includes('LIVE'));
    ok(`${u}: the dashboard sent no request the role is refused (no 403)`, !rs.some((x) => x.startsWith('403 ')), rs.filter((x) => x.startsWith('403')).join(','));
    await q.screenshot({ path: path.join(SHOTS, `desktop-10-rbac-${u}.png`), fullPage: true }); await c.close();
  }
  // tenant isolation
  { const c = await browser.newContext({ viewport: { width: 1440, height: 900 } }); const q = await c.newPage(); watch(q);
    await q.goto(D + '/', { waitUntil: 'networkidle' }); await login(q, 'co-admin'); await live(q); await q.waitForTimeout(1500);
    await go(q, 'agents'); const html = await q.content();
    ok('other tenant: registry holds only its own agent', (await meta(q, '#agtable')).total === 1 && html.includes('ContosoHelpdesk') && !/SupportResolver-01|RefundBot-EU|ResearchScout|DataSteward|NightlyReporter|northwind/.test(html));
    const leaks = []; for (const r of ['command', 'activity', 'threats', 'approvals', 'audit', 'finance']) { await go(q, r); if (/SupportResolver-01|RefundBot-EU|NightlyReporter|northwind/.test(await q.content())) leaks.push(r); }
    ok('other tenant: no northwind data on any screen', leaks.length === 0, leaks.join(','));
    await q.screenshot({ path: path.join(SHOTS, 'desktop-11-tenant-contoso.png'), fullPage: true }); await c.close(); }

  // 12. broken monitor views: each failure labelled, no numbers, no fallback
  { const f = await ctx.newPage(); watch(f); await f.goto(`http://127.0.0.1:${FDPORT}/`, { waitUntil: 'networkidle' });
    await f.fill('#orgId', 'fake-org'); await f.fill('#userId', 'fake-admin'); await f.fill('#password', 'synthetic-password-1'); await f.click('#loginbtn'); await live(f); await f.waitForTimeout(12500);
    const sec = async (s) => f.$eval(`[data-section="${s}"]`, (e) => e.textContent);
    ok('inconsistent aggregate: ERROR, no figures', /ERROR|could not be loaded/.test(await sec('distribution')) && /inconsistent/.test(await f.innerHTML('[data-section="distribution"]')) && !/999/.test(await f.textContent('.content')));
    ok('finance timeout: DISCONNECTED', /DISCONNECTED|backend unreachable/.test(await sec('finance')));
    ok('failing sources: PARTIAL DATA banner, not LIVE; no compatibility mode', !!(await f.$('[data-banner="partial"]')) && !(await f.$('[data-banner="live"]')) && !(await f.$('[data-compat]')));
    await f.screenshot({ path: path.join(SHOTS, 'errors-01-command-center.png'), fullPage: true });
    await f.click('.sidebar [data-route="audit"]'); await f.waitForTimeout(400);
    ok('record repeated across pages: ERROR (duplicate detected)', /could not be loaded/.test(await sec('audit')) && /twice/.test(await f.innerHTML('[data-section="audit"]')));
    await f.click('.sidebar [data-route="finance"]'); await f.waitForTimeout(400);
    ok('empty page with a cursor: ERROR', /could not be loaded/.test(await sec('unknown')));
    ok('financial executions (valid) still LIVE beside the failures', (await f.$$eval('[data-section="exec-table"] .src', (x) => x.map((e) => e.textContent))).includes('LIVE'));
    await f.click('.sidebar [data-route="agents"]'); await f.waitForTimeout(400);
    ok('inconsistent agent counts: ERROR', /could not be loaded/.test(await sec('agents')));
    await f.click('.sidebar [data-route="threats"]'); await f.waitForTimeout(400);
    ok('incidents HTTP 500: ERROR', /could not be loaded/.test(await sec('incidents')));
    await f.click('.sidebar [data-route="approvals"]'); await f.waitForTimeout(400);
    ok('empty approvals: LIVE empty state', /No pending approvals/.test(await sec('approvals')));
    ok('broken backend: no DEMO DATA anywhere', !(await f.content()).includes('DEMO DATA'));
    await f.close(); }
  // older backend (no /v1/monitor): compatibility mode, labelled
  { const o = await ctx.newPage(); watch(o); await o.goto(`http://127.0.0.1:${ODPORT}/`, { waitUntil: 'networkidle' });
    await o.fill('#orgId', 'fake-org'); await o.fill('#userId', 'fake-admin'); await o.fill('#password', 'synthetic-password-1'); await o.click('#loginbtn'); await live(o); await o.waitForTimeout(1500);
    ok('backend without /v1/monitor: COMPATIBILITY MODE banner (limitations stated)', /COMPATIBILITY MODE/.test(await o.textContent('[data-compat]')) && /5,000/.test(await o.textContent('[data-compat]')));
    await o.screenshot({ path: path.join(SHOTS, 'errors-02-compatibility-mode.png') }); await o.close(); }

  // 13. responsive layouts, every screen, full-page screenshots
  for (const [name, opts] of [['tablet', { viewport: { width: 900, height: 1180 }, deviceScaleFactor: 2 }], ['mobile', devices['iPhone 13']]]) {
    const c2 = await browser.newContext(opts); const q = await c2.newPage(); watch(q); await q.goto(D + '/', { waitUntil: 'networkidle' }); await login(q, 'nw-root'); await live(q); await q.waitForTimeout(2000);
    let over = [];
    for (const [i, r] of ['command', 'activity', 'threats', 'approvals', 'agents', 'finance', 'audit'].entries()) {
      if (await q.isVisible('#hamb')) { await q.click('#hamb'); await q.waitForTimeout(250); }
      await q.click(`.sidebar [data-route="${r}"]`); await q.waitForTimeout(700);
      if (await q.evaluate(() => document.documentElement.scrollWidth > innerWidth)) over.push(r);
      await q.screenshot({ path: path.join(SHOTS, `${name}-0${i + 1}-${r}.png`), fullPage: true });
    }
    ok(`${name}: no horizontal overflow on any screen`, over.length === 0, over.join(','));
    if (name === 'mobile') { await q.click('[data-more="audit"]').catch(() => {}); ok('mobile: "Load older" works', await waitFor(async () => (await meta(q, '#audtable')).count === 200, 10000)); }
    await c2.close();
  }
  ok('no console errors or page errors', errs.length === 0, JSON.stringify(errs).slice(0, 400));
  console.log(results.join('\n')); console.log(`${results.filter((r) => r.startsWith('PASS')).length}/${results.length} passed`);
  await browser.close(); procs.forEach((k) => k.kill('SIGKILL')); process.exit(results.every((r) => r.startsWith('PASS')) ? 0 : 1);
})().catch((e) => { console.error(e); console.log(results.join('\n')); procs.forEach((k) => k.kill('SIGKILL')); process.exit(2); });
