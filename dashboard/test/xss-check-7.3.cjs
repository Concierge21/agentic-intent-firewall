/**
 * Batch 7.3 TEST: backend-supplied text from the /v1/monitor/* views is rendered as text, never as markup.
 * A fake backend puts HTML / script payloads in every string field of every monitor view (agent names and ids,
 * tools, finding and anomaly codes, incident category / summary / containment, approval fields, audit entries).
 *   node dashboard/test/xss-check-7.3.cjs
 */
const http = require('node:http'); const path = require('node:path'); const { spawn } = require('node:child_process'); const { chromium } = require('playwright');
const ROOT = path.resolve(__dirname, '..', '..'); const X = '<img src=x onerror="window.__pwned=1">'; const S = '<script>window.__pwned=2</script>';
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
const now = Date.now(); const A = 'agt_' + X;
const dec = { seq: 7, ts: now - 1000, orgId: 'o', type: 'decision', correlationId: 'req_' + X, hash: 'a'.repeat(64), sig: 's', data: { agentId: A, userId: X, sessionId: 'ses_' + X, tool: 'tool' + X, args: { note: X + S }, decision: 'BLOCK', risk: 'HIGH' + X, riskScore: 9, riskFactors: [X], reasons: [S], findings: [{ code: 'CODE' + X, severity: 'high', detail: S }], matchedRules: [X], provenance: { tainted: true, injectionSuspected: true }, status: 'DENIED' + X } };
const page = (items, extra = {}) => ({ items, total: items.length, limit: 100, nextCursor: null, ...extra });
const tal = (code) => ({ code, count: 1, worstSeverity: 'high', bySeverity: { high: 1 }, firstAt: now - 1000, lastAt: now - 1000 });
const up = http.createServer((req, res) => {
  const p = new URL(req.url || '/', 'http://x').pathname;
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_xssxssxssxssxssx73.syntheticTokenForTestsOnly' });
  if (p === '/v1/auth/session') return ok(res, { userId: 'x-admin', orgId: 'x-org', role: 'SUPER_ADMIN', tokenKind: 'session', permissions: ['audit:read', 'approval:decide', 'execution:read', 'incident:read', 'agent:suspend'] });
  if (p === '/v1/status') return ok(res, { backend: 'sqlite' + X, readOnly: false, freshness: { blocked: false, status: S }, adapters: [{ name: X, mode: 'simulated' }] });
  if (p === '/v1/audit/verify') return ok(res, { ok: true, checked: 1 });
  if (p === '/v1/monitor/decisions') return ok(res, { range: { from: now - 86_400_000, to: now, bucketMs: 3_600_000 }, asOf: now, headSeq: 7,
    decisions: { total: 1, byDecision: { ALLOW: 0, BLOCK: 1, REQUIRE_APPROVAL: 0 }, unrecognisedDecision: {}, byStatus: { [X]: 1 }, withFindings: 1, tainted: 1, injectionSuspected: 1 },
    byAgent: [{ agentId: A, total: 1, ALLOW: 0, BLOCK: 1, REQUIRE_APPROVAL: 0, firstAt: now - 1000, lastAt: now - 1000 }],
    buckets: Array.from({ length: 25 }, (_, i) => ({ start: Math.floor((now - 86_400_000) / 3_600_000) * 3_600_000 + i * 3_600_000, total: i === 24 ? 1 : 0, ALLOW: 0, BLOCK: i === 24 ? 1 : 0, REQUIRE_APPROVAL: 0 })),
    findings: [tal('CODE' + X)], anomalies: [tal('ANOM' + S)], events: {} });
  if (p === '/v1/monitor/audit') return ok(res, page([dec], { headSeq: 7 }));
  if (p === '/v1/monitor/approvals') return ok(res, page([{ id: 'apr_' + X, status: 'PENDING', effectiveStatus: 'PENDING', agentId: A, requestedBy: X, tool: 'issue_refund' + X, args: { memo: X }, createdAt: now, expiresAt: now + 60_000, reason: S, decidedBy: X, recordedExposure: 5, summary: { risk: 'HIGH', reasons: [S] } }],
    { counts: { total: 1, byEffectiveStatus: { PENDING: 1 }, storedPendingButExpired: 0, exposure: { PENDING: { withAmount: 1, withoutAmount: 0, amount: 5 } } } }));
  if (p === '/v1/monitor/executions') return ok(res, page([{ id: 'jti_' + X, agentId: A, tool: 'pay' + X, state: 'UNKNOWN', sideEffecting: true, amount: 10, authorizedAt: now, detail: S }], { counts: { total: 1, byState: { UNKNOWN: 1 } } }));
  if (p === '/v1/monitor/finance') return ok(res, { asOf: now, ledger: { records: 1, byState: { UNKNOWN: { count: 1, withAmount: 1, withoutAmount: 0, amount: 10 } }, reserved: { count: 1, withoutAmount: 0, amount: 10 }, retention: { finishedRetainedMs: 86_400_000, oldestRetainedFinishedAt: null } },
    spendCounter: { day: Math.floor(now / 86_400_000), totalToday: 10, perAgent: [{ agentId: A, today: 10, days: [{ start: Math.floor(now / 86_400_000) * 86_400_000, counted: 10 }] }] } });
  if (p === '/v1/monitor/incidents') return ok(res, page([{ id: 'inc_' + X, category: X, severity: 'high', agentId: A, sessionId: S, correlationId: X, summary: S, containment: [X, S], status: 'OPEN', createdAt: now }],
    { counts: { total: 1, bySeverity: { high: 1 }, byStatus: { OPEN: 1 }, byCategory: { [X]: 1 }, firstAt: now, lastAt: now } }));
  if (p === '/v1/monitor/agents') return ok(res, page([{ id: A, name: 'Agent' + X + S, status: 'active', grants: { [X]: { maxAmount: 1 } }, limits: { dailySpend: 100 }, environment: X }], { counts: { registered: 1, byStatus: { active: 1 } } }));
  res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no such route' } }));
});
up.listen(18804, '127.0.0.1', async () => {
  const d = spawn(process.execPath, ['dashboard/serve.mjs', '4184'], { cwd: ROOT, env: { ...process.env, AIF_API_URL: 'http://127.0.0.1:18804', AIF_DASHBOARD_LOG: '0' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => d.stdout.on('data', (x) => String(x).includes('AIF Command Center') && r()));
  const b = await chromium.launch(); const p = await b.newPage(); const dialogs = []; const errs = []; p.on('dialog', (x) => { dialogs.push(x.message()); x.dismiss(); }); p.on('pageerror', (e) => errs.push(e.message));
  await p.goto('http://127.0.0.1:4184/', { waitUntil: 'networkidle' }); await p.fill('#orgId', 'x-org'); await p.fill('#userId', 'x-admin'); await p.fill('#password', 'synthetic-password-1'); await p.click('#loginbtn');
  await p.waitForSelector('[data-banner]'); await p.waitForTimeout(1500);
  const results = [];
  results.push(`${!(await p.$('[data-compat]')) ? 'PASS' : 'FAIL'}  monitor views in use (no compatibility mode)`);
  for (const r of ['command', 'activity', 'threats', 'approvals', 'agents', 'finance', 'audit']) {
    await p.click(`.sidebar [data-route="${r}"]`); await p.waitForTimeout(400);
    await p.$$eval('tr[data-exp]', (rows) => rows.forEach((x) => x.click()));                // open every detail row
    await p.click('#bell'); await p.waitForTimeout(100); await p.keyboard.press('Escape');
    const injected = await p.evaluate(() => document.querySelectorAll('.content img, .content script, #notifbody img, #notifbody script, .content [onerror]').length);
    const literal = (await p.textContent('.content')).includes('<img src=x');
    results.push(`${injected === 0 && literal ? 'PASS' : 'FAIL'}  ${r}: payload shown as text, no element injected (${injected} injected, literal=${literal})`);
  }
  const pwned = await p.evaluate(() => window.__pwned);
  results.push(`${pwned === undefined && dialogs.length === 0 && errs.length === 0 ? 'PASS' : 'FAIL'}  no payload executed (window.__pwned=${pwned}, dialogs=${dialogs.length}, page errors=${errs.length})`);
  console.log(results.join('\n')); console.log(`${results.filter((x) => x.startsWith('PASS')).length}/${results.length} passed`);
  await b.close(); d.kill(); up.close(); process.exit(results.every((x) => x.startsWith('PASS')) ? 0 : 1);
});
