/**
 * Batch 7.4 TEST: backend text on the approval detail, confirmation step and decision result is rendered as text.
 * A fake backend puts HTML / script payloads in every string field of the approval record, its impact report, its audit
 * references and the decision's error message. Synthetic values only.   node dashboard/test/xss-check-7.4.cjs
 */
const http = require('node:http'); const path = require('node:path'); const { spawn } = require('node:child_process'); const { chromium } = require('playwright');
const ROOT = path.resolve(__dirname, '..', '..'); const X = '<img src=x onerror="window.__pwned=1">'; const S = '<script>window.__pwned=2</script>';
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
const now = Date.now(); const ID = 'apr_0123456789abcdef';
const rec = { id: ID, status: 'PENDING', effectiveStatus: 'PENDING', agentId: 'agt_' + X, sessionId: 'ses_' + S, requestedBy: 'opener' + X, tool: 'tool' + X, args: { note: X + S, [X]: S },
  policyVersion: 1, bindingHash: 'c'.repeat(64), createdAt: now - 1000, expiresAt: now + 3_600_000, reason: S, decidedBy: undefined,
  summary: { risk: 'HIGH' + X, reasons: [X, S], impact: { known: { financialExposure: 12, connectedSystems: ['sys' + X], dataSensitivity: 'pii' + S }, provenance: { financialExposure: 'tool_args', connectedSystems: 'tool_catalog', dataSensitivity: 'tool_catalog' }, missing: ['m' + X], notes: ['n' + S] } } };
const audit = [{ seq: 3, ts: now, orgId: 'o', type: 'approval.requested' + X, correlationId: 'req_' + X, hash: 'd'.repeat(64), sig: 's', data: { by: 'by' + X, code: 'C' + S, decision: 'D' + X, approvalId: ID } }];
const up = http.createServer((req, res) => {
  const p = new URL(req.url || '/', 'http://x').pathname;
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_xssxssxssxssxssx74.syntheticTokenForTestsOnly' });
  if (p === '/v1/auth/session') return ok(res, { userId: 'x-approver', orgId: 'x-org', role: 'SUPER_ADMIN', tokenKind: 'session', permissions: ['approval:decide', 'incident:read', 'audit:read'] });
  if (p === '/v1/status') return ok(res, { backend: 'sqlite', readOnly: false, freshness: { blocked: false, status: 'FRESH' }, adapters: [] });
  if (p === '/v1/audit/verify') return ok(res, { ok: true, checked: 1 });
  if (p === '/v1/monitor/incidents') return ok(res, { items: [], total: 0, limit: 50, nextCursor: null, counts: { total: 0, bySeverity: {}, byStatus: {}, byCategory: {}, firstAt: null, lastAt: null } });
  if (p === '/v1/monitor/approvals') return ok(res, { items: [rec], total: 1, limit: 100, nextCursor: null, counts: { total: 1, byEffectiveStatus: { PENDING: 1 }, storedPendingButExpired: 0, exposure: {} } });
  if (p === '/v1/monitor/audit') return ok(res, { items: audit, total: 1, limit: 50, nextCursor: null, headSeq: 3 });
  if (p === `/v1/approvals/${ID}` && req.method === 'GET') return ok(res, rec);
  if (p === `/v1/approvals/${ID}/decision`) { req.resume(); return res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'INVALID_STATE' + X, message: 'refused ' + X + S } })); }
  res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no such route' } }));
});
up.listen(18805, '127.0.0.1', async () => {
  const d = spawn(process.execPath, ['dashboard/serve.mjs', '4185'], { cwd: ROOT, env: { ...process.env, AIF_API_URL: 'http://127.0.0.1:18805', AIF_DASHBOARD_LOG: '0' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => d.stdout.on('data', (x) => String(x).includes('AIF Command Center') && r()));
  const b = await chromium.launch(); const p = await b.newPage(); const dialogs = []; const errs = []; p.on('dialog', (x) => { dialogs.push(x.message()); x.dismiss(); }); p.on('pageerror', (e) => errs.push(e.message));
  await p.goto('http://127.0.0.1:4185/', { waitUntil: 'networkidle' }); await p.fill('#orgId', 'x-org'); await p.fill('#userId', 'x-approver'); await p.fill('#password', 'synthetic-password-1'); await p.click('#loginbtn');
  await p.waitForSelector('[data-banner]'); await p.waitForTimeout(800); await p.click('.sidebar [data-route="approvals"]'); await p.waitForTimeout(400);
  const results = [];
  const check = async (label) => {
    const injected = await p.evaluate(() => document.querySelectorAll('.content img, .content script, .content [onerror]').length);
    const literal = (await p.textContent('.content')).includes('<img src=x');
    results.push(`${injected === 0 && literal ? 'PASS' : 'FAIL'}  ${label}: payload shown as text, no element injected (${injected} injected, literal=${literal})`);
  };
  await check('approvals list');
  await p.click(`[data-review="${ID}"]`); await p.waitForSelector('[data-section="approval-detail"]'); await p.waitForTimeout(500); await check('approval detail + audit references');
  await p.click('[data-decide="APPROVED"]'); await p.waitForSelector('[data-confirm]'); await check('confirmation step');
  await p.fill('#afpassword', 'synthetic-password-1'); await p.check('#afreviewed'); await p.click('#afconfirm'); await p.waitForSelector('[data-outcome]'); await check('decision result (backend error message)');
  results.push(`${(await p.getAttribute('[data-outcome]', 'data-outcome')) === 'refused' ? 'PASS' : 'FAIL'}  a 409 carrying payloads is still shown as "refused", not as a success`);
  const pwned = await p.evaluate(() => window.__pwned);
  results.push(`${pwned === undefined && dialogs.length === 0 && errs.length === 0 ? 'PASS' : 'FAIL'}  no payload executed (window.__pwned=${pwned}, dialogs=${dialogs.length}, page errors=${errs.length})`);
  console.log(results.join('\n')); console.log(`${results.filter((x) => x.startsWith('PASS')).length}/${results.length} passed`);
  await b.close(); d.kill(); up.close(); process.exit(results.every((x) => x.startsWith('PASS')) ? 0 : 1);
});
