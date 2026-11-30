/**
 * Batch 7.2 TEST: backend-supplied text is rendered as text, never as markup. A fake backend returns records whose
 * string fields contain HTML / script payloads; the dashboard must display them literally and run none of them.
 *   node dashboard/test/xss-check.cjs
 */
const http = require('node:http'); const path = require('node:path'); const { spawn } = require('node:child_process'); const { chromium } = require('playwright');
const ROOT = path.resolve(__dirname, '..', '..'); const X = '<img src=x onerror="window.__pwned=1">'; const S = '<script>window.__pwned=2</script>';
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
const now = Date.now();
const dec = { seq: 1, ts: now - 1000, orgId: 'o', type: 'decision', correlationId: 'req_' + X, hash: 'a'.repeat(64), sig: 's', data: { agentId: 'agt_x', userId: X, sessionId: 'ses_1', tool: 'tool' + X, args: { note: X + S }, decision: 'BLOCK', risk: 'HIGH' + X, riskScore: 9, riskFactors: [X], reasons: [S], findings: [{ code: 'CODE' + X, severity: 'high', detail: S }], matchedRules: [X], provenance: { tainted: true, injectionSuspected: true }, status: 'BLOCKED' } };
const up = http.createServer((req, res) => {
  const p = (req.url || '').split('?')[0];
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_xssxssxssxssxssxss00.syntheticTokenForTestsOnly' });
  if (p === '/v1/auth/session') return ok(res, { userId: 'x-admin', orgId: 'x-org', role: 'SUPER_ADMIN', tokenKind: 'session', permissions: ['audit:read', 'approval:decide', 'execution:read', 'incident:read', 'agent:suspend'] });
  if (p === '/v1/status') return ok(res, { backend: 'sqlite' + X, readOnly: false, freshness: { blocked: false, status: S }, adapters: [{ name: X, mode: 'simulated' }] });
  if (p === '/v1/audit/verify') return ok(res, { ok: true, checked: 1 });
  if (p === '/v1/audit') return ok(res, { total: 1, entries: [dec] });
  if (p === '/v1/incidents') return ok(res, [{ id: 'inc_1', category: X, severity: 'high', agentId: 'agt_x', summary: S, status: 'OPEN', createdAt: now }]);
  if (p === '/v1/approvals') return ok(res, [{ id: 'apr_1', status: 'PENDING', agentId: 'agt_x', requestedBy: X, tool: 'issue_refund' + X, args: { amount: 5, memo: X }, createdAt: now, summary: { risk: 'HIGH', reasons: [S] } }]);
  if (p === '/v1/executions') return ok(res, [{ id: 'exe_1', agentId: 'agt_x', tool: 'pay' + X, state: 'UNKNOWN', sideEffecting: true, amount: 10, authorizedAt: now }]);
  if (p.startsWith('/v1/agents/')) return ok(res, { id: 'agt_x', name: 'Agent' + X + S, status: 'active', grants: { [X]: { maxAmount: 1 } }, limits: { dailySpend: 100 }, environment: X });
  res.writeHead(404).end('{}');
});
up.listen(18803, '127.0.0.1', async () => {
  const d = spawn(process.execPath, ['dashboard/serve.mjs', '4183'], { cwd: ROOT, env: { ...process.env, AIF_API_URL: 'http://127.0.0.1:18803' }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => d.stdout.on('data', (x) => String(x).includes('AIF Command Center') && r()));
  const b = await chromium.launch(); const p = await b.newPage(); const dialogs = []; p.on('dialog', (x) => { dialogs.push(x.message()); x.dismiss(); });
  await p.goto('http://127.0.0.1:4183/', { waitUntil: 'networkidle' }); await p.fill('#orgId', 'x-org'); await p.fill('#userId', 'x-admin'); await p.fill('#password', 'synthetic-password-1'); await p.click('#loginbtn');
  await p.waitForSelector('[data-banner]'); await p.waitForTimeout(1500);
  const results = [];
  for (const r of ['command', 'activity', 'threats', 'approvals', 'agents', 'finance', 'audit']) {
    await p.click(`.sidebar [data-route="${r}"]`); await p.waitForTimeout(400);
    await p.$$eval('tr[data-exp]', (rows) => rows.forEach((x) => x.click()));                // open every detail row
    await p.click('#bell'); await p.waitForTimeout(100); await p.keyboard.press('Escape');
    const injected = await p.evaluate(() => document.querySelectorAll('.content img, .content script, #notifbody img, #notifbody script').length);
    const literal = (await p.textContent('.content')).includes('<img src=x');
    results.push(`${injected === 0 && literal ? 'PASS' : 'FAIL'}  ${r}: payload shown as text, no element injected (${injected} injected, literal=${literal})`);
  }
  const pwned = await p.evaluate(() => window.__pwned);
  results.push(`${pwned === undefined && dialogs.length === 0 ? 'PASS' : 'FAIL'}  no payload executed (window.__pwned=${pwned}, dialogs=${dialogs.length})`);
  console.log(results.join('\n')); console.log(`${results.filter((x) => x.startsWith('PASS')).length}/${results.length} passed`);
  await b.close(); d.kill(); up.close(); process.exit(results.every((x) => x.startsWith('PASS')) ? 0 : 1);
});
