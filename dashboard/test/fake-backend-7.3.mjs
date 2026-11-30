/**
 * Batch 7.3 TEST FIXTURE: a deliberately broken backend that HAS the /v1/monitor views, each failing in a different
 * way, to verify the dashboard labels every failure honestly (no numbers, no demo data, no silent fallback):
 *   decisions: inconsistent aggregate (parts do not add up)      audit: a record repeated across pages
 *   executions?state=UNKNOWN: empty page with a cursor          agents: inconsistent counts
 *   incidents: HTTP 500 (probe too)                              finance: never answers (timeout)
 *   approvals: valid and empty                                   executions?hasAmount=true: valid
 * Synthetic values only. Usage: node fake-backend-7.3.mjs <port>
 */
import http from 'node:http';
const PORT = Number(process.argv[2] || 18812);
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
const now = Date.now();
const entry = (seq) => ({ seq, ts: now - seq * 1000, orgId: 'fake-org', type: 'auth.login', correlationId: 'req_' + seq, hash: 'b'.repeat(64), sig: 's', data: { userId: 'fake-admin' } });
http.createServer((req, res) => {
  const u = new URL(req.url || '/', 'http://x'); const p = u.pathname; const q = u.searchParams;
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_fakefakefakefake73.syntheticTokenForTestsOnly', expiresAt: now + 3_600_000 });
  if (p === '/v1/auth/logout') return ok(res, { loggedOut: true });
  if (p === '/v1/auth/session') return ok(res, { userId: 'fake-admin', orgId: 'fake-org', role: 'SUPER_ADMIN', tokenKind: 'session', expiresAt: now + 3_600_000,
    permissions: ['audit:read', 'approval:decide', 'execution:read', 'incident:read', 'agent:suspend'] });
  if (p === '/v1/status') return ok(res, { backend: 'sqlite', readOnly: false, freshness: { blocked: false, status: 'FRESH' }, adapters: [], notifier: { name: 'none', mode: 'unconfigured' } });
  if (p === '/v1/audit/verify') return ok(res, { ok: true, checked: 0 });
  if (p === '/v1/monitor/decisions') return ok(res, { range: { from: now - 86_400_000, to: now, bucketMs: 3_600_000 }, asOf: now, headSeq: 9,
    decisions: { total: 999, byDecision: { ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 }, unrecognisedDecision: {}, byStatus: {} }, byAgent: [], buckets: [{ start: now, total: 3, ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 }], findings: [], anomalies: [], events: {} });
  if (p === '/v1/monitor/audit') return q.get('cursor') ? ok(res, { items: [entry(4), entry(3)], total: 5, limit: 100, nextCursor: null, headSeq: 5 }) : ok(res, { items: [entry(5), entry(4)], total: 5, limit: 100, nextCursor: '4', headSeq: 5 });
  if (p === '/v1/monitor/approvals') return ok(res, { items: [], total: 0, limit: 100, nextCursor: null, counts: { total: 0, byEffectiveStatus: { PENDING: 0 }, storedPendingButExpired: 0, exposure: {} } });
  if (p === '/v1/monitor/executions') return q.get('state') === 'UNKNOWN'
    ? ok(res, { items: [], total: 3, limit: 100, nextCursor: '1:jti_' + '0'.repeat(24), counts: { total: 0, byState: {} } })
    : ok(res, { items: [{ id: 'jti_' + 'a'.repeat(24), agentId: 'agt_x', tool: 'issue_refund', state: 'SUCCEEDED', sideEffecting: true, amount: 12.5, authorizedAt: now - 5000, finishedAt: now - 4000 }], total: 1, limit: 50, nextCursor: null, counts: { total: 1, byState: { SUCCEEDED: 1 } } });
  if (p === '/v1/monitor/agents') return ok(res, { items: [], total: 0, limit: 100, nextCursor: null, counts: { registered: 7, byStatus: { active: 1 } } });
  if (p === '/v1/monitor/incidents') return res.writeHead(500, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'INTERNAL', message: 'internal error' } }));
  if (p === '/v1/monitor/finance') return;                                      // hang: never answers
  res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no such route' } }));
}).listen(PORT, '127.0.0.1', () => console.log(`fake backend 7.3 on ${PORT}`));
