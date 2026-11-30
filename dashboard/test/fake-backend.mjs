/**
 * Batch 7.2 TEST FIXTURE: a deliberately broken "backend" used only to verify that the dashboard labels failures
 * honestly. Valid health / login / session / status / verify; malformed audit pages; 500 on incidents; an empty
 * approval list; /v1/executions never answers (timeout). Synthetic values only. Usage: node fake-backend.mjs <port>
 */
import http from 'node:http';
const PORT = Number(process.argv[2] || 18802);
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
http.createServer((req, res) => {
  const p = (req.url || '').split('?')[0];
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_fakefakefakefake00.syntheticTokenForTestsOnly', expiresAt: Date.now() + 3_600_000 });
  if (p === '/v1/auth/logout') return ok(res, { loggedOut: true });
  if (p === '/v1/auth/session') return ok(res, { userId: 'fake-admin', orgId: 'fake-org', role: 'SUPER_ADMIN', tokenKind: 'session', expiresAt: Date.now() + 3_600_000,
    permissions: ['audit:read', 'approval:decide', 'execution:read', 'incident:read', 'agent:suspend'] });
  if (p === '/v1/status') return ok(res, { backend: 'sqlite', readOnly: false, freshness: { blocked: false, status: 'FRESH' }, adapters: [], notifier: { name: 'none', mode: 'unconfigured' } });
  if (p === '/v1/audit/verify') return ok(res, { ok: true, checked: 0 });
  if (p === '/v1/audit') return (req.url || '').includes('type=decision') ? ok(res, { total: 3, entries: 'not-a-list' }) : res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true,"data":{"total":');
  if (p === '/v1/incidents') return res.writeHead(500, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'INTERNAL', message: 'internal error' } }));
  if (p === '/v1/approvals') return ok(res, []);
  if (p === '/v1/executions') return;                                         // hang: never answers
  res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'not found' } }));
}).listen(PORT, '127.0.0.1', () => console.log(`fake backend on ${PORT}`));
