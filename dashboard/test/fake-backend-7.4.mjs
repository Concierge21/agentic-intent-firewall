/**
 * Batch 7.4 TEST FIXTURE: a backend whose approval DECISIONS misbehave, to prove the dashboard never shows an uncertain
 * or failed decision as a success, and never sends a decision when the record changed after review.
 * Every approval is PENDING and stays PENDING. Per approval id (suffix):
 *   …a0  decision never answers (the dashboard server times out: 504)    …b0  decision returns HTTP 500
 *   …c0  decision returns 200 but the record does not confirm it          …d0  decision connection is dropped (502)
 *   …e0  after GET /__change?<id's last two characters>, the record reads as APPROVED by someone else (stale: must not be sent)
 *   …f0  after GET /__change?<id's last two characters>, the binding hash differs (changed: must not be sent)
 * GET /__posts (not under /v1, never proxied) returns how many decision POSTs each id received.
 * Synthetic values only. Usage: node fake-backend-7.4.mjs <port>
 */
import http from 'node:http';
const PORT = Number(process.argv[2] || 18832);
const ok = (res, data) => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true, data }));
const now = Date.now();
const MODES = ['a0', 'b0', 'c0', 'd0', 'e0', 'f0'];
const ID = (m) => `apr_00000000000000${m}`;
const H1 = 'a'.repeat(64), H2 = 'b'.repeat(64);
const reads = {}; const posts = {}; const changed = new Set();   // changed by the script at a fixed moment; counting reads depended on when a poll came
const rec = (m, n) => {
  const base = { id: ID(m), status: 'PENDING', effectiveStatus: 'PENDING', agentId: 'agt_0123456789ab', sessionId: 'ses_fake', requestedBy: 'fake-opener', tool: 'issue_refund',
    args: { customer_id: 7, amount: 100 + MODES.indexOf(m) }, policyVersion: 1, bindingHash: H1, createdAt: now - 60_000, expiresAt: now + 3_600_000,
    summary: { risk: 'HIGH', reasons: [`fixture mode ${m}`], impact: { known: { financialExposure: 100 + MODES.indexOf(m), connectedSystems: ['pay'] }, provenance: { financialExposure: 'tool_args', connectedSystems: 'tool_catalog' }, missing: [], notes: [] } } };
  if (m === 'e0' && changed.has(m)) return { ...base, status: 'APPROVED', effectiveStatus: 'APPROVED', decidedBy: 'another-approver', decidedAt: now };
  if (m === 'f0' && changed.has(m)) return { ...base, bindingHash: H2 };
  return base;
};
http.createServer((req, res) => {
  const p = new URL(req.url || '/', 'http://x').pathname;
  if (p === '/__change') { changed.add(req.url.split('?')[1]); return ok(res, {}); }
  if (p === '/__posts') return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(posts));
  if (p === '/v1/health') return ok(res, { status: 'ok' });
  if (p === '/v1/auth/login') return ok(res, { token: 'aift.tok_fakefakefakefake74.syntheticTokenForTestsOnly', expiresAt: now + 3_600_000 });
  if (p === '/v1/auth/logout') return ok(res, { loggedOut: true });
  if (p === '/v1/auth/session') return ok(res, { userId: 'fake-approver', orgId: 'fake-org', role: 'APPROVER', tokenKind: 'session', expiresAt: now + 3_600_000, permissions: ['approval:decide', 'incident:read'] });
  if (p === '/v1/monitor/incidents') return ok(res, { items: [], total: 0, limit: 50, nextCursor: null, counts: { total: 0, bySeverity: {}, byStatus: {}, byCategory: {}, firstAt: null, lastAt: null } });
  if (p === '/v1/monitor/approvals') {
    const items = MODES.map((m) => rec(m, 0)); const by = { PENDING: items.length };
    return ok(res, { items, total: items.length, limit: 100, nextCursor: null, counts: { total: items.length, byEffectiveStatus: by, storedPendingButExpired: 0, exposure: {} } });
  }
  let m = /^\/v1\/approvals\/(apr_[0-9a-f]{16})$/.exec(p);
  if (m && req.method === 'GET') { const mode = m[1].slice(-2); if (!MODES.includes(mode)) return res.writeHead(404).end('{}'); reads[mode] = (reads[mode] ?? 0) + 1; return ok(res, rec(mode, reads[mode])); }
  m = /^\/v1\/approvals\/(apr_[0-9a-f]{16})\/decision$/.exec(p);
  if (m && req.method === 'POST') {
    const mode = m[1].slice(-2); posts[mode] = (posts[mode] ?? 0) + 1;
    req.resume();
    if (mode === 'a0') return;                                                            // never answers
    if (mode === 'b0') return res.writeHead(500, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'INTERNAL', message: 'internal error' } }));
    if (mode === 'c0') return ok(res, { ...rec(mode, 0), status: 'APPROVED', decidedBy: 'not-you', decidedAt: now });
    if (mode === 'd0') return req.socket.destroy();
    return ok(res, { ...rec(mode, 0), status: 'APPROVED', decidedBy: 'fake-approver', decidedAt: Date.now() });   // e0 / f0 must never get here
  }
  res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: false, error: { code: 'NOT_FOUND', message: 'no such route' } }));
}).listen(PORT, '127.0.0.1', () => console.log(`fake backend 7.4 on ${PORT}`));
