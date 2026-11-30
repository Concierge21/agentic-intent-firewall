/** Batch 7.2 dashboard unit tests: response validation and metric derivation (pure modules, no DOM, no network). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as V from '../src/validate.ts';
import * as M from '../src/live-metrics.ts';

const dec = (seq: number, ts: number, decision: string, extra: Record<string, unknown> = {}) => ({ seq, ts, type: 'decision', orgId: 'o', correlationId: 'req_' + seq, hash: 'h'.repeat(64), sig: 's',
  data: { agentId: 'agt_1', userId: 'u', sessionId: 'ses_1', tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, decision, risk: 'LOW', riskScore: 1, riskFactors: [], reasons: ['r'], findings: [], matchedRules: [], provenance: { tainted: false, injectionSuspected: false }, status: 'EXECUTED', ...extra } });

test('session: valid shape accepted, unknown fields dropped, missing fields refused', () => {
  const s = V.session({ userId: 'nw-root', orgId: 'org', role: 'SUPER_ADMIN', tokenId: 'tok_x', tokenKind: 'session', expiresAt: 5, permissions: ['audit:read'], token: 'aift.SECRET' });
  assert.deepEqual(Object.keys(s).sort(), ['expiresAt', 'orgId', 'permissions', 'role', 'tokenKind', 'userId']);
  assert.ok(!JSON.stringify(s).includes('SECRET'), 'a token-like field is never copied');
  assert.throws(() => V.session({ orgId: 'o', role: 'R' }), V.InvalidData);
  assert.throws(() => V.session('nope'), V.InvalidData);
});

test('audit page: malformed entries are dropped and counted, a non-list is refused', () => {
  const p = V.auditPage({ total: 4, entries: [dec(1, 10, 'ALLOW'), dec(2, 11, 'MAYBE'), { seq: 'x' }, dec(3, 12, 'BLOCK')] });
  assert.equal(p.entries.items.length, 2); assert.equal(p.entries.dropped, 2); assert.equal(p.total, 4);
  assert.throws(() => V.auditPage({ total: 1, entries: 'oops' }), V.InvalidData);
  assert.throws(() => V.auditPage({ entries: [] }), V.InvalidData);
});

test('decision entry: findings normalised, arguments previewed (primitives only, bounded)', () => {
  const e = V.auditEntry(dec(1, 10, 'BLOCK', { findings: [{ code: 'DLP_SECRETS', severity: 'high', detail: 'x' }, { code: 'X', severity: 'weird' }], args: { to: 'o***@acme.com', nested: { a: 1 }, list: [1, 2], long: 'y'.repeat(500) } }));
  assert.equal(e.decision, 'BLOCK'); assert.equal(e.decisionEntry!.findings[1].severity, 'low');
  assert.match(e.decisionEntry!.argsPreview, /^to=o\*\*\*@acme\.com, nested=\{…\}, list=\[2\], long=y{60}$/);
  assert.ok(e.decisionEntry!.argsPreview.length <= 240);
});

test('agent info: only descriptive fields are kept (no key material ever)', () => {
  const a = V.agentInfo({ id: 'agt_1', name: 'Bot', status: 'active', epoch: 2, grants: { issue_refund: { maxAmount: 1000 }, get_customer: {} }, limits: { dailySpend: 2500 }, environment: 'production', keyIssuedAt: 1, keyHash: 'deadbeef', apiKey: 'aifk.agt_1.SECRET' });
  const js = JSON.stringify(a);
  assert.ok(!js.includes('SECRET') && !js.includes('deadbeef'));
  assert.deepEqual(a.grants, [{ tool: 'issue_refund', maxAmount: 1000 }, { tool: 'get_customer', maxAmount: undefined }]);
  assert.equal(a.dailySpend, 2500);
});

test('executions: unknown states are dropped; finance aggregates only count real records', () => {
  const r = V.executions([
    { id: 'e1', agentId: 'a', tool: 'issue_refund', state: 'SUCCEEDED', sideEffecting: true, amount: 50, authorizedAt: 1 },
    { id: 'e2', agentId: 'a', tool: 'issue_refund', state: 'UNKNOWN', sideEffecting: true, amount: 40.77, authorizedAt: 2 },
    { id: 'e3', agentId: 'a', tool: 'issue_refund', state: 'PENDING', sideEffecting: true, amount: 10, authorizedAt: 3 },
    { id: 'e4', agentId: 'a', tool: 'issue_refund', state: 'FAILED', sideEffecting: true, amount: 99, authorizedAt: 4 },
    { id: 'e5', agentId: 'a', tool: 'get_customer', state: 'SUCCEEDED', sideEffecting: false, authorizedAt: 5 },
    { id: 'e6', agentId: 'a', tool: 'x', state: 'HACKED', authorizedAt: 6 },
  ]);
  assert.equal(r.items.length, 5); assert.equal(r.dropped, 1);
  const f = M.finance(r.items);
  assert.equal(f.records, 4); assert.equal(f.succeededAmount, 50); assert.equal(f.unknown, 1); assert.equal(f.unknownAmount, 40.77);
  assert.equal(f.reservedCount, 2); assert.equal(Math.round(f.reservedAmount * 100), 5077, 'reserved = PENDING + EXECUTING + UNKNOWN, FAILED is released');
  assert.deepEqual(f.financialTools, ['issue_refund']);
  assert.equal(M.restricted(r.items).length, 2, 'FAILED + UNKNOWN');
});

test('decision counts and trend buckets are exact counts of the records passed in', () => {
  const now = Date.UTC(2026, 10, 6, 12, 30);
  const ds = [dec(1, now - 1000, 'ALLOW'), dec(2, now - 3_600_000 - 5, 'BLOCK'), dec(3, now - 2 * 86_400_000, 'REQUIRE_APPROVAL'), dec(4, now - 40 * 86_400_000, 'ALLOW')].map((x) => V.auditEntry(x).decisionEntry!);
  assert.deepEqual(M.decisionCounts(ds), { total: 4, ALLOW: 2, BLOCK: 1, REQUIRE_APPROVAL: 1 });
  const h = M.trend(ds, '24h', now); assert.equal(h.length, 24); assert.equal(h.reduce((a, b) => a + b.monitored, 0), 2, 'only the last 24 hours');
  assert.equal(h[23].monitored, 1); assert.equal(h[22].blocked, 1);
  const w = M.trend(ds, '7d', now); assert.equal(w.length, 7); assert.equal(w.reduce((a, b) => a + b.monitored, 0), 3); assert.equal(w[4].approvals, 1);
  assert.equal(M.trend([], '30d', now).every((b) => b.monitored === 0), true, 'empty input gives empty buckets, not invented values');
});

test('approval counts, finding tally, ledger spend today, referenced agents', () => {
  const as = V.approvals([{ id: 'a1', status: 'PENDING', agentId: 'x', tool: 't', createdAt: 3, args: { amount: 500 } }, { id: 'a2', status: 'CONSUMED', agentId: 'y', tool: 't', createdAt: 1 }, { nope: 1 }]);
  assert.equal(as.dropped, 1); assert.equal(as.items[0].amount, 500);
  const c = M.approvalCounts(as.items); assert.equal(c.PENDING, 1); assert.equal(c.CONSUMED, 1); assert.equal(c.REJECTED, 0);
  const ds = [dec(1, 5, 'BLOCK', { findings: [{ code: 'DLP_SECRETS', severity: 'high', detail: '' }] }), dec(2, 6, 'BLOCK', { agentId: 'z', findings: [{ code: 'DLP_SECRETS', severity: 'critical', detail: '' }, { code: 'SSRF_BLOCKED', severity: 'high', detail: '' }] })].map((x) => V.auditEntry(x).decisionEntry!);
  assert.deepEqual(M.findingTally(ds), [{ code: 'DLP_SECRETS', count: 2, worst: 'critical' }, { code: 'SSRF_BLOCKED', count: 1, worst: 'high' }]);
  assert.equal(M.worstSeverity(ds[1]), 'critical');
  const now = Date.UTC(2026, 10, 6, 12); const es = V.executions([{ id: 'e', agentId: 'z', tool: 'r', state: 'SUCCEEDED', amount: 20, authorizedAt: now - 1000 }, { id: 'f', agentId: 'z', tool: 'r', state: 'FAILED', amount: 5, authorizedAt: now - 1000 }, { id: 'g', agentId: 'z', tool: 'r', state: 'SUCCEEDED', amount: 7, authorizedAt: now - 86_400_000 }]).items;
  assert.equal(M.ledgerSpendToday(es, now).get('z'), 20, 'today only, FAILED excluded');
  assert.deepEqual(M.referencedAgents(ds, es, as.items), ['z', 'agt_1', 'x', 'y'], 'most recently active first');
});

test('status and verify validators', () => {
  const s = V.serviceStatus({ backend: 'sqlite', readOnly: false, freshness: { blocked: false, status: 'FRESH' }, adapters: [{ name: 'pay', mode: 'simulated' }, { bad: 1 }], notifier: { name: 'none', mode: 'unconfigured' } });
  assert.equal(s.adapters.length, 1); assert.equal(s.freshness.status, 'FRESH');
  assert.deepEqual(V.verify({ ok: true, checked: 3 }), { ok: true, checked: 3 });
  assert.throws(() => V.verify({ checked: 3 }), V.InvalidData);
  assert.throws(() => V.health({}), V.InvalidData);
});
