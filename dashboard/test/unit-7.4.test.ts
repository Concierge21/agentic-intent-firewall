/** Batch 7.4 dashboard unit tests: request allowlist, decision outcome classification (never a false success), decision gating, approval detail validation. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, postAllowed, DECISION_TIMEOUT_MS, decide } from '../src/api.ts';
import * as AF from '../src/approval-flow.ts';
import * as V from '../src/validate.ts';

const H = 'a'.repeat(64);
const rec = (o: Record<string, unknown> = {}) => ({ id: 'apr_0123456789abcdef', status: 'PENDING', agentId: 'agt_0123456789ab', sessionId: 'ses_1', requestedBy: 'nw-root', tool: 'issue_refund',
  args: { customer_id: 7, amount: 345.5 }, policyVersion: 3, bindingHash: H, createdAt: 1000, expiresAt: 10_000_000,
  summary: { risk: 'HIGH', reasons: ['refund above 100'], impact: { known: { financialExposure: 345.5, connectedSystems: ['pay'], reversible: false }, provenance: { financialExposure: 'tool_args', connectedSystems: 'tool_catalog', reversible: 'tool_catalog' }, missing: [], notes: [] } }, sig: 'SECRET-SIG', dedupeKey: 'SECRET-DEDUPE', ...o });

test('the client can POST only login, logout and a well-formed decision path', async () => {
  for (const p of ['/v1/auth/login', '/v1/auth/logout', '/v1/approvals/apr_0123456789abcdef/decision']) assert.ok(postAllowed(p), p);
  for (const p of ['/v1/approvals/apr_0123456789abcdef/revoke', '/v1/approvals/apr_0123456789ABCDEF/decision', '/v1/approvals/apr_012345678/decision', '/v1/approvals/apr_0123456789abcdef/decision/x',
    '/v1/approvals/../policies', '/v1/policies', '/v1/killswitch', '/v1/agents', '/v1/executions/x/resolve']) assert.ok(!postAllowed(p), p);
  assert.ok(DECISION_TIMEOUT_MS > 15_000, 'longer than the dashboard server upstream timeout');
  await assert.rejects(decide('apr_x', 'APPROVED', H, ''), /invalid approval id/);
  await assert.rejects(decide('apr_0123456789abcdef', 'MAYBE' as any, H, ''), /invalid decision/);
  await assert.rejects(decide('apr_0123456789abcdef', 'APPROVED', 'nothex', ''), /invalid binding hash/);
});

test('outcome classification: "recorded" only for a 200 that confirms this decision by this user; definitive 4xx = refused; everything uncertain = unknown', () => {
  const ok = AF.classify('APPROVED', 'nw-approver', { data: { status: 'APPROVED', decidedBy: 'nw-approver', decidedAt: 5 } }, 9);
  assert.equal(ok.kind, 'recorded'); assert.match(ok.detail, /HTTP 200/);
  for (const data of [{ status: 'REJECTED', decidedBy: 'nw-approver', decidedAt: 5 }, { status: 'APPROVED', decidedBy: 'someone-else', decidedAt: 5 }, { status: 'APPROVED', decidedBy: 'nw-approver' }, undefined, 'x'])
    assert.equal(AF.classify('APPROVED', 'nw-approver', { data }, 9).kind, 'unknown', JSON.stringify(data));
  const r = (status: number, code: string, kind: any = status === 401 ? 'unauthorized' : status === 403 ? 'forbidden' : status === 404 ? 'not_found' : 'server') => AF.classify('APPROVED', 'u', { error: new ApiError(kind, 'm', status, code) }, 9);
  for (const [s, c] of [[409, 'INVALID_STATE'], [409, 'APPROVAL_MISMATCH'], [403, 'SEPARATION_OF_DUTIES'], [403, 'FORBIDDEN'], [404, 'NOT_FOUND'], [400, 'INVALID_DECISION_BODY'], [403, 'CROSS_ORIGIN_REFUSED'], [413, 'PAYLOAD_TOO_LARGE'], [429, 'THROTTLED']] as const)
    assert.equal(r(s, c).kind, 'refused', `${s} ${c}`);
  assert.match(r(403, 'SEPARATION_OF_DUTIES').detail, /separation of duties/);
  assert.equal(r(401, 'UNAUTHENTICATED').kind, 'session');
  for (const [s, c, k] of [[500, 'INTERNAL', 'server'], [502, 'BAD_GATEWAY', 'unavailable'], [503, 'UNAVAILABLE', 'unavailable'], [504, 'BACKEND_TIMEOUT', 'unavailable']] as const) {
    const o = r(s, c, k); assert.equal(o.kind, 'unknown', `${s}`); assert.match(o.detail, /may or may not have been applied/);
  }
  assert.equal(AF.classify('REJECTED', 'u', { error: new ApiError('timeout', 'no answer') }, 9).kind, 'unknown');
  assert.equal(AF.classify('REJECTED', 'u', { error: new ApiError('network', 'down') }, 9).kind, 'unknown');
  assert.equal(AF.classify('REJECTED', 'u', { error: new Error('boom') }, 9).kind, 'unknown');
  for (const o of [r(409, 'INVALID_STATE'), r(500, 'X', 'server')]) assert.ok(!/Recorded/.test(o.title), 'never titled as recorded');
});

test('decision gating mirrors the engine (the backend enforces it regardless): permission, PENDING, expiry, separation of duties', () => {
  const d = (o: Record<string, unknown> = {}) => V.approvalDetail(rec(o), 5000);
  AF.setUser({ userId: 'nw-approver', permissions: ['approval:decide'] });
  assert.equal(AF.blockedReason(d(), 5000), null);
  assert.match(AF.blockedReason(d({ requestedBy: 'nw-approver' }), 5000)!, /separation of duties/);
  assert.match(AF.blockedReason(d({ status: 'APPROVED' }), 5000)!, /APPROVED/);
  assert.match(AF.blockedReason(d({ expiresAt: 4000 }), 5000)!, /EXPIRED/);
  assert.match(AF.blockedReason(undefined)!, /could not be loaded/);
  AF.setUser({ userId: 'nw-auditor', permissions: ['audit:read'] });
  assert.match(AF.blockedReason(d(), 5000)!, /approval:decide/);
});

test('approval detail validation: whitelisted fields only (no signature / dedupe key), binding hash required, amount only from the engine impact report', () => {
  const x = V.approvalDetail(rec(), 5000);
  assert.ok(!JSON.stringify(x).includes('SECRET'), 'sig and dedupeKey are never carried into the view model');
  assert.equal(x.recordedExposure, 345.5); assert.deepEqual(x.connectedSystems, ['pay']); assert.equal(x.reversible, false); assert.equal(x.effectiveStatus, 'PENDING');
  assert.equal(V.approvalDetail(rec({ expiresAt: 5000 }), 5000).effectiveStatus, 'EXPIRED', 'expiresAt <= now, as in the engine');
  assert.equal(V.approvalDetail(rec({ summary: { risk: 'HIGH', reasons: [], impact: { known: { financialExposure: 9 }, provenance: { financialExposure: 'adapter_metadata' } } } }), 5000).recordedExposure, undefined);
  assert.equal(V.approvalDetail(rec({ args: { amount: 999 }, summary: {} }), 5000).recordedExposure, undefined, 'never guessed from args.amount');
  for (const bad of [{ bindingHash: undefined }, { bindingHash: 'A'.repeat(64) }, { bindingHash: 'a'.repeat(63) }, { status: 'WEIRD' }, { expiresAt: undefined }, { requestedBy: undefined }])
    assert.throws(() => V.approvalDetail(rec(bad), 5000), V.InvalidData, JSON.stringify(bad));
  const big = V.approvalDetail(rec({ args: { blob: 'x'.repeat(10_000) } }), 5000); assert.ok(big.argsTruncated && big.argsJson.length <= 4000);
});

test('the flow sends nothing without an open, ticked confirmation, and holds polling only while confirming or in flight', async () => {
  AF.reset(); AF.setUser({ userId: 'nw-approver', permissions: ['approval:decide'] });
  let sent = 0; const realFetch = globalThis.fetch; (globalThis as any).fetch = async () => { sent++; throw new Error('no network in unit tests'); };
  try {
    await AF.submit(); assert.equal(sent, 0, 'no detail open');
    AF.state.id = 'apr_0123456789abcdef'; AF.state.record = V.approvalDetail(rec({ expiresAt: Date.now() + 600_000 }), Date.now());
    await AF.submit(); assert.equal(sent, 0, 'no confirmation open');
    AF.startConfirm('APPROVED'); assert.ok(AF.holding());
    await AF.submit(); assert.equal(sent, 0, 'confirmation not ticked');
    AF.setReviewed(true); assert.ok(!AF.ready()); await AF.submit(); assert.equal(sent, 0, 'an approval without the password is not sent');
    AF.cancelConfirm(); AF.startConfirm('REJECTED'); AF.setReviewed(true); assert.ok(AF.ready(), 'a rejection needs no password');
    AF.cancelConfirm(); AF.startConfirm('APPROVED'); AF.setPassword('synthetic'); assert.ok(!AF.ready(), 'a password alone is not enough'); AF.setReviewed(true); assert.ok(AF.ready());
    AF.cancelConfirm(); AF.startConfirm('APPROVED'); assert.equal(AF.state.confirm!.password, '', 'a cancelled confirmation keeps no password');
    AF.setUser({ userId: 'nw-approver', permissions: ['approval:decide'], secondFactor: true }); AF.setPassword('synthetic'); AF.setReviewed(true); assert.ok(!AF.ready(), 'with a second factor the code is needed as well'); await AF.submit(); assert.equal(sent, 0);
    AF.setCode('123456'); const posts: any[] = []; const shown = rec({ expiresAt: Date.now() + 600_000 }); (globalThis as any).fetch = async (u: string, o?: RequestInit) => {
      if (o?.method === 'POST') { posts.push(JSON.parse(String(o.body))); throw new Error('no network in unit tests'); }
      return new Response(JSON.stringify({ ok: true, data: String(u).includes('/audit') ? { items: [] } : shown }), { headers: { 'content-type': 'application/json' } }); };
    assert.ok(AF.ready()); await AF.submit(); assert.equal(posts.length, 1, 'sent once'); assert.deepEqual([posts[0].password, posts[0].code], ['synthetic', '123456']); assert.ok(!AF.state.confirm?.password && !AF.state.confirm?.code, 'password and code are forgotten after one use'); AF.reset();
    AF.setUser({ userId: 'nw-approver', permissions: ['approval:decide'] }); AF.state.id = 'apr_0123456789abcdef';
    AF.state.record = V.approvalDetail(rec({ requestedBy: 'nw-approver', expiresAt: Date.now() + 600_000 }), Date.now()); AF.cancelConfirm(); AF.startConfirm('APPROVED');
    assert.equal(AF.state.confirm, undefined, 'a blocked record cannot even open the confirmation');
  } finally { globalThis.fetch = realFetch; AF.reset(); }
  assert.ok(!AF.holding());
});
test('a held repeat: the approver sees the whole text about every earlier payment, the evidence and the warning at its end included', async () => {
  const { describeEarlier } = await import('../../src/operations.ts');
  const one = (n: number) => describeEarlier({ executionId: `jti_${'a'.repeat(24)}${n}`, tool: 'pay_supplier', agentId: `agt_${'b'.repeat(24)}`, state: 'DONE', at: 1_700_000_000_000, code: 'REPEAT_OF_COMPLETED', lens: 'same', origin: 'aif', approvalId: `apr_${'c'.repeat(24)}`, currency: 'EUR',
    identity: { supplier: 'Acme Industrial Supplies International', invoice: `INV-2025-000${n}`, amount: 1200 }, evidence: { source: 'bank-statement', reference: 'statement 2025-11, line 42', checkedAt: 1_700_000_400_000, by: 'usr_admin', at: 1_700_000_500_000, note: 'n'.repeat(200) } } as any);
  const reasons = [...Array.from({ length: 11 }, (_, i) => one(i)), 'a last reason']; assert.ok(reasons[0].length > 300);
  const r = rec({ summary: { risk: 'HIGH', reasons } });
  assert.deepEqual(V.approvalDetail(r, 1).reasons, reasons);
  assert.deepEqual(V.approvals([r]).items[0].reasons, reasons);
});
