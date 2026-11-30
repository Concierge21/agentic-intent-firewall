/** Batch 7.3 dashboard unit tests: validators for the /v1/monitor views (consistency checks), compatibility-mode metrics. Pure modules, no DOM, no network. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as V from '../src/validate.ts';
import * as M from '../src/live-metrics.ts';
import * as S from '../../src/monitor.ts';

const H = 3_600_000;
const stats = (over: Record<string, any> = {}) => ({ range: { from: 0, to: 2 * H - 1, bucketMs: H }, asOf: 5, headSeq: 9,
  decisions: { total: 3, byDecision: { ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 }, unrecognisedDecision: {}, byStatus: {}, withFindings: 1, tainted: 0, injectionSuspected: 0 },
  byAgent: [{ agentId: 'agt_1', total: 3, ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1, lastAt: 4 }],
  buckets: [{ start: 0, total: 2, ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 0 }, { start: H, total: 1, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 1 }],
  findings: [{ code: 'AMOUNT_CAP', count: 1, worstSeverity: 'high', bySeverity: { high: 1 }, firstAt: 1, lastAt: 1 }], anomalies: [], events: { execRejected: { total: 0, byCode: {} }, failClosed: 0, executionOutcomes: { SUCCEEDED: 1 } }, ...over });

test('decision aggregate: accepted when consistent; refused (no numbers) when the parts do not add up or fields are missing', () => {
  const s = V.decisionStats(stats());
  assert.equal(s.total, 3); assert.equal(s.basis.kind, 'aggregate'); assert.equal(s.events!.succeeded, 1); assert.equal(s.findings[0].worstSeverity, 'high');
  assert.throws(() => V.decisionStats(stats({ decisions: { total: 4, byDecision: { ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 } } })), /inconsistent/);
  assert.throws(() => V.decisionStats(stats({ buckets: [{ start: 0, total: 1, ALLOW: 1, BLOCK: 0, REQUIRE_APPROVAL: 0 }] })), /buckets do not add up/);
  assert.throws(() => V.decisionStats(stats({ decisions: { total: 3, byDecision: { ALLOW: 1, BLOCK: -1, REQUIRE_APPROVAL: 3 } } })), V.InvalidData, 'negative counts refused');
  assert.throws(() => V.decisionStats({ range: {}, decisions: {} }), V.InvalidData);
  assert.throws(() => V.decisionStats('x'), V.InvalidData);
  // unrecognised decision values are counted separately, never folded into ALLOW/BLOCK
  const u = V.decisionStats(stats({ decisions: { total: 4, byDecision: { ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 }, unrecognisedDecision: { MAYBE: 1 } }, buckets: [{ start: 0, total: 4, ALLOW: 1, BLOCK: 1, REQUIRE_APPROVAL: 1 }] }));
  assert.equal(u.unrecognised, 1);
});

test('paged lists: malformed items dropped and counted, cursor must be a string or null, totals required', () => {
  const p = V.paged({ items: [{ id: 'e1', agentId: 'a', tool: 't', state: 'SUCCEEDED', authorizedAt: 1 }, { id: 'x', state: 'HACKED' }], total: 2, nextCursor: null }, V.execution, 'executions');
  assert.equal(p.items.length, 1); assert.equal(p.dropped, 1); assert.equal(p.nextCursor, null);
  assert.throws(() => V.paged({ items: [], total: 0 }, V.execution, 'x'), /nextCursor/);
  assert.throws(() => V.paged({ items: [], nextCursor: null }, V.execution, 'x'), /total/);
  assert.throws(() => V.paged({ items: 'nope', total: 0, nextCursor: null }, V.execution, 'x'), V.InvalidData);
});

test('approvals: effectiveStatus is required from the monitor API; compatibility mode applies the engine expiry rule; the amount is only the engine-recorded exposure', () => {
  const raw = { id: 'apr_1', status: 'PENDING', agentId: 'agt_1', tool: 'issue_refund', createdAt: 1, expiresAt: 100, args: { amount: 999 },
    summary: { risk: 'HIGH', reasons: [], impact: { known: { financialExposure: 450 }, provenance: { financialExposure: 'tool_args' } } } };
  assert.throws(() => V.monitorApproval(raw), /effectiveStatus/);
  const m = V.monitorApproval({ ...raw, effectiveStatus: 'EXPIRED', recordedExposure: 450 });
  assert.equal(m.effectiveStatus, 'EXPIRED'); assert.equal(m.storedStatus, 'PENDING'); assert.equal(m.recordedExposure, 450);
  assert.throws(() => V.monitorApproval({ ...raw, effectiveStatus: 'WHATEVER' }), V.InvalidData);
  assert.equal(V.legacyApproval(raw, 99).effectiveStatus, 'PENDING'); assert.equal(V.legacyApproval(raw, 100).effectiveStatus, 'EXPIRED', 'expiresAt <= now, as in the engine');
  assert.equal(V.legacyApproval({ ...raw, status: 'CONSUMED' }, 1e9).effectiveStatus, 'CONSUMED');
  assert.equal(V.legacyApproval(raw, 1).recordedExposure, 450, 'from the impact report, not from args.amount (999)');
  assert.equal(V.recordedExposure({ impact: { known: { financialExposure: 5 }, provenance: { financialExposure: 'adapter_metadata' } } }), undefined, 'only tool_args provenance');
  assert.equal(V.recordedExposure({}), undefined);
  const c = M.approvalCountsOf([V.legacyApproval(raw, 100), V.legacyApproval({ ...raw, id: 'apr_2', status: 'REJECTED' }, 100), V.legacyApproval({ ...raw, id: 'apr_3', summary: {} }, 1)]);
  assert.deepEqual([c.byEffectiveStatus.EXPIRED, c.byEffectiveStatus.REJECTED, c.byEffectiveStatus.PENDING, c.storedPendingButExpired], [1, 1, 1, 1]);
  assert.deepEqual(c.exposure.PENDING, { withAmount: 0, withoutAmount: 1, amount: 0 }, 'no recorded amount is reported as such, not as 0-valued records');
  assert.throws(() => V.approvalCounts({ total: 3, byEffectiveStatus: { PENDING: 1 } }), /inconsistent/);
});

test('finance summary: states must add up; amounts kept exact; the engine counter is optional (compatibility mode has none)', () => {
  const ok = { asOf: 1, ledger: { records: 2, byState: { SUCCEEDED: { count: 1, withAmount: 1, withoutAmount: 0, amount: 0.3 }, UNKNOWN: { count: 1, withAmount: 1, withoutAmount: 0, amount: 70 } }, reserved: { count: 1, withoutAmount: 0, amount: 70 }, retention: { finishedRetainedMs: 86_400_000, oldestRetainedFinishedAt: null } },
    spendCounter: { day: 1, totalToday: 70.3, perAgent: [{ agentId: 'agt_1', today: 70.3, days: [{ start: 86_400_000, counted: 70.3 }] }] } };
  const f = V.financeSummary(ok); assert.equal(f.ledger.byState.PENDING.count, 0); assert.equal(f.spendCounter!.perAgent[0].today, 70.3); assert.equal(f.ledger.retentionMs, 86_400_000);
  assert.throws(() => V.financeSummary({ ...ok, ledger: { ...ok.ledger, records: 5 } }), /inconsistent/);
  assert.equal(V.financeSummary({ ...ok, spendCounter: undefined }).spendCounter, undefined);
  const lf = M.legacyFinance([{ id: 'a', agentId: 'x', tool: 't', state: 'SUCCEEDED', sideEffecting: true, amount: 0.1, authorizedAt: 1 }, { id: 'b', agentId: 'x', tool: 't', state: 'SUCCEEDED', sideEffecting: true, amount: 0.2, authorizedAt: 1 }, { id: 'c', agentId: 'x', tool: 't', state: 'EXECUTING', sideEffecting: true, authorizedAt: 1 }]);
  assert.equal(lf.ledger.byState.SUCCEEDED.amount, 0.3, 'exact decimal sum'); assert.equal(lf.ledger.reserved.withoutAmount, 1); assert.equal(lf.spendCounter, undefined); assert.equal(lf.basis, 'legacy-list');
});

test('incidents: the full severity scale is kept (info is not re-graded); counts must add up', () => {
  assert.equal(V.monitorIncident({ id: 'inc_1', category: 'c', severity: 'info', summary: 's', status: 'OPEN', createdAt: 1 }).severity, 'info');
  assert.equal(V.monitorIncident({ id: 'inc_1', category: 'c', severity: 'apocalyptic', summary: 's', status: 'OPEN', createdAt: 1 }).severity, 'unclassified');
  assert.throws(() => V.incidentCounts({ total: 2, bySeverity: { high: 1 }, byStatus: { OPEN: 2 } }), /inconsistent/);
  assert.throws(() => V.agentCounts({ registered: 2, byStatus: { active: 1 } }), /inconsistent/);
  assert.throws(() => V.executionCounts({ total: 1, byState: {} }), /inconsistent/);
});

test('compatibility-mode decision metrics equal the server aggregate for the same records (same UTC bucket alignment)', () => {
  const t0 = Date.UTC(2026, 10, 6, 0, 30);
  const raw = [[t0, 'ALLOW'], [t0 + 1000, 'BLOCK'], [t0 + 2 * H, 'REQUIRE_APPROVAL'], [t0 + 5 * H, 'ALLOW'], [t0 + 30 * H, 'BLOCK']].map(([ts, decision], i) => ({ seq: i, ts: ts as number, orgId: 'o', type: 'decision', correlationId: 'c', hash: 'h'.repeat(64), sig: 's', prevHash: '', data: { agentId: i % 2 ? 'agt_a' : 'agt_b', tool: 't', decision, findings: decision === 'BLOCK' ? [{ code: 'X', severity: 'high', detail: '' }] : [], provenance: {} } }));
  for (const bucket of ['hour', 'day'] as const) {
    const from = t0 - 2 * H, to = t0 + 40 * H;
    const server = V.decisionStats(S.decisionStats(raw as any, S.resolveRange({ from, to, bucket }, to), null, to));
    const client = M.legacyStats(raw.map((e) => V.auditEntry(e).decisionEntry!), raw.length, from, to, bucket);
    assert.deepEqual(client.buckets, server.buckets, `${bucket} buckets`);
    assert.deepEqual(client.byDecision, server.byDecision); assert.equal(client.total, server.total); assert.equal(client.withFindings, server.withFindings);
    assert.deepEqual(client.findings.map((f) => [f.code, f.count, f.worstSeverity]), server.findings.map((f) => [f.code, f.count, f.worstSeverity]));
  }
  assert.equal(M.bucketLabel(Date.UTC(2026, 10, 6, 7), H), '07:00'); assert.equal(M.bucketLabel(Date.UTC(2026, 10, 6), 86_400_000), 'Nov 6');
});
