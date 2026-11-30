/**
 * Batch 7.2: metrics computed ONLY from records returned by the AIF backend. Nothing is estimated or extrapolated:
 * every number is a count or a sum over the validated records passed in. Pure functions (no DOM), unit-tested.
 */
import type { Approval, DecisionEntry, Execution, ExecState } from './validate.ts';

export type RangeKey = '24h' | '7d' | '30d';
export const RANGE_MS: Record<RangeKey, number> = { '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000 };
export const RANGE_TEXT: Record<RangeKey, string> = { '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' };

export function decisionCounts(ds: DecisionEntry[]) {
  const c = { total: ds.length, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 };
  for (const d of ds) c[d.decision]++;
  return c;
}

export interface TrendBucket { label: string; start: number; monitored: number; blocked: number; approvals: number }
/** Hourly buckets for 24h, daily (UTC) buckets for 7d / 30d, ending at `now`. */
export function trend(ds: DecisionEntry[], range: RangeKey, now: number): TrendBucket[] {
  const hourly = range === '24h'; const step = hourly ? 3_600_000 : 86_400_000; const n = hourly ? 24 : range === '7d' ? 7 : 30;
  const end = hourly ? Math.floor(now / step) * step + step : Math.floor(now / step) * step + step;
  const out: TrendBucket[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const start = end - (i + 1) * step;
    const d = new Date(start);
    out.push({ start, monitored: 0, blocked: 0, approvals: 0,
      label: hourly ? `${String(d.getUTCHours()).padStart(2, '0')}:00` : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' }) });
  }
  for (const x of ds) {
    const i = Math.floor((x.ts - (end - n * step)) / step); if (i < 0 || i >= n) continue;
    out[i].monitored++; if (x.decision === 'BLOCK') out[i].blocked++; if (x.decision === 'REQUIRE_APPROVAL') out[i].approvals++;
  }
  return out;
}

export function approvalCounts(as: Approval[]) {
  const c: Record<string, number> = { PENDING: 0, APPROVED: 0, CONSUMED: 0, REJECTED: 0, EXPIRED: 0, REVOKED: 0 };
  for (const a of as) c[a.status] = (c[a.status] ?? 0) + 1;
  return c;
}

/** Ledger aggregates. "Reserved" = amounts of executions whose reservation is still held (PENDING, EXECUTING, UNKNOWN). */
export function finance(es: Execution[]) {
  const money = es.filter((e) => typeof e.amount === 'number');
  const by = (s: ExecState) => money.filter((e) => e.state === s);
  const sum = (xs: Execution[]) => xs.reduce((a, e) => a + (e.amount ?? 0), 0);
  const held = money.filter((e) => e.state === 'PENDING' || e.state === 'EXECUTING' || e.state === 'UNKNOWN');
  return {
    records: money.length, succeeded: by('SUCCEEDED').length, succeededAmount: sum(by('SUCCEEDED')),
    reservedAmount: sum(held), reservedCount: held.length, unknown: by('UNKNOWN').length, unknownAmount: sum(by('UNKNOWN')),
    failed: by('FAILED').length, failedAmount: sum(by('FAILED')),
    financialTools: [...new Set(money.map((e) => e.tool))].sort(),
  };
}
/** Executions that did not complete successfully (FAILED or UNKNOWN), all tools. */
export const restricted = (es: Execution[]) => es.filter((e) => e.state === 'FAILED' || e.state === 'UNKNOWN');

/** Per-agent sum of ledger amounts authorized in the current UTC day, excluding FAILED (released) ones. */
export function ledgerSpendToday(es: Execution[], now: number): Map<string, number> {
  const day = Math.floor(now / 86_400_000); const m = new Map<string, number>();
  for (const e of es) if (typeof e.amount === 'number' && e.state !== 'FAILED' && Math.floor(e.authorizedAt / 86_400_000) === day) m.set(e.agentId, (m.get(e.agentId) ?? 0) + e.amount);
  return m;
}

export function findingTally(ds: DecisionEntry[]) {
  const m = new Map<string, { code: string; count: number; worst: string }>();
  const rank = (s: string) => ['low', 'medium', 'high', 'critical'].indexOf(s);
  for (const d of ds) for (const f of d.findings) {
    const x = m.get(f.code) ?? { code: f.code, count: 0, worst: 'low' }; x.count++; if (rank(f.severity) > rank(x.worst)) x.worst = f.severity; m.set(f.code, x);
  }
  return [...m.values()].sort((a, b) => b.count - a.count);
}
export const worstSeverity = (d: DecisionEntry): string => {
  const rank = ['low', 'medium', 'high', 'critical']; let w = -1;
  for (const f of d.findings) w = Math.max(w, rank.indexOf(f.severity));
  return w < 0 ? 'none' : rank[w];
};

/** Agent ids referenced by any record (there is no agent-list endpoint), most recently active first. */
export function referencedAgents(ds: DecisionEntry[], es: Execution[], as: Approval[]): string[] {
  const last = new Map<string, number>();
  const see = (id: string, t: number) => last.set(id, Math.max(last.get(id) ?? 0, t));
  ds.forEach((d) => see(d.agentId, d.ts)); es.forEach((e) => see(e.agentId, e.authorizedAt)); as.forEach((a) => see(a.agentId, a.createdAt));
  return [...last.entries()].sort((a, b) => b[1] - a[1]).map(([id]) => id);
}

/* ======================= Batch 7.3 ======================= */
import type { ApprovalCounts, DecisionStats, ExecutionCounts, FinanceSummary, IncidentCounts, MApproval, MIncident, Tally, AgentCounts, AgentInfo } from './validate.ts';
import { EXEC_STATES } from './validate.ts';

const HOUR_MS = 3_600_000, DAY_MS = 86_400_000;
const SEVR = ['info', 'low', 'medium', 'high', 'critical'];
/** Exact decimal sums (integer micro-units), as the engine's SQLite spend store does. */
export const microSum = (xs: number[]) => xs.reduce((a, x) => a + Math.round(x * 1e6), 0) / 1e6;
export const bucketFor = (range: RangeKey) => (range === '24h' ? 'hour' : 'day') as 'hour' | 'day';
/** Label of a UTC bucket: "HH:00" for hours, "Mon D" for days. */
export function bucketLabel(start: number, bucketMs: number): string {
  const d = new Date(start);
  return bucketMs < DAY_MS ? `${String(d.getUTCHours()).padStart(2, '0')}:00` : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
}

/**
 * Compatibility mode only (an AIF backend without /v1/monitor): the same aggregate shape, computed from the decision
 * records the older /v1/audit route returned (at most 5,000). `basis` says so, and the views label it.
 * Buckets are aligned exactly like the server's (UTC hour / day boundaries from `from` to `to`).
 */
export function legacyStats(ds: DecisionEntry[], total: number, from: number, to: number, bucket: 'hour' | 'day'): DecisionStats {
  const ms = bucket === 'hour' ? HOUR_MS : DAY_MS; const b0 = Math.floor(from / ms) * ms; const nb = Math.floor(to / ms) - Math.floor(from / ms) + 1;
  const buckets = Array.from({ length: nb }, (_, i) => ({ start: b0 + i * ms, total: 0, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 }));
  const byDecision = { ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 }; const agents = new Map<string, { agentId: string; total: number; ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number; lastAt?: number }>();
  const tally = new Map<string, Tally>(); let n = 0, withFindings = 0, tainted = 0, injectionSuspected = 0;
  for (const d of ds) {
    if (d.ts < from || d.ts > to) continue; n++;
    byDecision[d.decision]++; const b = buckets[Math.floor((d.ts - b0) / ms)]; if (b) { b.total++; b[d.decision]++; }
    const a = agents.get(d.agentId) ?? { agentId: d.agentId, total: 0, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0, lastAt: d.ts }; a.total++; a[d.decision]++; a.lastAt = Math.max(a.lastAt ?? 0, d.ts); agents.set(d.agentId, a);
    if (d.findings.length) withFindings++; if (d.tainted) tainted++; if (d.injectionSuspected) injectionSuspected++;
    for (const f of d.findings) { const t = tally.get(f.code) ?? { code: f.code, count: 0, worstSeverity: f.severity, firstAt: d.ts, lastAt: d.ts }; t.count++; if (SEVR.indexOf(f.severity) > SEVR.indexOf(t.worstSeverity)) t.worstSeverity = f.severity; t.firstAt = Math.min(t.firstAt!, d.ts); t.lastAt = Math.max(t.lastAt!, d.ts); tally.set(f.code, t); }
  }
  return { from, to, bucketMs: ms, total: n, byDecision, unrecognised: 0, withFindings, tainted, injectionSuspected,
    byAgent: [...agents.values()].sort((a, b) => (b.lastAt ?? 0) - (a.lastAt ?? 0)), buckets, findings: [...tally.values()].sort((a, b) => b.count - a.count), anomalies: [],
    basis: { kind: 'sample', counted: n, total } };
}
/** Compatibility mode: ledger figures from the /v1/executions list. No engine spend counter (no older endpoint has it). */
export function legacyFinance(es: Execution[]): FinanceSummary {
  const byState: FinanceSummary['ledger']['byState'] = {}; const am: Record<string, number[]> = {};
  for (const s of EXEC_STATES) { byState[s] = { count: 0, withAmount: 0, withoutAmount: 0, amount: 0 }; am[s] = []; }
  const res: number[] = []; let resCount = 0, resWithout = 0;
  for (const e of es) { const f = byState[e.state]; f.count++; if (typeof e.amount === 'number') { f.withAmount++; am[e.state].push(e.amount); } else f.withoutAmount++;
    if (e.state === 'PENDING' || e.state === 'EXECUTING' || e.state === 'UNKNOWN') { resCount++; if (typeof e.amount === 'number') res.push(e.amount); else resWithout++; } }
  for (const s of EXEC_STATES) byState[s].amount = microSum(am[s]);
  return { basis: 'legacy-list', ledger: { records: es.length, byState, reserved: { count: resCount, withoutAmount: resWithout, amount: microSum(res) } } };
}
export function approvalCountsOf(as: MApproval[]): ApprovalCounts {
  const by: Record<string, number> = { PENDING: 0, APPROVED: 0, CONSUMED: 0, REJECTED: 0, EXPIRED: 0, REVOKED: 0 }; const exposure: ApprovalCounts['exposure'] = {}; const am: Record<string, number[]> = {}; let spe = 0;
  for (const a of as) { by[a.effectiveStatus] = (by[a.effectiveStatus] ?? 0) + 1; if (a.storedStatus === 'PENDING' && a.effectiveStatus === 'EXPIRED') spe++;
    const x = exposure[a.effectiveStatus] ?? (exposure[a.effectiveStatus] = { withAmount: 0, withoutAmount: 0, amount: 0 }); (am[a.effectiveStatus] ??= []);
    if (a.recordedExposure !== undefined) { x.withAmount++; am[a.effectiveStatus].push(a.recordedExposure); } else x.withoutAmount++; }
  for (const k of Object.keys(exposure)) exposure[k].amount = microSum(am[k]);
  return { total: as.length, byEffectiveStatus: by, storedPendingButExpired: spe, exposure };
}
export function incidentCountsOf(is: MIncident[]): IncidentCounts {
  const bySeverity: Record<string, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 }; const byStatus: Record<string, number> = {}; const byCategory: Record<string, number> = {};
  for (const i of is) { bySeverity[i.severity] = (bySeverity[i.severity] ?? 0) + 1; byStatus[i.status] = (byStatus[i.status] ?? 0) + 1; byCategory[i.category] = (byCategory[i.category] ?? 0) + 1; }
  const ts = is.map((i) => i.createdAt);
  return { total: is.length, bySeverity, byStatus, byCategory, firstAt: ts.length ? Math.min(...ts) : null, lastAt: ts.length ? Math.max(...ts) : null };
}
export function executionCountsOf(es: Execution[]): ExecutionCounts {
  const byState: Record<string, number> = { PENDING: 0, EXECUTING: 0, SUCCEEDED: 0, FAILED: 0, UNKNOWN: 0 }; for (const e of es) byState[e.state]++;
  return { total: es.length, byState };
}
export function agentCountsOf(as: AgentInfo[]): AgentCounts {
  const byStatus: Record<string, number> = { active: 0, suspended: 0, revoked: 0 }; for (const a of as) byStatus[a.status] = (byStatus[a.status] ?? 0) + 1;
  return { registered: as.length, byStatus };
}
