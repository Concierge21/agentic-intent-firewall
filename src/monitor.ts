/**
 * Batch 7.3: read-only monitoring views over records the engine ALREADY persists (audit chain, execution ledger, spend
 * counters, approvals, incidents, agent registry). No new source of truth, no cache, no writes.
 *
 * Every function here is pure: it receives records the Firewall read after its RBAC check (Firewall.monitor*) and
 * returns counts, sums and pages. Nothing is estimated or extrapolated: a figure that is not recorded is reported as
 * absent (e.g. `withoutAmount` counters), never filled in.
 *
 * Pagination is keyset-based and deterministic: a stable total order (newest first by (timestamp, id), or by audit
 * sequence number) and a cursor naming the last item returned. The next page holds only items STRICTLY after the
 * cursor, so pages never overlap and records added while paging never shift later pages.
 */
import type { AuditEntry } from './audit.ts';
import type { Approval } from './approvals.ts';
import type { ExecutionRecord } from './executions.ts';
import { AifError } from './types.ts';
import type { AgentRecord, ExecState, Incident } from './types.ts';

export const PAGE_DEFAULT = 100;
export const PAGE_MAX = 500;
export const HOUR = 3_600_000;
export const DAY = 86_400_000;
/** Most buckets one aggregate request may produce (31 days hourly). */
export const MAX_BUCKETS = 744;
/** Finished ledger records are pruned by the engine's housekeeping this long after they finish (gateway: prune(now, 24h)). */
export const LEDGER_FINISHED_RETENTION_MS = 24 * HOUR;

const SEV_RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const DECISIONS = ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'] as const;
const EXEC_STATES: readonly ExecState[] = ['PENDING', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'];
const RESERVING: ReadonlySet<ExecState> = new Set(['PENDING', 'EXECUTING', 'UNKNOWN']);

export interface Page<T> { items: T[]; total: number; limit: number; nextCursor: string | null }

const lim = (n: number | undefined): number => {
  if (n === undefined) return PAGE_DEFAULT;
  if (!Number.isSafeInteger(n) || n < 1 || n > PAGE_MAX) throw new AifError('INVALID', `limit must be 1-${PAGE_MAX}`);
  return n;
};
/** Exact decimal sums: amounts are summed in integer micro-units (as the SQLite spend store does), then converted back. */
const microSum = (xs: number[]): number => xs.reduce((a, x) => a + Math.round(x * 1e6), 0) / 1e6;
const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const inc = (m: Record<string, number>, k: string, by = 1) => { m[k] = (m[k] ?? 0) + by; };

/* ------------------------------------------------------------------ pagination */

/** Newest first by (ts DESC, id DESC). Cursor "<ts>:<id>" of the last item returned. */
export function pageNewestFirst<T>(rows: readonly T[], key: (r: T) => { ts: number; id: string }, o: { limit?: number; cursor?: string }): Page<T> {
  const limit = lim(o.limit);
  let after: { ts: number; id: string } | undefined;
  if (o.cursor !== undefined) {
    const m = /^(\d{1,16}):([A-Za-z0-9_]{1,80})$/.exec(o.cursor);
    if (!m) throw new AifError('INVALID', 'invalid cursor');
    after = { ts: Number(m[1]), id: m[2] };
  }
  const sorted = [...rows].sort((a, b) => { const x = key(a), y = key(b); return y.ts - x.ts || (y.id < x.id ? -1 : y.id > x.id ? 1 : 0); });
  const rest = after ? sorted.filter((r) => { const k = key(r); return k.ts < after!.ts || (k.ts === after!.ts && k.id < after!.id); }) : sorted;
  const items = rest.slice(0, limit);
  const last = items[items.length - 1];
  return { items, total: rows.length, limit, nextCursor: rest.length > limit && last ? `${key(last).ts}:${key(last).id}` : null };
}

/** Audit entries newest first by seq (unique per organization, never reused). Cursor = seq of the last item returned. */
export function pageAudit(entries: readonly AuditEntry[], o: { limit?: number; cursor?: string }): Page<AuditEntry> {
  const limit = lim(o.limit);
  let before = Infinity;
  if (o.cursor !== undefined) { if (!/^\d{1,16}$/.test(o.cursor)) throw new AifError('INVALID', 'invalid cursor'); before = Number(o.cursor); }
  const rest = entries.filter((e) => e.seq < before).sort((a, b) => b.seq - a.seq);
  const items = rest.slice(0, limit);
  return { items, total: entries.length, limit, nextCursor: rest.length > limit ? String(items[items.length - 1].seq) : null };
}

/* ------------------------------------------------------------------ agents */

/** Descriptive fields only; the key hash never leaves the engine (same fields as GET /v1/agents/:id). */
export const agentView = (a: AgentRecord) => ({ id: a.id, name: a.name, status: a.status, epoch: a.epoch, grants: a.grants, limits: a.limits, environment: a.environment, keyIssuedAt: a.keyIssuedAt });

export function agentPage(agents: readonly AgentRecord[], o: { status?: string; limit?: number; cursor?: string }) {
  const limit = lim(o.limit);
  const byStatus: Record<string, number> = { active: 0, suspended: 0, revoked: 0 };
  for (const a of agents) inc(byStatus, a.status);
  if (o.cursor !== undefined && !/^agt_[0-9a-f]{12}$/.test(o.cursor)) throw new AifError('INVALID', 'invalid cursor');
  const filtered = agents.filter((a) => !o.status || a.status === o.status).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const rest = o.cursor ? filtered.filter((a) => a.id > o.cursor!) : filtered;
  const items = rest.slice(0, limit);
  return { items: items.map(agentView), total: filtered.length, limit, nextCursor: rest.length > limit ? items[items.length - 1].id : null,
    counts: { registered: agents.length, byStatus }, order: 'id ascending' };
}

/* ------------------------------------------------------------------ decision aggregates */

export interface RangeQuery { from?: number; to?: number; bucket?: 'hour' | 'day' }
export function resolveRange(q: RangeQuery, now: number): { from: number; to: number; bucketMs: number } {
  const to = q.to ?? now; const from = q.from ?? to - DAY;
  if (!(from < to)) throw new AifError('INVALID', 'from must be before to');
  const bucketMs = q.bucket === 'hour' ? HOUR : q.bucket === 'day' ? DAY : to - from <= 2 * DAY ? HOUR : DAY;
  const n = Math.floor(to / bucketMs) - Math.floor(from / bucketMs) + 1;
  if (n > MAX_BUCKETS) throw new AifError('INVALID', `range produces ${n} buckets (at most ${MAX_BUCKETS}); use a shorter range or bucket=day`);
  return { from, to, bucketMs };
}

export interface CodeTally { code: string; count: number; worstSeverity: string; bySeverity: Record<string, number>; firstAt: number; lastAt: number }
const tally = (m: Map<string, CodeTally>, code: string, severity: string, ts: number) => {
  const t = m.get(code) ?? { code, count: 0, worstSeverity: severity, bySeverity: {}, firstAt: ts, lastAt: ts };
  t.count++; inc(t.bySeverity, severity);
  if ((SEV_RANK[severity] ?? -1) > (SEV_RANK[t.worstSeverity] ?? -1)) t.worstSeverity = severity;
  t.firstAt = Math.min(t.firstAt, ts); t.lastAt = Math.max(t.lastAt, ts); m.set(code, t);
};
const sevOf = (s: unknown) => (typeof s === 'string' && s in SEV_RANK ? s : 'unclassified');

/**
 * Exact counts over EVERY audit entry passed in (the organization's entries with from <= ts <= to). Covers what the
 * engine records in the organization's chain: one `decision` entry per inspected agent request, plus execution-stage
 * events. Requests refused before the agent was authenticated are recorded in the `_unauthenticated` chain and are
 * not attributable to an organization; refusals while the database awaits restore recovery cannot be recorded at all.
 */
export function decisionStats(entries: readonly AuditEntry[], r: { from: number; to: number; bucketMs: number }, headSeq: number | null, now: number) {
  const byDecision: Record<string, number> = { ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 };
  const unrecognisedDecision: Record<string, number> = {};
  const byStatus: Record<string, number> = {};
  const agents = new Map<string, { agentId: string; total: number; ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number; firstAt: number; lastAt: number }>();
  const b0 = Math.floor(r.from / r.bucketMs) * r.bucketMs; const nb = Math.floor(r.to / r.bucketMs) - Math.floor(r.from / r.bucketMs) + 1;
  const buckets = Array.from({ length: nb }, (_, i) => ({ start: b0 + i * r.bucketMs, total: 0, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0 }));
  const findings = new Map<string, CodeTally>(); const anomalies = new Map<string, CodeTally>();
  let total = 0, withFindings = 0, tainted = 0, injectionSuspected = 0;
  const events = { execRejected: { total: 0, byCode: {} as Record<string, number> }, failClosed: 0,
    executionOutcomes: { SUCCEEDED: 0, FAILED: 0, UNKNOWN: 0 } as Record<string, number>, lateResults: 0, lateResultConflicts: 0, recovered: 0, expiredUnused: 0, incidentsRaised: 0 };
  for (const e of entries) {
    if (e.ts < r.from || e.ts > r.to) continue;
    const d = (e.data ?? {}) as Record<string, any>;
    switch (e.type) {
      case 'decision': {
        total++;
        const k = typeof d.decision === 'string' ? d.decision : '(missing)';
        if ((DECISIONS as readonly string[]).includes(k)) byDecision[k]++; else inc(unrecognisedDecision, k);
        inc(byStatus, typeof d.status === 'string' ? d.status : '(missing)');
        const bi = Math.floor((e.ts - b0) / r.bucketMs); const bk = buckets[bi];
        if (bk) { bk.total++; if (k in byDecision) (bk as any)[k]++; }
        const aid = typeof d.agentId === 'string' ? d.agentId : '(unknown)';
        const a = agents.get(aid) ?? { agentId: aid, total: 0, ALLOW: 0, BLOCK: 0, REQUIRE_APPROVAL: 0, firstAt: e.ts, lastAt: e.ts };
        a.total++; if (k in byDecision) (a as any)[k]++; a.firstAt = Math.min(a.firstAt, e.ts); a.lastAt = Math.max(a.lastAt, e.ts); agents.set(aid, a);
        const fs = Array.isArray(d.findings) ? d.findings : [];
        if (fs.length) withFindings++;
        for (const f of fs) if (f && typeof f.code === 'string') tally(findings, f.code, sevOf(f.severity), e.ts);
        if (d.provenance?.tainted === true) tainted++;
        if (d.provenance?.injectionSuspected === true) injectionSuspected++;
        break;
      }
      case 'anomaly.detected': if (typeof d.code === 'string') tally(anomalies, d.code, sevOf(d.severity), e.ts); break;
      case 'exec.rejected': events.execRejected.total++; inc(events.execRejected.byCode, typeof d.code === 'string' ? d.code : '(missing)'); break;
      case 'fail_closed': events.failClosed++; break;
      case 'execution': inc(events.executionOutcomes, typeof d.executionState === 'string' ? d.executionState : '(missing)'); break;
      case 'execution.late_result': events.lateResults++; break;
      case 'execution.late_result_conflict': events.lateResultConflicts++; break;
      case 'execution.recovered': events.recovered++; break;
      case 'execution.expired': events.expiredUnused++; break;
      case 'incident.raised': events.incidentsRaised++; break;
    }
  }
  const bySev = (a: CodeTally, b: CodeTally) => b.count - a.count || (a.code < b.code ? -1 : 1);
  return {
    range: { from: r.from, to: r.to, bucketMs: r.bucketMs }, asOf: now, headSeq,
    decisions: { total, byDecision, unrecognisedDecision, byStatus, withFindings, tainted, injectionSuspected },
    byAgent: [...agents.values()].sort((a, b) => b.lastAt - a.lastAt || (a.agentId < b.agentId ? -1 : 1)),
    buckets, findings: [...findings.values()].sort(bySev), anomalies: [...anomalies.values()].sort(bySev), events,
    scope: 'Counts every entry in this organization\'s audit chain with from <= ts <= to. Requests refused before agent authentication are recorded outside any organization and are not included.',
  };
}

/* ------------------------------------------------------------------ financial observability */

export interface SpendDay { day: number; start: number; counted: number }
/**
 * Ledger and engine-counter figures, each labelled with what it is. The ledger keeps PENDING / EXECUTING / UNKNOWN
 * records indefinitely and finished (SUCCEEDED / FAILED) records for LEDGER_FINISHED_RETENTION_MS after they finish,
 * so finished amounts cover the retained window only. `spend` is the engine's own per-agent, per-UTC-day counter:
 * reservations minus releases plus late-success recounts, i.e. the amount counted against the daily limit.
 */
export function financeSummary(ledger: readonly ExecutionRecord[], spend: Array<{ agentId: string; days: SpendDay[] }>, now: number) {
  const byState: Record<string, { count: number; withAmount: number; withoutAmount: number; amount: number }> = {};
  const amounts: Record<string, number[]> = {};
  for (const s of EXEC_STATES) { byState[s] = { count: 0, withAmount: 0, withoutAmount: 0, amount: 0 }; amounts[s] = []; }
  let oldestFinished: number | undefined; const resAmounts: number[] = []; let resCount = 0; let resWithout = 0;
  for (const e of ledger) {
    const s = byState[e.state] ?? (byState[e.state] = { count: 0, withAmount: 0, withoutAmount: 0, amount: 0 }); amounts[e.state] ??= [];
    s.count++;
    if (finite(e.amount)) { s.withAmount++; amounts[e.state].push(e.amount); } else s.withoutAmount++;
    if (RESERVING.has(e.state)) { resCount++; if (finite(e.amount)) resAmounts.push(e.amount); else resWithout++; }
    if ((e.state === 'SUCCEEDED' || e.state === 'FAILED') && e.finishedAt !== undefined) oldestFinished = Math.min(oldestFinished ?? e.finishedAt, e.finishedAt);
  }
  for (const s of Object.keys(byState)) byState[s].amount = microSum(amounts[s] ?? []);
  const today = Math.floor(now / DAY);
  return {
    asOf: now,
    ledger: { records: ledger.length, byState, reserved: { count: resCount, withoutAmount: resWithout, amount: microSum(resAmounts), states: [...RESERVING] },
      retention: { finishedRetainedMs: LEDGER_FINISHED_RETENTION_MS, oldestRetainedFinishedAt: oldestFinished ?? null,
        note: 'SUCCEEDED and FAILED records are pruned by the engine 24 h after they finish; PENDING, EXECUTING and UNKNOWN records are never pruned.' } },
    spendCounter: { day: today, perAgent: spend.map((a) => ({ agentId: a.agentId, today: a.days.find((x) => x.day === today)?.counted ?? 0, days: a.days })),
      totalToday: microSum(spend.map((a) => a.days.find((x) => x.day === today)?.counted ?? 0)),
      note: 'The engine\'s own spend counter (UTC day): reservations of authorized executions minus releases (failed / expired), plus late-success recounts. It is the amount counted against the daily limit, not completed spend.' },
    currency: null as null,
    currencyNote: 'No currency is recorded by the engine; amounts are the numbers in the authorized requests.',
  };
}

/* ------------------------------------------------------------------ approvals */

/** The engine's own expiry rule (applyDecision / checkApproval): a PENDING or APPROVED approval past expiresAt can no longer be decided or used. */
export const effectiveStatus = (a: Pick<Approval, 'status' | 'expiresAt'>, now: number): string =>
  (a.status === 'PENDING' || a.status === 'APPROVED') && a.expiresAt <= now ? 'EXPIRED' : a.status;
/** The amount the engine evaluated when it held the request (impact report, provenance tool_args). Anything else: not recorded. */
export const recordedExposure = (a: Approval): number | undefined => {
  const im = a.summary?.impact;
  return im && im.provenance?.financialExposure === 'tool_args' && finite(im.known?.financialExposure) ? im.known.financialExposure : undefined;
};
export function approvalStats(as: readonly Approval[], now: number) {
  const byEffectiveStatus: Record<string, number> = { PENDING: 0, APPROVED: 0, CONSUMED: 0, REJECTED: 0, EXPIRED: 0, REVOKED: 0 };
  const exposure: Record<string, { withAmount: number; withoutAmount: number; amount: number }> = {};
  const am: Record<string, number[]> = {};
  let storedPendingButExpired = 0;
  for (const a of as) {
    const s = effectiveStatus(a, now); inc(byEffectiveStatus, s);
    if (a.status === 'PENDING' && s === 'EXPIRED') storedPendingButExpired++;
    const x = exposure[s] ?? (exposure[s] = { withAmount: 0, withoutAmount: 0, amount: 0 }); am[s] ??= [];
    const v = recordedExposure(a); if (v !== undefined) { x.withAmount++; am[s].push(v); } else x.withoutAmount++;
  }
  for (const s of Object.keys(exposure)) exposure[s].amount = microSum(am[s]);
  return { total: as.length, byEffectiveStatus, storedPendingButExpired, exposure,
    note: 'effectiveStatus applies the engine\'s expiry rule; amounts are the financial exposure the engine recorded when it held the request (impact report from tool arguments), only where it recorded one.' };
}

/* ------------------------------------------------------------------ incidents */

export function incidentStats(is: readonly Incident[]) {
  const bySeverity: Record<string, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  const byStatus: Record<string, number> = {}; const byCategory: Record<string, number> = {};
  let firstAt: number | null = null, lastAt: number | null = null;
  for (const i of is) {
    inc(bySeverity, sevOf(i.severity)); inc(byStatus, i.status); inc(byCategory, i.category);
    firstAt = firstAt === null ? i.createdAt : Math.min(firstAt, i.createdAt); lastAt = lastAt === null ? i.createdAt : Math.max(lastAt, i.createdAt);
  }
  return { total: is.length, bySeverity, byStatus, byCategory, firstAt, lastAt,
    note: 'Incident status is OPEN or CONTAINED as raised by the engine; no API resolves incidents in this version.' };
}

/* ------------------------------------------------------------------ executions */
export function executionCounts(es: readonly ExecutionRecord[]) {
  const byState: Record<string, number> = { PENDING: 0, EXECUTING: 0, SUCCEEDED: 0, FAILED: 0, UNKNOWN: 0 };
  for (const e of es) inc(byState, e.state);
  return { total: es.length, byState };
}
