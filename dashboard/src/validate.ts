/**
 * Batch 7.2: runtime validation of AIF API responses before anything is rendered.
 * Each validator copies ONLY the fields the dashboard uses (whitelist), so an unexpected field (a key, a token, a
 * secret) can never reach the UI by accident. Lists drop malformed items and report how many were dropped.
 * Pure functions: no DOM, usable from node:test.
 */
export class InvalidData extends Error {}
type O = Record<string, unknown>;
const isObj = (v: unknown): v is O => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown, max = 500): string | undefined => (typeof v === 'string' ? v.slice(0, max) : undefined);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const need = <T>(v: T | undefined, what: string): T => { if (v === undefined) throw new InvalidData(`missing or invalid ${what}`); return v; };
const strList = (v: unknown, max = 50, long = 300): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, max).map((x) => (x as string).slice(0, long)) : []);
/** Why AIF held it. An approver has to read all of it: about an earlier payment the evidence and the warning stand at the end. */
const whyHeld = (v: unknown): string[] => strList(v, 40, 4000);
export interface ListResult<T> { items: T[]; dropped: number }
function list<T>(v: unknown, one: (x: unknown) => T, what: string): ListResult<T> {
  if (!Array.isArray(v)) throw new InvalidData(`${what} is not a list`);
  const items: T[] = []; let dropped = 0;
  for (const x of v) { try { items.push(one(x)); } catch { dropped++; } }
  return { items, dropped };
}

export const DECISIONS = ['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'] as const;
export type DecisionKind = (typeof DECISIONS)[number];
export const EXEC_STATES = ['PENDING', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'] as const;
export type ExecState = (typeof EXEC_STATES)[number];
const SEVERITIES = ['low', 'medium', 'high', 'critical'];

export interface SecondFactorState { active: boolean; required: boolean; recoveryCodesLeft: number }
export interface Session { userId: string; orgId: string; role: string; tokenKind: string; expiresAt?: number; permissions: string[]; /** absent: this AIF does not know second factors */ secondFactor?: SecondFactorState }
export function session(v: unknown): Session {
  if (!isObj(v)) throw new InvalidData('session is not an object');
  return { userId: need(str(v.userId, 64), 'userId'), orgId: need(str(v.orgId, 64), 'orgId'), role: need(str(v.role, 40), 'role'),
    tokenKind: str(v.tokenKind, 20) ?? 'unknown', expiresAt: num(v.expiresAt), permissions: strList(v.permissions, 40),
    ...(isObj(v.secondFactor) ? { secondFactor: { active: v.secondFactor.active === true, required: v.secondFactor.required === true, recoveryCodesLeft: num(v.secondFactor.recoveryCodesLeft) ?? 0 } } : {}) };
}

export interface Health { status: string }
export const health = (v: unknown): Health => { if (!isObj(v)) throw new InvalidData('health is not an object'); return { status: need(str(v.status, 40), 'status') }; };

export interface ServiceStatus { backend: string; readOnly: boolean; freshness: { blocked: boolean; status: string }; adapters: Array<{ name: string; mode: string }>; notifier?: { name: string; mode: string } }
export function serviceStatus(v: unknown): ServiceStatus {
  if (!isObj(v)) throw new InvalidData('status is not an object');
  const f = isObj(v.freshness) ? v.freshness : {};
  const pair = (x: unknown) => (isObj(x) && typeof x.name === 'string' && typeof x.mode === 'string' ? { name: x.name.slice(0, 80), mode: x.mode.slice(0, 40) } : undefined);
  return { backend: need(str(v.backend, 40), 'backend'), readOnly: v.readOnly === true,
    freshness: { blocked: f.blocked === true, status: str(f.status, 60) ?? 'unknown' },
    adapters: Array.isArray(v.adapters) ? v.adapters.map(pair).filter((x): x is { name: string; mode: string } => !!x).slice(0, 100) : [],
    notifier: pair(v.notifier) };
}

export interface Finding { code: string; severity: string; detail: string }
export interface DecisionEntry {
  seq: number; ts: number; correlationId: string; agentId: string; userId?: string; sessionId?: string; tool: string; decision: DecisionKind;
  status?: string; risk?: string; riskScore?: number; riskFactors: string[]; reasons: string[]; findings: Finding[]; matchedRules: string[];
  policyVersion?: number; approvalId?: string; tainted: boolean; injectionSuspected: boolean; argsPreview: string;
}
export interface AuditEntry { seq: number; ts: number; type: string; correlationId: string; actor: string; decision?: DecisionKind; hash: string; decisionEntry?: DecisionEntry }

/** Short, already-redacted (by the backend) preview of the arguments: primitives only, bounded length. */
export function argsPreview(a: unknown): string {
  if (!isObj(a)) return '';
  const parts: string[] = [];
  for (const [k, x] of Object.entries(a).slice(0, 6)) {
    const val = typeof x === 'string' ? x.slice(0, 60) : typeof x === 'number' || typeof x === 'boolean' ? String(x) : Array.isArray(x) ? `[${x.length}]` : x && typeof x === 'object' ? '{…}' : String(x);
    parts.push(`${k.slice(0, 30)}=${val}`);
  }
  return parts.join(', ').slice(0, 240);
}
function decisionData(e: O, d: O): DecisionEntry {
  const decision = d.decision as DecisionKind;
  if (!DECISIONS.includes(decision)) throw new InvalidData('unknown decision');
  const prov = isObj(d.provenance) ? d.provenance : {};
  const findings = Array.isArray(d.findings) ? d.findings.filter(isObj).slice(0, 30).map((f) => ({ code: str(f.code, 60) ?? '?', severity: SEVERITIES.includes(String(f.severity)) ? String(f.severity) : 'low', detail: str(f.detail, 300) ?? '' })) : [];
  return { seq: need(num(e.seq), 'seq'), ts: need(num(e.ts), 'ts'), correlationId: str(e.correlationId, 80) ?? '', agentId: need(str(d.agentId, 64), 'agentId'),
    userId: str(d.userId, 64), sessionId: str(d.sessionId, 64), tool: need(str(d.tool, 80), 'tool'), decision, status: str(d.status, 40),
    risk: str(d.risk, 20), riskScore: num(d.riskScore), riskFactors: strList(d.riskFactors, 20), reasons: strList(d.reasons, 20), findings,
    matchedRules: strList(d.matchedRules, 20), policyVersion: num(d.policyVersion), approvalId: str(d.approvalId, 64),
    tainted: prov.tainted === true, injectionSuspected: prov.injectionSuspected === true, argsPreview: argsPreview(d.args) };
}
export function auditEntry(v: unknown): AuditEntry {
  if (!isObj(v)) throw new InvalidData('audit entry is not an object');
  const d = isObj(v.data) ? v.data : {};
  const type = need(str(v.type, 80), 'type');
  const de = type === 'decision' ? decisionData(v, d) : undefined;
  return { seq: need(num(v.seq), 'seq'), ts: need(num(v.ts), 'ts'), type, correlationId: str(v.correlationId, 80) ?? '',
    actor: str(d.userId, 64) ?? str(d.agentId, 64) ?? str(d.by, 64) ?? '—', decision: de?.decision, hash: (str(v.hash, 128) ?? '').slice(0, 16), decisionEntry: de };
}
export interface AuditPage { total: number; entries: ListResult<AuditEntry> }
export function auditPage(v: unknown): AuditPage {
  if (!isObj(v)) throw new InvalidData('audit page is not an object');
  return { total: need(num(v.total), 'total'), entries: list(v.entries, auditEntry, 'entries') };
}
export interface Verify { ok: boolean; checked?: number }
export const verify = (v: unknown): Verify => { if (!isObj(v) || typeof v.ok !== 'boolean') throw new InvalidData('verify result is invalid'); return { ok: v.ok, checked: num(v.checked) }; };

export interface Approval { id: string; status: string; agentId: string; requestedBy: string; tool: string; createdAt: number; expiresAt?: number; risk?: string; reasons: string[]; amount?: number; argsPreview: string; decidedBy?: string; decidedAt?: number }
export function approval(v: unknown): Approval {
  if (!isObj(v)) throw new InvalidData('approval is not an object');
  const s = isObj(v.summary) ? v.summary : {}; const a = isObj(v.args) ? v.args : {};
  return { id: need(str(v.id, 64), 'id'), status: need(str(v.status, 20), 'status'), agentId: need(str(v.agentId, 64), 'agentId'), requestedBy: str(v.requestedBy, 64) ?? '—',
    tool: need(str(v.tool, 80), 'tool'), createdAt: need(num(v.createdAt), 'createdAt'), expiresAt: num(v.expiresAt), risk: str(s.risk, 20), reasons: whyHeld(s.reasons),
    amount: num(a.amount), argsPreview: argsPreview(v.args), decidedBy: str(v.decidedBy, 64), decidedAt: num(v.decidedAt) };
}
export const approvals = (v: unknown) => list(v, approval, 'approvals');

export interface Execution { id: string; agentId: string; tool: string; state: ExecState; sideEffecting: boolean; amount?: number; authorizedAt: number; finishedAt?: number; detail?: string; approvalId?: string }
export function execution(v: unknown): Execution {
  if (!isObj(v)) throw new InvalidData('execution is not an object');
  const state = v.state as ExecState; if (!EXEC_STATES.includes(state)) throw new InvalidData('unknown execution state');
  return { id: need(str(v.id, 64), 'id'), agentId: need(str(v.agentId, 64), 'agentId'), tool: need(str(v.tool, 80), 'tool'), state, sideEffecting: v.sideEffecting === true,
    amount: num(v.amount), authorizedAt: need(num(v.authorizedAt), 'authorizedAt'), finishedAt: num(v.finishedAt), detail: str(v.detail, 300), approvalId: str(v.approvalId, 64) };
}
export const executions = (v: unknown) => list(v, execution, 'executions');

export interface Incident { id: string; category: string; severity: string; agentId?: string; summary: string; status: string; createdAt: number }
export function incident(v: unknown): Incident {
  if (!isObj(v)) throw new InvalidData('incident is not an object');
  return { id: need(str(v.id, 64), 'id'), category: need(str(v.category, 80), 'category'), severity: SEVERITIES.includes(String(v.severity)) ? String(v.severity) : 'low',
    agentId: str(v.agentId, 64), summary: str(v.summary, 400) ?? '', status: str(v.status, 20) ?? 'OPEN', createdAt: need(num(v.createdAt), 'createdAt') };
}
export const incidents = (v: unknown) => list(v, incident, 'incidents');

export interface AgentInfo { id: string; name: string; status: string; epoch?: number; environment?: string; keyIssuedAt?: number; grants: Array<{ tool: string; maxAmount?: number }>; dailySpend?: number }
/** Agent details. Only descriptive fields are kept: never any key material, even if a backend version returned some. */
export function agentInfo(v: unknown): AgentInfo {
  if (!isObj(v)) throw new InvalidData('agent is not an object');
  const g = isObj(v.grants) ? v.grants : {}; const l = isObj(v.limits) ? v.limits : {};
  return { id: need(str(v.id, 64), 'id'), name: str(v.name, 120) ?? '(unnamed)', status: need(str(v.status, 20), 'status'), epoch: num(v.epoch),
    environment: str(v.environment, 40), keyIssuedAt: num(v.keyIssuedAt),
    grants: Object.entries(g).slice(0, 100).map(([tool, x]) => ({ tool: tool.slice(0, 80), maxAmount: isObj(x) ? num(x.maxAmount) : undefined })), dailySpend: num(l.dailySpend) };
}

/* ======================= Batch 7.3: validators for the read-only /v1/monitor/* views =======================
 * Same rules as above: whitelist of fields, malformed list items dropped and counted, and in addition CONSISTENCY
 * checks on aggregates (the parts must add up to the total), so a corrupted aggregate is shown as ERROR, never as
 * numbers. The Batch 7.2 validators above are unchanged.
 */
export const SEVERITY_LEVELS = ['info', 'low', 'medium', 'high', 'critical'] as const;
const sev5 = (v: unknown) => (SEVERITY_LEVELS as readonly string[]).includes(String(v)) ? String(v) : 'unclassified';
const nn = (v: unknown): number | undefined => { const n = num(v); return n !== undefined && n >= 0 ? n : undefined; };
const countMap = (v: unknown, max = 80): Record<string, number> => {
  const out: Record<string, number> = {}; if (!isObj(v)) return out;
  for (const [k, x] of Object.entries(v).slice(0, max)) { const n = nn(x); if (n !== undefined) out[k.slice(0, 60)] = n; }
  return out;
};
const D3 = (v: unknown, what: string) => { const o = isObj(v) ? v : {}; return { ALLOW: need(nn(o.ALLOW), `${what}.ALLOW`), BLOCK: need(nn(o.BLOCK), `${what}.BLOCK`), REQUIRE_APPROVAL: need(nn(o.REQUIRE_APPROVAL), `${what}.REQUIRE_APPROVAL`) }; };

export interface Paged<T> { items: T[]; dropped: number; total: number; nextCursor: string | null }
export function paged<T>(v: unknown, one: (x: unknown) => T, what: string): Paged<T> {
  if (!isObj(v)) throw new InvalidData(`${what} page is not an object`);
  const l = list(v.items, one, `${what}.items`);
  const nc = v.nextCursor === null ? null : str(v.nextCursor, 120);
  if (nc === undefined) throw new InvalidData(`${what}.nextCursor is invalid`);
  return { items: l.items, dropped: l.dropped, total: need(nn(v.total), `${what}.total`), nextCursor: nc };
}

export interface Tally { code: string; count: number; worstSeverity: string; firstAt?: number; lastAt?: number }
const tallyOf = (x: unknown): Tally => { if (!isObj(x)) throw new InvalidData('tally'); return { code: need(str(x.code, 80), 'code'), count: need(nn(x.count), 'count'), worstSeverity: sev5(x.worstSeverity), firstAt: num(x.firstAt), lastAt: num(x.lastAt) }; };
export interface DecisionStats {
  from: number; to: number; bucketMs: number; asOf?: number; headSeq?: number | null;
  total: number; byDecision: { ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number }; unrecognised: number;
  withFindings: number; tainted: number; injectionSuspected: number;
  byAgent: Array<{ agentId: string; total: number; ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number; lastAt?: number }>;
  buckets: Array<{ start: number; total: number; ALLOW: number; BLOCK: number; REQUIRE_APPROVAL: number }>;
  findings: Tally[]; anomalies: Tally[];
  events?: { execRejected: number; failClosed: number; succeeded: number; failed: number; unknown: number; lateResultConflicts: number; recovered: number; expiredUnused: number; incidentsRaised: number };
  /** 'aggregate' = exact server-side counts over every record; 'sample' = compatibility mode, computed from the records returned (possibly truncated). */
  basis: { kind: 'aggregate' } | { kind: 'sample'; counted: number; total: number };
}
/** GET /v1/monitor/decisions. Refused (InvalidData) unless the parts add up: by-decision + unrecognised = total, and the buckets cover every decision. */
export function decisionStats(v: unknown): DecisionStats {
  if (!isObj(v)) throw new InvalidData('decision aggregate is not an object');
  const r = isObj(v.range) ? v.range : {}; const d = isObj(v.decisions) ? v.decisions : {}; const ev = isObj(v.events) ? v.events : {};
  const total = need(nn(d.total), 'decisions.total'); const byDecision = D3(d.byDecision, 'byDecision');
  const unrecognised = Object.values(countMap(d.unrecognisedDecision)).reduce((a, b) => a + b, 0);
  if (byDecision.ALLOW + byDecision.BLOCK + byDecision.REQUIRE_APPROVAL + unrecognised !== total) throw new InvalidData('decision aggregate is inconsistent (counts do not add up to the total)');
  if (!Array.isArray(v.buckets) || v.buckets.length > 2000) throw new InvalidData('buckets missing');
  const buckets = v.buckets.map((b) => { if (!isObj(b)) throw new InvalidData('bucket'); return { start: need(num(b.start), 'bucket.start'), total: need(nn(b.total), 'bucket.total'), ...D3(b, 'bucket') }; });
  if (buckets.reduce((a, b) => a + b.total, 0) !== total) throw new InvalidData('decision aggregate is inconsistent (buckets do not add up to the total)');
  const byAgent = (Array.isArray(v.byAgent) ? v.byAgent : []).slice(0, 2000).filter(isObj).map((a) => ({ agentId: need(str(a.agentId, 64), 'agentId'), total: need(nn(a.total), 'total'), ...D3(a, 'agent'), lastAt: num(a.lastAt) }));
  const oc = countMap(isObj(ev.executionOutcomes) ? ev.executionOutcomes : {});
  return { from: need(num(r.from), 'range.from'), to: need(num(r.to), 'range.to'), bucketMs: need(nn(r.bucketMs), 'range.bucketMs'), asOf: num(v.asOf), headSeq: v.headSeq === null ? null : num(v.headSeq),
    total, byDecision, unrecognised, withFindings: nn(d.withFindings) ?? 0, tainted: nn(d.tainted) ?? 0, injectionSuspected: nn(d.injectionSuspected) ?? 0, byAgent, buckets,
    findings: list(v.findings ?? [], tallyOf, 'findings').items.slice(0, 200), anomalies: list(v.anomalies ?? [], tallyOf, 'anomalies').items.slice(0, 200),
    events: { execRejected: nn(isObj(ev.execRejected) ? ev.execRejected.total : undefined) ?? 0, failClosed: nn(ev.failClosed) ?? 0, succeeded: oc.SUCCEEDED ?? 0, failed: oc.FAILED ?? 0, unknown: oc.UNKNOWN ?? 0,
      lateResultConflicts: nn(ev.lateResultConflicts) ?? 0, recovered: nn(ev.recovered) ?? 0, expiredUnused: nn(ev.expiredUnused) ?? 0, incidentsRaised: nn(ev.incidentsRaised) ?? 0 },
    basis: { kind: 'aggregate' } };
}

/** GET /v1/monitor/audit page (entries validated by the 7.2 auditEntry whitelist). */
export function auditList(v: unknown): Paged<AuditEntry> & { headSeq?: number | null } {
  const p = paged(v, auditEntry, 'audit'); const o = v as O;
  return { ...p, headSeq: o.headSeq === null ? null : num(o.headSeq) };
}

export const EFFECTIVE_STATUSES = ['PENDING', 'APPROVED', 'CONSUMED', 'REJECTED', 'EXPIRED', 'REVOKED'] as const;
export interface MApproval extends Approval { storedStatus: string; effectiveStatus: string; recordedExposure?: number; reason?: string }
/** The financial exposure the ENGINE recorded when it held the request (impact report, provenance tool_args). Never an argument guessed by name. */
export function recordedExposure(summary: unknown): number | undefined {
  const im = isObj(summary) && isObj(summary.impact) ? summary.impact : undefined;
  if (!im || !isObj(im.provenance) || im.provenance.financialExposure !== 'tool_args' || !isObj(im.known)) return undefined;
  return nn(im.known.financialExposure);
}
export function monitorApproval(v: unknown): MApproval {
  const a = approval(v); const o = v as O;
  const eff = str(o.effectiveStatus, 20); if (!eff || !(EFFECTIVE_STATUSES as readonly string[]).includes(eff)) throw new InvalidData('approval.effectiveStatus');
  return { ...a, storedStatus: a.status, effectiveStatus: eff, recordedExposure: nn(o.recordedExposure), reason: str(o.reason, 300) };
}
/** Compatibility mode (backend without /v1/monitor): the engine's expiry rule applied client-side to /v1/approvals records. */
export function legacyApproval(v: unknown, now: number): MApproval {
  const a = approval(v); const o = v as O;
  const eff = (a.status === 'PENDING' || a.status === 'APPROVED') && a.expiresAt !== undefined && a.expiresAt <= now ? 'EXPIRED' : a.status;
  return { ...a, storedStatus: a.status, effectiveStatus: eff, recordedExposure: recordedExposure(o.summary), reason: str(o.reason, 300) };
}
export interface ApprovalCounts { total: number; byEffectiveStatus: Record<string, number>; storedPendingButExpired: number; exposure: Record<string, { withAmount: number; withoutAmount: number; amount: number }> }
export function approvalCounts(v: unknown): ApprovalCounts {
  if (!isObj(v)) throw new InvalidData('approval counts');
  const by = countMap(v.byEffectiveStatus); const total = need(nn(v.total), 'counts.total');
  if (Object.values(by).reduce((a, b) => a + b, 0) !== total) throw new InvalidData('approval counts are inconsistent');
  const exposure: ApprovalCounts['exposure'] = {};
  if (isObj(v.exposure)) for (const [k, x] of Object.entries(v.exposure).slice(0, 20)) if (isObj(x)) exposure[k.slice(0, 20)] = { withAmount: nn(x.withAmount) ?? 0, withoutAmount: nn(x.withoutAmount) ?? 0, amount: nn(x.amount) ?? 0 };
  return { total, byEffectiveStatus: by, storedPendingButExpired: nn(v.storedPendingButExpired) ?? 0, exposure };
}

export interface MIncident { id: string; category: string; severity: string; agentId?: string; sessionId?: string; correlationId?: string; summary: string; containment: string[]; status: string; createdAt: number }
/** Incidents with the engine's full severity scale (info..critical); anything else is shown as "unclassified", never re-graded. */
export function monitorIncident(v: unknown): MIncident {
  if (!isObj(v)) throw new InvalidData('incident is not an object');
  return { id: need(str(v.id, 64), 'id'), category: need(str(v.category, 80), 'category'), severity: sev5(v.severity), agentId: str(v.agentId, 64), sessionId: str(v.sessionId, 64),
    correlationId: str(v.correlationId, 80), summary: str(v.summary, 400) ?? '', containment: strList(v.containment, 10), status: str(v.status, 20) ?? 'OPEN', createdAt: need(num(v.createdAt), 'createdAt') };
}
export interface IncidentCounts { total: number; bySeverity: Record<string, number>; byStatus: Record<string, number>; byCategory: Record<string, number>; firstAt?: number | null; lastAt?: number | null }
export function incidentCounts(v: unknown): IncidentCounts {
  if (!isObj(v)) throw new InvalidData('incident counts');
  const total = need(nn(v.total), 'counts.total'); const bySeverity = countMap(v.bySeverity); const byStatus = countMap(v.byStatus);
  if (Object.values(bySeverity).reduce((a, b) => a + b, 0) !== total || Object.values(byStatus).reduce((a, b) => a + b, 0) !== total) throw new InvalidData('incident counts are inconsistent');
  return { total, bySeverity, byStatus, byCategory: countMap(v.byCategory), firstAt: v.firstAt === null ? null : num(v.firstAt), lastAt: v.lastAt === null ? null : num(v.lastAt) };
}
export interface ExecutionCounts { total: number; byState: Record<string, number> }
export function executionCounts(v: unknown): ExecutionCounts {
  if (!isObj(v)) throw new InvalidData('execution counts');
  const total = need(nn(v.total), 'counts.total'); const byState = countMap(v.byState);
  if (Object.values(byState).reduce((a, b) => a + b, 0) !== total) throw new InvalidData('execution counts are inconsistent');
  return { total, byState };
}
export interface AgentCounts { registered: number; byStatus: Record<string, number> }
export function agentCounts(v: unknown): AgentCounts {
  if (!isObj(v)) throw new InvalidData('agent counts');
  const registered = need(nn(v.registered), 'counts.registered'); const byStatus = countMap(v.byStatus);
  if (Object.values(byStatus).reduce((a, b) => a + b, 0) !== registered) throw new InvalidData('agent counts are inconsistent');
  return { registered, byStatus };
}

export interface StateFigure { count: number; withAmount: number; withoutAmount: number; amount: number }
export interface FinanceSummary {
  asOf?: number; basis: 'aggregate' | 'legacy-list';
  ledger: { records: number; byState: Record<string, StateFigure>; reserved: { count: number; withoutAmount: number; amount: number }; retentionMs?: number; oldestRetainedFinishedAt?: number | null };
  /** The engine's own spend counter (absent in compatibility mode: no older endpoint exposes it). */
  spendCounter?: { day: number; totalToday: number; perAgent: Array<{ agentId: string; today: number; days: Array<{ start: number; counted: number }> }> };
}
const figure = (x: unknown): StateFigure => { const o = isObj(x) ? x : {}; return { count: nn(o.count) ?? 0, withAmount: nn(o.withAmount) ?? 0, withoutAmount: nn(o.withoutAmount) ?? 0, amount: nn(o.amount) ?? 0 }; };
export function financeSummary(v: unknown): FinanceSummary {
  if (!isObj(v) || !isObj(v.ledger)) throw new InvalidData('finance summary is not an object');
  const L = v.ledger; const bs = isObj(L.byState) ? L.byState : {};
  const byState: Record<string, StateFigure> = {}; for (const s of EXEC_STATES) byState[s] = figure(bs[s]);
  const records = need(nn(L.records), 'ledger.records');
  if (EXEC_STATES.reduce((a, s) => a + byState[s].count, 0) !== records) throw new InvalidData('finance summary is inconsistent (states do not add up)');
  const res = isObj(L.reserved) ? L.reserved : {}; const ret = isObj(L.retention) ? L.retention : {};
  const sc = isObj(v.spendCounter) ? v.spendCounter : undefined;
  const perAgent = sc && Array.isArray(sc.perAgent) ? sc.perAgent.slice(0, 2000).filter(isObj).map((a) => ({ agentId: need(str(a.agentId, 64), 'agentId'), today: need(nn(a.today), 'today'),
    days: (Array.isArray(a.days) ? a.days : []).slice(0, 31).filter(isObj).map((x) => ({ start: need(num(x.start), 'day.start'), counted: need(nn(x.counted), 'day.counted') })) })) : [];
  return { asOf: num(v.asOf), basis: 'aggregate',
    ledger: { records, byState, reserved: { count: nn(res.count) ?? 0, withoutAmount: nn(res.withoutAmount) ?? 0, amount: nn(res.amount) ?? 0 }, retentionMs: nn(ret.finishedRetainedMs), oldestRetainedFinishedAt: ret.oldestRetainedFinishedAt === null ? null : num(ret.oldestRetainedFinishedAt) },
    spendCounter: sc ? { day: need(nn(sc.day), 'spendCounter.day'), totalToday: need(nn(sc.totalToday), 'spendCounter.totalToday'), perAgent } : undefined };
}
/** A plain list (compatibility mode: Batch 7.2 endpoints return bare arrays). Malformed items dropped and counted. */
export function anyList<T>(v: unknown, one: (x: unknown) => T, what: string): ListResult<T> { return list(v, one, what); }

/* ======================= Batch 7.4: approval detail (the record a human reviews before deciding) ======================= */
export interface ApprovalDetail {
  id: string; storedStatus: string; effectiveStatus: string; agentId: string; sessionId?: string; requestedBy: string; tool: string;
  /** full arguments as recorded (and redacted) by AIF, as pretty JSON, bounded */
  argsJson: string; argsTruncated: boolean; policyVersion?: number; bindingHash: string; createdAt: number; expiresAt: number;
  decidedBy?: string; decidedAt?: number; reason?: string; risk?: string; reasons: string[];
  recordedExposure?: number; connectedSystems: string[]; affectedCount?: number; reversible?: boolean; dataSensitivity?: string; missing: string[]; notes: string[];
}
const ARGS_MAX = 4000;
/** GET /v1/approvals/:id. Effective status is the engine's expiry rule applied at `now`. Refuses a record without a valid binding hash. */
export function approvalDetail(v: unknown, now: number): ApprovalDetail {
  if (!isObj(v)) throw new InvalidData('approval is not an object');
  const st = need(str(v.status, 20), 'status'); if (!(EFFECTIVE_STATUSES as readonly string[]).includes(st)) throw new InvalidData('approval.status');
  const bh = str(v.bindingHash, 64); if (!bh || !/^[0-9a-f]{64}$/.test(bh)) throw new InvalidData('approval.bindingHash');
  const expiresAt = need(num(v.expiresAt), 'expiresAt');
  const s = isObj(v.summary) ? v.summary : {}; const im = isObj(s.impact) ? s.impact : {}; const k = isObj(im.known) ? im.known : {}; const pv = isObj(im.provenance) ? im.provenance : {};
  let aj = ''; try { aj = JSON.stringify(isObj(v.args) ? v.args : {}, null, 2) ?? '{}'; } catch { aj = '{}'; }
  return { id: need(str(v.id, 64), 'id'), storedStatus: st, effectiveStatus: (st === 'PENDING' || st === 'APPROVED') && expiresAt <= now ? 'EXPIRED' : st,
    agentId: need(str(v.agentId, 64), 'agentId'), sessionId: str(v.sessionId, 64), requestedBy: need(str(v.requestedBy, 64), 'requestedBy'), tool: need(str(v.tool, 80), 'tool'),
    argsJson: aj.slice(0, ARGS_MAX), argsTruncated: aj.length > ARGS_MAX, policyVersion: num(v.policyVersion), bindingHash: bh, createdAt: need(num(v.createdAt), 'createdAt'), expiresAt,
    decidedBy: str(v.decidedBy, 64), decidedAt: num(v.decidedAt), reason: str(v.reason, 1000), risk: str(s.risk, 20), reasons: whyHeld(s.reasons),
    recordedExposure: recordedExposure(s), connectedSystems: pv.connectedSystems === 'tool_catalog' ? strList(k.connectedSystems, 10) : [],
    affectedCount: pv.affectedCount === 'tool_args' ? nn(k.affectedCount) : undefined, reversible: typeof k.reversible === 'boolean' && pv.reversible === 'tool_catalog' ? k.reversible : undefined,
    dataSensitivity: pv.dataSensitivity === 'tool_catalog' ? str(k.dataSensitivity, 40) : undefined, missing: strList(im.missing, 10), notes: strList(im.notes, 10) };
}
