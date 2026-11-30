/**
 * Live data store (Batch 7.2, extended in Batch 7.3). Polls the read-only AIF endpoints, validates every response and
 * keeps a per-section state so the UI can label each component LIVE / UNAVAILABLE / ERROR / DISCONNECTED (stale).
 * - No overlapping refreshes; the next poll is scheduled only after the previous one finished.
 * - Backoff on failure (15s -> 30s -> 60s), paused while the tab is hidden.
 * - A failed request never falls back to synthetic data: the previous LIVE data is kept and marked stale, or the
 *   section shows its failure.
 * - A 401 anywhere means the session ended: polling stops, all live data is dropped, and the user is asked to sign in.
 *
 * Batch 7.3:
 * - Metrics come from the exact server-side aggregates of GET /v1/monitor/decisions (no 5,000-record cap).
 * - Lists come from the keyset-paginated GET /v1/monitor/* views. Each list keeps a "want" size (how many records
 *   the user asked to see: "Load older" raises it); every poll re-reads the first `want` records, so loaded pages
 *   are never stale and never have gaps. Duplicate records across pages are refused as invalid data.
 * - Capability check: if the backend answers 404 for the monitor views (an AIF API older than Batch 7.3), the
 *   dashboard runs in COMPATIBILITY mode on the Batch 7.2 endpoints, with their limitations labelled. A 404 is
 *   the only trigger; an error or timeout is shown as such, never "fallen back" from.
 */
import { ApiError, get } from './api.ts';
import * as V from './validate.ts';
import { RANGE_MS, referencedAgents, legacyStats, legacyFinance, approvalCountsOf, incidentCountsOf, executionCountsOf, agentCountsOf, bucketFor } from './live-metrics.ts';
import type { RangeKey } from './live-metrics.ts';

export type SrcState = 'loading' | 'live' | 'unavailable' | 'error' | 'disconnected';
export interface Section<T> { state: SrcState; data?: T; message?: string; updatedAt?: number; dropped?: number; permission?: string }
/** A paginated list as loaded: the newest `items` (at most `want`), the backend's total, and whether older records exist. */
export interface ListData<T> { items: T[]; total: number; hasMore: boolean; want: number; capped: boolean }

export const SECTION_PERMISSION = {
  status: 'audit:read', stats: 'audit:read', activity: 'audit:read', audit: 'audit:read', verify: 'audit:read',
  approvals: 'approval:decide', history: 'approval:decide', executions: 'execution:read', unknownExec: 'execution:read', finance: 'execution:read',
  incidents: 'incident:read', agents: 'agent:suspend',
} as const;
type PermKey = keyof typeof SECTION_PERMISSION;
type Key = PermKey | 'health';

export interface LiveData {
  session: V.Session; api?: 'monitor' | 'legacy';
  health: Section<V.Health>; status: Section<V.ServiceStatus>; verify: Section<V.Verify>;
  stats: Section<V.DecisionStats>;
  activity: Section<ListData<V.DecisionEntry>>;
  audit: Section<ListData<V.AuditEntry> & { headSeq?: number | null }>;
  /** every PENDING approval (effective status) plus counts over ALL approvals */
  approvals: Section<ListData<V.MApproval> & { counts: V.ApprovalCounts }>;
  /** approval history, newest first, all statuses */
  history: Section<ListData<V.MApproval>>;
  /** financial executions (records with an amount), newest first, plus counts over the whole ledger */
  executions: Section<ListData<V.Execution> & { counts: V.ExecutionCounts }>;
  unknownExec: Section<ListData<V.Execution>>;
  finance: Section<V.FinanceSummary>;
  incidents: Section<ListData<V.MIncident> & { counts: V.IncidentCounts }>;
  agents: Section<ListData<V.AgentInfo> & { counts: V.AgentCounts; byId: Map<string, V.AgentInfo>; referencedOnly: boolean }>;
  lastSuccess?: number; lastAttempt?: number; consecutiveFailures: number; connection: 'connected' | 'degraded' | 'disconnected'; range: RangeKey; refreshing: boolean;
}

export const POLL_MS = 15_000;
export const STALE_AFTER_MS = 2 * POLL_MS + 5_000;
const MAX_BACKOFF_MS = 60_000;
const AGENT_DETAIL_LIMIT = 50;                       // compatibility mode only (no agent list there)
export const PAGE_MAX = 500;
/** Upper bounds on what one list may load; reaching one is labelled ("showing the newest N of TOTAL"), never silent. */
export const LIST_CAP = { activity: 5000, audit: 5000, history: 2000, executions: 2000, incidents: 2000, approvals: 1000, agents: 2000, unknownExec: 200 } as const;
/** View-controlled list parameters (filters are applied by the SERVER, so totals and pages are complete). */
export const lists = {
  activity: { want: 100, step: 100, decision: 'ALL', agent: '' },
  audit: { want: 100, step: 100, type: '' },
  history: { want: 50, step: 50 },
  executions: { want: 50, step: 50 },
  incidents: { want: 50, step: 50, severity: '' },
};
export type ListKey = keyof typeof lists;
const LIST_DEFAULTS = JSON.parse(JSON.stringify(lists)) as typeof lists;

let data: LiveData | null = null;
let timer: number | undefined; let inFlight: Promise<void> | null = null; let stopped = true;
let listeners: Array<(d: LiveData) => void> = []; let onExpired: (msg: string) => void = () => {};
let agentCache = new Map<string, V.AgentInfo>(); let agentFetchedAt = 0;

export const current = () => data;
export const subscribe = (f: (d: LiveData) => void) => { listeners.push(f); };
export const onSessionExpired = (f: (msg: string) => void) => { onExpired = f; };
const emit = () => { if (data) for (const f of listeners) f(data); };
const can = (p: string) => !!data && data.session.permissions.includes(p);
const empty = <T>(): Section<T> => ({ state: 'loading' });
const EXPIRED_MSG = 'Your session ended (expired, revoked or signed out elsewhere). Sign in again.';

/** Called after a successful login. Validates the session, then starts polling. */
export async function start(range: RangeKey): Promise<LiveData> {
  const s = V.session(await get('/v1/auth/session'));
  data = { session: s, health: empty(), status: empty(), verify: empty(), stats: empty(), activity: empty(), audit: empty(), approvals: empty(), history: empty(),
    executions: empty(), unknownExec: empty(), finance: empty(), incidents: empty(), agents: empty(), consecutiveFailures: 0, connection: 'connected', range, refreshing: false };
  agentCache = new Map(); agentFetchedAt = 0; stopped = false;
  Object.assign(lists, JSON.parse(JSON.stringify(LIST_DEFAULTS)));
  await refresh(); return data;
}
export function stop() { stopped = true; if (timer) clearTimeout(timer); timer = undefined; data = null; listeners = listeners.slice(0, 0); agentCache = new Map(); }
export function setRange(r: RangeKey) { if (data) { data.range = r; lists.activity.want = LIST_DEFAULTS.activity.want; void refresh(); } }
export const refreshNow = () => refresh();
/** "Load older": raise the list's size by one step (bounded by its cap) and reload just that list. */
export async function loadMore(k: ListKey) { const l = lists[k]; l.want = Math.min(LIST_CAP[k], l.want + l.step); await refreshOne(k); }
/** A server-side filter changed: start the list again from its newest page. */
export async function setFilter(k: ListKey, patch: Record<string, string>) { Object.assign(lists[k], patch, { want: LIST_DEFAULTS[k].want }); await refreshOne(k); }

function schedule() {
  if (stopped) return; if (timer) clearTimeout(timer);
  const wait = Math.min(MAX_BACKOFF_MS, POLL_MS * 2 ** Math.min(2, data?.consecutiveFailures ?? 0));
  timer = window.setTimeout(() => { if (document.hidden) { schedule(); return; } void refresh(); }, wait);
}
if (typeof document !== 'undefined') document.addEventListener('visibilitychange', () => { if (!document.hidden && !stopped && data && data.lastAttempt && Date.now() - data.lastAttempt > POLL_MS) void refresh(); });

function describe(e: unknown): { state: SrcState; message: string } {
  if (e instanceof V.InvalidData) return { state: 'error', message: `invalid data from the backend: ${e.message}` };
  if (e instanceof ApiError) {
    if (e.kind === 'forbidden') return { state: 'unavailable', message: 'your role is not permitted to read this' };
    if (e.kind === 'not_found') return { state: 'unavailable', message: 'not provided by this AIF backend version (route not found)' };
    if (e.kind === 'network' || e.kind === 'timeout' || e.kind === 'unavailable') return { state: 'disconnected', message: e.message };
    return { state: 'error', message: e.kind === 'invalid' ? e.message : `${e.status ?? ''} ${e.code ?? e.kind}`.trim() };
  }
  return { state: 'error', message: 'unexpected client error' };
}

async function load<T>(key: Key, fetcher: () => Promise<T>): Promise<'ok' | 'fail' | 'expired' | 'skipped'> {
  if (!data) return 'skipped';
  const sec = data[key] as Section<T>;
  const perm = key === 'health' ? undefined : SECTION_PERMISSION[key];
  if (perm && !can(perm)) { Object.assign(sec, { state: 'unavailable', message: `requires the ${perm} permission (your role: ${data.session.role})`, permission: perm, data: undefined }); return 'skipped'; }
  try {
    const value = await fetcher();
    if (!data) return 'skipped';
    Object.assign(sec, { state: 'live', data: value, message: undefined, updatedAt: Date.now() }); return 'ok';
  } catch (e) {
    if (e instanceof ApiError && e.kind === 'unauthorized') return 'expired';
    const d = describe(e);
    // keep previous LIVE data only for connectivity failures (marked stale by the UI); drop it for invalid or forbidden data
    Object.assign(sec, { state: d.state, message: d.message, ...(d.state === 'disconnected' ? {} : { data: undefined }) });
    return 'fail';
  }
}

/**
 * Reads the newest `want` records of a keyset-paginated monitor view, page by page (<= 500 per request).
 * Refuses a backend that repeats a record across pages or returns an empty page with a cursor.
 */
async function pages<T>(path: string, want: number, parse: (v: unknown) => V.Paged<T>, key: (x: T) => string, sec: Section<unknown>) {
  const items: T[] = []; const seen = new Set<string>(); let dropped = 0; let cursor: string | null = null; let first: { raw: unknown; total: number } | undefined;
  do {
    const lim = Math.min(PAGE_MAX, want - items.length);
    const raw = await get(`${path}${path.includes('?') ? '&' : '?'}limit=${lim}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`);
    const p = parse(raw); first ??= { raw, total: p.total };
    if (p.nextCursor && p.items.length === 0) throw new V.InvalidData('empty page with a continuation cursor');
    for (const x of p.items) { const k = key(x); if (seen.has(k)) throw new V.InvalidData('a record was returned twice across pages'); seen.add(k); items.push(x); }
    dropped += p.dropped; cursor = p.nextCursor;
  } while (cursor && items.length < want);
  sec.dropped = dropped;
  return { items, total: first!.total, hasMore: !!cursor, raw: first!.raw as Record<string, unknown> };
}
const listOf = <T>(items: T[], total: number, hasMore: boolean, want: number, cap: number): ListData<T> => ({ items, total, hasMore, want, capped: hasMore && want >= cap });
const qs = (o: Record<string, string | number | undefined>) => Object.entries(o).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`).join('&');

/** Which API does this backend offer? One probe on a monitor view the role may read (404 = an older AIF API). */
async function probe(d: LiveData): Promise<void> {
  if (d.api) return;
  const cand: Array<[string, string]> = [['incident:read', '/v1/monitor/incidents?limit=1'], ['audit:read', '/v1/monitor/audit?limit=1'], ['execution:read', '/v1/monitor/executions?limit=1'], ['approval:decide', '/v1/monitor/approvals?limit=1'], ['agent:suspend', '/v1/monitor/agents?limit=1']];
  const c = cand.find(([p]) => can(p)); if (!c) { d.api = 'monitor'; return; }
  try { await get(c[1]); d.api = 'monitor'; }
  catch (e) { if (e instanceof ApiError && e.kind === 'not_found') d.api = 'legacy'; else if (e instanceof ApiError && e.kind === 'unauthorized') throw e; /* otherwise: undecided, probe again next refresh */ }
}

/** The loader of every section for the detected API. Compatibility loaders share one read of each older endpoint per refresh. */
function loaders(d: LiveData): Partial<Record<Key, () => Promise<unknown>>> {
  const now = Date.now(); const from = now - RANGE_MS[d.range]; const A = lists.activity, U = lists.audit;
  const common = {
    health: async () => V.health(await get('/v1/health')),
    status: async () => V.serviceStatus(await get('/v1/status')),
    verify: async () => V.verify(await get('/v1/audit/verify')),
  };
  if (d.api !== 'legacy') {
    const dec = (x: V.AuditEntry) => x.decisionEntry!;
    return { ...common,
      stats: async () => V.decisionStats(await get(`/v1/monitor/decisions?${qs({ from, to: now, bucket: bucketFor(d.range) })}`)),
      activity: async () => { const r = await pages(`/v1/monitor/audit?${qs({ type: 'decision', from, decision: A.decision === 'ALL' ? undefined : A.decision, agentId: A.agent || undefined })}`, A.want, V.auditList, (x) => String(x.seq), d.activity);
        return listOf(r.items.map(dec).filter(Boolean), r.total, r.hasMore, A.want, LIST_CAP.activity); },
      audit: async () => { const r = await pages(`/v1/monitor/audit${U.type ? `?${qs({ type: U.type })}` : ''}`, U.want, V.auditList, (x) => String(x.seq), d.audit);
        return { ...listOf(r.items, r.total, r.hasMore, U.want, LIST_CAP.audit), headSeq: V.auditList(r.raw).headSeq }; },
      approvals: async () => { const r = await pages('/v1/monitor/approvals?status=PENDING', LIST_CAP.approvals, (v) => V.paged(v, V.monitorApproval, 'approvals'), (x) => x.id, d.approvals);
        return { ...listOf(r.items, r.total, r.hasMore, LIST_CAP.approvals, LIST_CAP.approvals), counts: V.approvalCounts(r.raw.counts) }; },
      history: async () => { const r = await pages('/v1/monitor/approvals', lists.history.want, (v) => V.paged(v, V.monitorApproval, 'approvals'), (x) => x.id, d.history);
        return listOf(r.items, r.total, r.hasMore, lists.history.want, LIST_CAP.history); },
      executions: async () => { const r = await pages('/v1/monitor/executions?hasAmount=true', lists.executions.want, (v) => V.paged(v, V.execution, 'executions'), (x) => x.id, d.executions);
        return { ...listOf(r.items, r.total, r.hasMore, lists.executions.want, LIST_CAP.executions), counts: V.executionCounts(r.raw.counts) }; },
      unknownExec: async () => { const r = await pages('/v1/monitor/executions?state=UNKNOWN', LIST_CAP.unknownExec, (v) => V.paged(v, V.execution, 'executions'), (x) => x.id, d.unknownExec);
        return listOf(r.items, r.total, r.hasMore, LIST_CAP.unknownExec, LIST_CAP.unknownExec); },
      finance: async () => V.financeSummary(await get(`/v1/monitor/finance?days=${d.range === '30d' ? 30 : 7}`)),
      incidents: async () => { const r = await pages(`/v1/monitor/incidents${lists.incidents.severity ? `?${qs({ severity: lists.incidents.severity })}` : ''}`, lists.incidents.want, (v) => V.paged(v, V.monitorIncident, 'incidents'), (x) => x.id, d.incidents);
        return { ...listOf(r.items, r.total, r.hasMore, lists.incidents.want, LIST_CAP.incidents), counts: V.incidentCounts(r.raw.counts) }; },
      agents: async () => { const r = await pages('/v1/monitor/agents', LIST_CAP.agents, (v) => V.paged(v, V.agentInfo, 'agents'), (x) => x.id, d.agents);
        return { ...listOf(r.items, r.total, r.hasMore, LIST_CAP.agents, LIST_CAP.agents), counts: V.agentCounts(r.raw.counts), byId: new Map(r.items.map((a) => [a.id, a])), referencedOnly: false }; },
    };
  }
  // ---- compatibility mode: Batch 7.2 endpoints (limitations labelled by the views) ----
  const memo = new Map<string, Promise<unknown>>(); const once = (p: string) => { if (!memo.has(p)) memo.set(p, get(p)); return memo.get(p)!; };
  const decisions = async () => { const p = V.auditPage(await once(`/v1/audit?type=decision&from=${from}&limit=5000`)); return { total: p.total, dropped: p.entries.dropped, items: p.entries.items.map((x) => x.decisionEntry!).filter(Boolean).sort((a, b) => b.ts - a.ts) }; };
  const approvalsAll = async () => { const r = V.anyList(await once('/v1/approvals'), (x) => V.legacyApproval(x, now), 'approvals'); return { ...r, items: r.items.sort((a, b) => b.createdAt - a.createdAt) }; };
  const execs = async () => { const r = V.executions(await once('/v1/executions')); return { ...r, items: r.items.sort((a, b) => b.authorizedAt - a.authorizedAt) }; };
  const slice = <T>(xs: T[], want: number) => listOf(xs.slice(0, want), xs.length, xs.length > want, want, Infinity);
  return { ...common,
    stats: async () => { const x = await decisions(); d.stats.dropped = x.dropped; return legacyStats(x.items, x.total, from, now, bucketFor(d.range)); },
    activity: async () => { const x = await decisions(); d.activity.dropped = x.dropped; const f = x.items.filter((e) => (A.decision === 'ALL' || e.decision === A.decision) && (!A.agent || e.agentId === A.agent));
      return { ...slice(f, A.want), total: x.total > x.items.length && A.decision === 'ALL' && !A.agent ? x.total : f.length, capped: x.total > x.items.length }; },
    audit: async () => { const p = V.auditPage(await once('/v1/audit?limit=500')); d.audit.dropped = p.entries.dropped; const all = p.entries.items.slice().reverse().filter((e) => !U.type || e.type === U.type);
      return { ...slice(all, U.want), total: U.type ? all.length : p.total, capped: p.total > p.entries.items.length }; },
    approvals: async () => { const r = await approvalsAll(); d.approvals.dropped = r.dropped; return { ...slice(r.items.filter((a) => a.effectiveStatus === 'PENDING'), LIST_CAP.approvals), counts: approvalCountsOf(r.items) }; },
    history: async () => { const r = await approvalsAll(); return slice(r.items, lists.history.want); },
    executions: async () => { const r = await execs(); d.executions.dropped = r.dropped; return { ...slice(r.items.filter((e) => typeof e.amount === 'number'), lists.executions.want), counts: executionCountsOf(r.items) }; },
    unknownExec: async () => slice((await execs()).items.filter((e) => e.state === 'UNKNOWN'), LIST_CAP.unknownExec),
    finance: async () => legacyFinance((await execs()).items),
    incidents: async () => { const r = V.anyList(await once('/v1/incidents'), V.monitorIncident, 'incidents'); d.incidents.dropped = r.dropped; const all = r.items.sort((a, b) => b.createdAt - a.createdAt);
      return { ...slice(all.filter((i) => !lists.incidents.severity || i.severity === lists.incidents.severity), lists.incidents.want), counts: incidentCountsOf(all) }; },
  };
}

const ORDER: Key[] = ['health', 'status', 'verify', 'stats', 'activity', 'audit', 'approvals', 'history', 'executions', 'unknownExec', 'finance', 'incidents', 'agents'];
async function refresh(): Promise<void> {
  if (!data || stopped) return; if (inFlight) return inFlight;
  data.refreshing = true; emit();
  inFlight = (async () => {
    const d = data!; d.lastAttempt = Date.now();
    try { await probe(d); } catch { stop(); onExpired(EXPIRED_MSG); return; }
    const L = loaders(d);
    const results = await Promise.all(ORDER.filter((k) => L[k]).map((k) => load(k, L[k]!)));
    if (results.includes('expired')) { stop(); onExpired(EXPIRED_MSG); return; }
    if (d.api === 'legacy') await loadLegacyAgents(d);
    else if (!L.agents) Object.assign(d.agents, { state: 'unavailable', message: 'not available' });
    if (!data) return;
    const failed = results.filter((r) => r === 'fail').length;
    const allDown = d.health.state === 'disconnected';          // the public health endpoint is unreachable: backend (or proxy) is down
    d.connection = allDown ? 'disconnected' : failed > 0 ? 'degraded' : 'connected';
    if (allDown) d.consecutiveFailures++; else { d.consecutiveFailures = 0; d.lastSuccess = Date.now(); }
  })();
  try { await inFlight; } finally { inFlight = null; if (data) { data.refreshing = false; emit(); schedule(); } }
}
/** Reloads one list (after "Load older" or a filter change) without waiting for the next poll. */
async function refreshOne(k: ListKey) {
  if (inFlight) await inFlight.catch(() => {});
  const d = data; if (!d || stopped) return;
  const f = loaders(d)[k]; if (!f) return;
  const r = await load(k, f);
  if (r === 'expired') { stop(); onExpired(EXPIRED_MSG); return; }
  emit();
}

/** Compatibility mode: there is no agent list; fetch details (GET /v1/agents/:id) for agents referenced by records, at most every 60s or when new ids appear. */
async function loadLegacyAgents(d: LiveData) {
  const r = await load('agents', async () => {
    const ids = referencedAgents(d.activity.data?.items ?? [], d.executions.data?.items ?? [], d.history.data?.items ?? []).slice(0, AGENT_DETAIL_LIMIT);
    const missing = ids.filter((id) => !agentCache.has(id));
    const due = Date.now() - agentFetchedAt > 60_000;
    const want = due ? ids : missing;
    const next = new Map(agentCache);
    for (let i = 0; i < want.length; i += 4) {
      const batch = await Promise.all(want.slice(i, i + 4).map(async (id) => {
        try { return V.agentInfo(await get(`/v1/agents/${encodeURIComponent(id)}`)); }
        catch (e) { if (e instanceof ApiError && (e.kind === 'unauthorized' || e.kind === 'forbidden' || e.kind === 'network' || e.kind === 'timeout')) throw e; return undefined; }
      }));
      batch.forEach((a) => { if (a) next.set(a.id, a); });
    }
    if (due) agentFetchedAt = Date.now();
    agentCache = next; const items = [...next.values()];
    return { ...listOf(items, items.length, false, items.length, Infinity), counts: agentCountsOf(items), byId: next, referencedOnly: true };
  });
  if (r === 'expired') { stop(); onExpired(EXPIRED_MSG); }
}
