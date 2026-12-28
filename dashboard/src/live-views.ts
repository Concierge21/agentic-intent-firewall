/**
 * LIVE screens (Batch 7.2, extended in Batch 7.3). Same layout, components and styles as the Batch 7.1A demo screens,
 * but every number comes from validated AIF backend records. Each card carries its own source label: LIVE / STALE /
 * UNAVAILABLE / ERROR / DISCONNECTED / LOADING. Nothing here writes to the backend (approve / reject stay disabled).
 * All dynamic text is escaped with esc().
 *
 * Batch 7.3: exact server-side aggregates; paginated lists with "N of TOTAL", page state and "Load older"; the full
 * agent registry; the engine's own spend counter; approvals by EFFECTIVE status (the engine's expiry rule); amounts
 * shown as recorded numbers (the engine records no currency); compatibility mode labelled when the backend is older.
 */
import { esc, icon, donut, lineChart, hbars } from './ui.ts';
import { fmtAgo, fmtClock, fmtInt, fmtTime } from './format.ts';
import * as M from './live-metrics.ts';
import type { LiveData, Section, ListData, ListKey } from './live.ts';
import { POLL_MS, STALE_AFTER_MS, lists, LIST_CAP, setFilter, loadMore } from './live.ts';
import type { DecisionEntry, MApproval } from './validate.ts';
import * as AF from './approval-flow.ts';

export const ui = { actQuery: '', audQuery: '', agQuery: '', expanded: new Set<string>() };

/** Amounts exactly as recorded (up to 6 decimals). No currency symbol: the engine records none. */
export const fmtAmount = (n: number) => n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 6 });
const CURRENCY_NOTE = 'Amounts are the numbers recorded by the engine; no currency is recorded.';

const isStale = (d: LiveData) => !d.lastSuccess || Date.now() - d.lastSuccess > STALE_AFTER_MS || d.connection === 'disconnected';
export function src(d: LiveData, s: Section<unknown>, what = 'section'): string {
  if (s.state === 'live' && !isStale(d)) return `<span class="src live" title="Retrieved from the AIF backend at ${esc(s.updatedAt ? fmtClock(s.updatedAt) : '?')}">LIVE</span>`;
  if ((s.state === 'live' || s.state === 'disconnected') && s.data !== undefined) return `<span class="src stale" title="Showing the last data received at ${esc(s.updatedAt ? fmtClock(s.updatedAt) : '?')}">STALE</span>`;
  if (s.state === 'disconnected') return `<span class="src disc" title="${esc(s.message ?? '')}">DISCONNECTED</span>`;
  if (s.state === 'unavailable') return `<span class="src unavail" title="${esc(s.message ?? '')}">UNAVAILABLE</span>`;
  if (s.state === 'error') return `<span class="src err" title="${esc(s.message ?? '')}">ERROR</span>`;
  return `<span class="src load">LOADING</span><span class="sr-only">${esc(what)}</span>`;
}
/** Freshness of one section: the time its data was received. */
const asOf = (s: Section<unknown>) => (s.updatedAt ? `<span class="asof muted" title="Time this section was last received from the backend">${esc(fmtClock(s.updatedAt))}</span>` : '');
const tag = (d: LiveData, s: Section<unknown>) => `<span class="tagwrap">${src(d, s)}${asOf(s)}</span>`;
/** Renders the section with its data, or an explicit state panel. Never substitutes demo data. */
function body<T>(s: Section<T>, render: (x: T) => string, what: string): string {
  if (s.data !== undefined) return render(s.data);
  if (s.state === 'loading') return `<div class="state" style="padding:18px"><div class="spinner"></div><p>Loading ${esc(what)}…</p></div>`;
  const ic = s.state === 'unavailable' ? 'lock' : s.state === 'disconnected' ? 'plug' : 'alert';
  const title = s.state === 'unavailable' ? `${what}: not available` : s.state === 'disconnected' ? `${what}: backend unreachable` : `${what}: could not be loaded`;
  return `<div class="state" style="padding:18px 10px" data-state="${s.state}">${icon(ic, s.state === 'error' ? 'i-bad' : 'i-warn')}<h4>${esc(title)}</h4><p>${esc(s.message ?? '')}</p></div>`;
}
const dropped = (s: Section<unknown>) => (s.dropped ? `<p class="muted" style="font-size:11px;margin:8px 0 0">${s.dropped} malformed record(s) were ignored.</p>` : '');
const card = (title: string, t: string, inner: string, cls = '', extra = '') => `<div class="card ${cls}" ${extra}><div class="card-head"><h3>${esc(title)}</h3>${t}</div>${inner}</div>`;
function statTile(k: string, v: string, ic: string, tone: string, sub = ''): string {
  return `<div class="card stat"><div class="top"><div><div class="k">${esc(k)}</div></div><div class="ic ${tone}">${icon(ic)}</div></div><div class="v">${esc(v)}</div>${sub ? `<div class="d muted">${sub}</div>` : ''}</div>`;
}
const decisionBadge = (d: string) => { const m: Record<string, [string, string]> = { ALLOW: ['b-allow', 'Allow'], BLOCK: ['b-block', 'Block'], REQUIRE_APPROVAL: ['b-appr', 'Approval'] }; const [c, t] = m[d] ?? ['b-unknown', d]; return `<span class="badge2 ${c}">${esc(t)}</span>`; };
const sev = (s: string) => s === 'none' ? '<span class="muted">—</span>' : `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const execPill = (s: string) => `<span class="pill ${s === 'SUCCEEDED' ? 'ok' : s === 'FAILED' ? 'bad' : s === 'UNKNOWN' ? 'warn' : 'info'}">${esc(s)}</span>`;
const apPill = (s: string) => `<span class="pill ${s === 'REJECTED' ? 'bad' : s === 'EXPIRED' || s === 'REVOKED' ? 'warn' : s === 'PENDING' ? 'info' : 'ok'}">${esc(s)}</span>`;
export const agentName = (d: LiveData, id: string) => d.agents.data?.byId.get(id)?.name ?? id;
const amountCell = (n: number | undefined) => (n === undefined ? '<span class="muted" title="No amount recorded for this record">not recorded</span>' : esc(fmtAmount(n)));

/** "Showing N of TOTAL" + page state, and the "Load older" control when more records exist. */
function listMeta(l: ListData<unknown>, noun: string, key?: ListKey, extra = ''): string {
  const more = l.hasMore && !l.capped && key ? `<button class="chip" data-more="${key}" type="button">Load older (${fmtInt(lists[key].step)} more)</button>` : '';
  const state = l.capped ? ` · <b>display limit of ${fmtInt(l.want)} reached</b>: narrow the filters to see older records` : l.hasMore ? ' · older records exist' : ' · all records shown';
  return `<div class="listmeta" data-count="${l.items.length}" data-total="${l.total}"><span class="muted">Showing <b>${fmtInt(l.items.length)}</b> of <b>${fmtInt(l.total)}</b> ${esc(noun)}${state}${extra}</span>${more}</div>`;
}

export function liveBanner(d: LiveData, scope: string): string {
  const stale = isStale(d);
  const compat = d.api === 'legacy' ? `<div class="banner partial" role="note" data-compat="1"><span class="dot"></span><span><b>COMPATIBILITY MODE</b>: this AIF backend has no <span class="mono">/v1/monitor</span> views (it predates Batch 7.3). Figures are computed from at most 5,000 decision records and the latest 500 audit entries; the engine spend counter is unavailable; agents appear only once a record references them.</span></div>` : '';
  if (d.connection === 'disconnected') return `<div class="banner stale" role="alert" data-banner="disconnected"><span class="dot"></span><span><b>DISCONNECTED</b>: the AIF backend cannot be reached. ${d.lastSuccess ? `Showing the last data received ${esc(fmtAgo(d.lastSuccess))} (${esc(fmtClock(d.lastSuccess))}); it may be out of date.` : 'No data has been received yet.'} Retrying automatically.</span></div>${compat}`;
  if (stale) return `<div class="banner stale" role="alert" data-banner="stale"><span class="dot"></span><span><b>STALE DATA</b>: the last successful update was ${d.lastSuccess ? esc(fmtAgo(d.lastSuccess)) : 'never'}. Some requests are failing; see the labels on each section.</span></div>${compat}`;
  if (d.connection === 'degraded') { const bad = [d.status, d.stats, d.activity, d.audit, d.verify, d.approvals, d.history, d.executions, d.unknownExec, d.finance, d.incidents, d.agents].filter((x) => x.state === 'error' || x.state === 'disconnected').length;
    return `<div class="banner partial" role="status" data-banner="partial"><span class="dot"></span><span><b>PARTIAL DATA</b>: connected to the AIF backend (organization <b>${esc(d.session.orgId)}</b>), but ${bad} data source(s) failed on the last refresh. Sections marked ERROR or DISCONNECTED show no figures; everything marked LIVE is current (${d.lastSuccess ? esc(fmtClock(d.lastSuccess)) : '—'}).</span></div>${compat}`; }
  return `<div class="banner live" role="note" data-banner="live"><span class="dot"></span><span><b>LIVE DATA</b>: ${esc(scope)} is read from the AIF backend (organization <b>${esc(d.session.orgId)}</b>, signed in as ${esc(d.session.userId)}). Refreshes every ${POLL_MS / 1000}s; last update ${d.lastSuccess ? esc(fmtClock(d.lastSuccess)) : '—'}.</span></div>${compat}`;
}
export function pageHead(label: string, desc: string, d: LiveData, withRange: boolean): string {
  const range = withRange ? `<div class="range" id="range">${(['24h', '7d', '30d'] as const).map((r) => `<button data-r="${r}" class="${r === d.range ? 'on' : ''}">${r}</button>`).join('')}</div>` : '';
  return `<div class="page-head"><div><h2>${esc(label)}</h2><p>${esc(desc)}</p></div><div class="ph-actions">${range}<button class="chip" id="refreshnow" ${d.refreshing ? 'disabled' : ''}>${icon('activity')} ${d.refreshing ? 'Refreshing…' : 'Refresh now'}</button></div></div>`;
}
/** How a decision figure was obtained: exact aggregate, or (compatibility mode) the records returned. */
function basisNote(d: LiveData): string {
  const s = d.stats.data; if (!s) return '';
  if (s.basis.kind === 'aggregate') return `<span class="muted" style="font-size:11px">exact count over every decision record in the range${s.headSeq != null ? ` (audit head #${s.headSeq})` : ''}</span>`;
  return s.basis.total > s.basis.counted ? `<span class="muted" style="font-size:11px">based on the latest ${fmtInt(s.basis.counted)} of ${fmtInt(s.basis.total)} (compatibility mode)</span>` : `<span class="muted" style="font-size:11px">all ${fmtInt(s.basis.counted)} records (compatibility mode)</span>`;
}

function decisionTable(d: LiveData, rows: DecisionEntry[], idPrefix: string): string {
  if (!rows.length) return `<div class="state" style="padding:18px"><h4>No decisions in this period</h4><p>The backend returned no decision records for the selected range and filters.</p></div>`;
  return `<div class="tablewrap"><table><thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Decision</th><th>Risk</th><th>Severity</th><th></th></tr></thead><tbody>${rows.map((x) => {
    const id = `${idPrefix}${x.seq}`; const open = ui.expanded.has(id);
    return `<tr data-exp="${id}" data-decision="${x.decision}" data-agent="${esc(x.agentId)}" class="${open ? 'open' : ''}"><td class="nowrap muted">${esc(fmtTime(x.ts))}</td><td>${esc(agentName(d, x.agentId))}</td><td><span class="mono">${esc(x.tool)}</span>${x.argsPreview ? `<span class="muted" style="font-size:11.5px"> · ${esc(x.argsPreview)}</span>` : ''}</td><td>${decisionBadge(x.decision)}</td><td class="muted">${esc(x.risk ?? '—')}</td><td>${sev(M.worstSeverity(x))}</td><td class="right muted">▾</td></tr>
    <tr class="detail" id="det-${id}" ${open ? '' : 'hidden'}><td colspan="7"><div class="inner">
      <div class="kv"><div class="k">Agent ID</div><div class="mono">${esc(x.agentId)}</div></div>
      <div class="kv"><div class="k">Session / opened by</div><div class="mono">${esc(x.sessionId ?? '—')} · ${esc(x.userId ?? '—')}</div></div>
      <div class="kv"><div class="k">Correlation ID / audit seq</div><div class="mono">${esc(x.correlationId)} · #${x.seq}</div></div>
      <div class="kv"><div class="k">Policy version / rules</div><div>${x.policyVersion ?? '—'} · ${x.matchedRules.length ? x.matchedRules.map((r) => `<span class="pill mut" style="margin:1px 3px 1px 0">${esc(r)}</span>`).join('') : 'no rule matched'}</div></div>
      <div class="kv"><div class="k">Risk</div><div>${esc(x.risk ?? '—')} (score ${x.riskScore ?? '—'})${x.riskFactors.length ? ': ' + esc(x.riskFactors.join('; ')) : ''}</div></div>
      <div class="kv"><div class="k">Provenance</div><div>${x.tainted ? '<span class="pill warn">tainted session</span> ' : '<span class="pill mut">untainted</span> '}${x.injectionSuspected ? '<span class="pill bad">injection signals</span>' : ''}</div></div>
      <div class="kv"><div class="k">Status</div><div>${esc(x.status ?? '—')}${x.approvalId ? ` · approval <span class="mono">${esc(x.approvalId)}</span>` : ''}</div></div>
      <div class="kv"><div class="k">Arguments (redacted by AIF)</div><div class="mono" style="font-size:11.5px">${esc(x.argsPreview || '—')}</div></div>
      ${x.findings.length ? `<div class="reason">${x.findings.map((f) => `<div><b>${esc(f.code)}</b> (${esc(f.severity)}): ${esc(f.detail)}</div>`).join('')}</div>` : ''}
      ${x.reasons.length ? `<div class="reason">${x.reasons.map((r) => esc(r)).join('<br>')}</div>` : ''}
    </div></td></tr>`; }).join('')}</tbody></table></div>`;
}

/* ---------------- Command Center ---------------- */
function commandView(d: LiveData): string {
  const s = d.stats.data; const rt = M.RANGE_TEXT[d.range];
  const tiles = s !== undefined
    ? `${statTile('Monitored actions', fmtInt(s.total), 'activity', 'i-cyan', esc(rt))}${statTile('Allowed', fmtInt(s.byDecision.ALLOW), 'check', 'i-ok', esc(rt))}${statTile('Blocked', fmtInt(s.byDecision.BLOCK), 'shield', 'i-bad', esc(rt))}${statTile('Approval required', fmtInt(s.byDecision.REQUIRE_APPROVAL), 'clock', 'i-appr', esc(rt))}`
    : `<div class="card span-4" style="grid-column:1/-1">${body(d.stats, () => '', 'Decision metrics')}</div>`;
  const st = d.status.data; const hl = d.health.data; const vf = d.verify.data;
  const sim = st?.adapters.filter((a) => a.mode !== 'live') ?? [];
  const row = (pill: string, nm: string, meta: string) => `<div class="status-row">${pill}<span class="nm">${esc(nm)}</span><span class="meta">${esc(meta)}</span></div>`;
  const P = (tone: string, t: string) => `<span class="pill ${tone}"><span class="dot"></span>${esc(t)}</span>`;
  const status = [
    hl ? row(P(hl.status === 'ok' ? 'ok' : 'bad', hl.status === 'ok' ? 'Healthy' : hl.status), 'AIF API', 'GET /v1/health') : row(P(d.health.state === 'disconnected' ? 'bad' : 'warn', d.health.state === 'disconnected' ? 'Unreachable' : 'Unknown'), 'AIF API', d.health.message ?? ''),
    st ? row(P(st.freshness.blocked ? 'bad' : 'info', st.freshness.blocked ? 'Failing closed' : 'Accepting requests'), 'Enforcement engine', `database freshness: ${st.freshness.status}${st.readOnly ? ' · read-only' : ''}`) : row(P('warn', d.status.state === 'unavailable' ? 'Not visible to your role' : 'Unknown'), 'Enforcement engine', d.status.message ?? ''),
    st ? row(P('info', st.backend), 'Database backend', st.backend === 'memory' ? 'in-memory: nothing survives a restart' : 'durable store reported by /v1/status') : row(P('warn', 'Unknown'), 'Database backend', d.status.message ?? ''),
    vf ? row(P(vf.ok ? 'ok' : 'bad', vf.ok ? 'Verified' : 'FAILED'), 'Audit chain', `${vf.checked ?? '?'} entries checked by /v1/audit/verify`) : row(P('warn', d.verify.state === 'unavailable' ? 'Not visible to your role' : 'Unknown'), 'Audit chain', d.verify.message ?? ''),
    st ? row(P(sim.length ? 'warn' : 'info', sim.length ? `${sim.length} not live` : `${st.adapters.length} live`), 'Integrations (adapters)', st.adapters.length ? st.adapters.map((a) => `${a.name}: ${a.mode}`).join(', ') : 'none registered: every tool is unavailable') : '',
  ].join('');
  const dist = s ? [{ label: 'Allowed', value: s.byDecision.ALLOW, color: 'var(--ok)' }, { label: 'Blocked', value: s.byDecision.BLOCK, color: 'var(--bad)' }, { label: 'Approval required', value: s.byDecision.REQUIRE_APPROVAL, color: 'var(--approve)' }] : [];
  const ac = d.approvals.data?.counts.byEffectiveStatus ?? {};
  const f = d.finance.data; const L = f?.ledger;
  const sc = f?.spendCounter;
  return `${pageHead('Command Center', 'Protection status and enforcement activity, read from the AIF backend.', d, true)}${liveBanner(d, 'The Command Center')}
  <div class="grid cols-4" style="margin-bottom:8px" data-section="decisions">${tiles}</div>
  <div style="margin:0 0 14px" data-basis>${basisNote(d)}</div>
  <div class="grid cols-3">
    ${card('Protection status', `${src(d, d.health)}`, `${status}<div class="status-row"><span class="nm muted">Last successful update</span><span class="meta">${d.lastSuccess ? esc(fmtTime(d.lastSuccess)) : 'never'}</span></div>
      <p class="muted" style="font-size:11px;margin:12px 0 0">Each row reflects what the backend reports. "Accepting requests" is not a claim that agents are safe; no endpoint can verify that.</p>`, 'accent', 'data-section="status"')}
    ${card('Decision distribution', tag(d, d.stats), body(d.stats, (x) => x.total ? `<div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div>${donut(dist, 150)}</div><div class="legend" style="flex-direction:column;gap:9px">${dist.map((p) => `<span><i style="background:${p.color}"></i>${p.label}: <b style="color:var(--ink-0);margin-left:3px">${fmtInt(p.value)}</b></span>`).join('')}${x.unrecognised ? `<span class="muted">Unrecognised: ${fmtInt(x.unrecognised)}</span>` : ''}</div></div>` : `<div class="state" style="padding:18px"><h4>No decisions yet</h4><p>No agent has submitted an action in the ${esc(rt)}.</p></div>`, 'Decisions'), '', 'data-section="distribution"')}
    ${card('Approval overview', tag(d, d.approvals), body(d.approvals, (a) => `<div class="grid cols-3" style="gap:10px;margin-bottom:8px">${[['PENDING', ac.PENDING ?? 0], ['APPROVED + CONSUMED', (ac.APPROVED ?? 0) + (ac.CONSUMED ?? 0)], ['REJECTED', ac.REJECTED ?? 0]].map(([k, v]) => `<div class="card" style="padding:12px;box-shadow:none"><div class="k" style="font-size:10px;color:var(--ink-2)">${k}</div><div class="v" style="font-size:22px">${fmtInt(v as number)}</div></div>`).join('')}</div>
      <p class="muted" style="font-size:11px;margin:0">Effective status (the engine's expiry rule); ${fmtInt(a.counts.total)} approval record(s) in total${a.counts.storedPendingButExpired ? `, ${fmtInt(a.counts.storedPendingButExpired)} past expiry counted as EXPIRED` : ''}.</p>
      <div class="tl" style="margin-top:14px">${(d.history.data?.items ?? a.items).slice(0, 3).map((x) => `<div class="tl-item ${x.effectiveStatus === 'REJECTED' ? 'bad' : x.effectiveStatus === 'PENDING' ? 'appr' : 'ok'}"><div class="t">${esc(fmtAgo(x.createdAt))}</div><div class="m"><span class="mono">${esc(x.tool)}</span> by ${esc(agentName(d, x.agentId))} · <span class="muted">${esc(x.effectiveStatus.toLowerCase())}</span></div></div>`).join('') || '<p class="muted">No approval records.</p>'}</div>${dropped(d.approvals)}`, 'Approvals'), '', 'data-section="approvals"')}
  </div>
  <div class="grid cols-3" style="margin-top:16px">
    ${card('Activity trends', `${tag(d, d.stats)}<span class="pill mut">${esc(rt)} · UTC ${s && s.bucketMs < 86_400_000 ? 'hours' : 'days'}</span>`, body(d.stats, (x) => `${lineChart(x.buckets.map((b) => M.bucketLabel(b.start, x.bucketMs)), [{ name: 'Monitored', color: 'var(--cyan)', points: x.buckets.map((b) => b.total) }, { name: 'Blocked', color: 'var(--bad)', points: x.buckets.map((b) => b.BLOCK) }, { name: 'Approvals', color: 'var(--approve)', points: x.buckets.map((b) => b.REQUIRE_APPROVAL) }])}
      <div class="legend"><span><i style="background:var(--cyan)"></i>Monitored</span><span><i style="background:var(--bad)"></i>Blocked</span><span><i style="background:var(--approve)"></i>Approval required</span></div>`, 'Activity'), 'span-2', 'data-section="trend"')}
    ${card('Financial protection', tag(d, d.finance), body(d.finance, () => `
      <div class="status-row"><span class="nm">Engine spend counter today (UTC)</span>${sc ? `<span class="meta strong">${esc(fmtAmount(sc.totalToday))}</span>` : `<span class="src unavail" title="Compatibility mode: no older endpoint exposes the engine counter">UNAVAILABLE</span>`}</div>
      <div class="status-row"><span class="nm">Completed (SUCCEEDED), retained ledger</span><span class="meta strong" style="color:var(--ok)">${esc(fmtAmount(L!.byState.SUCCEEDED.amount))} <span class="muted">(${fmtInt(L!.byState.SUCCEEDED.count)})</span></span></div>
      <div class="status-row"><span class="nm">Outstanding reservations</span><span class="meta strong">${esc(fmtAmount(L!.reserved.amount))} <span class="muted">(${fmtInt(L!.reserved.count)})</span></span></div>
      <div class="status-row"><span class="nm">UNKNOWN executions</span><span class="pill ${L!.byState.UNKNOWN.count ? 'warn' : 'mut'}">${L!.byState.UNKNOWN.count} · ${esc(fmtAmount(L!.byState.UNKNOWN.amount))}</span></div>
      <div class="status-row"><span class="nm">Not completed (FAILED / UNKNOWN), all tools</span><span class="meta strong">${fmtInt(L!.byState.FAILED.count + L!.byState.UNKNOWN.count)}</span></div>
      <div class="status-row"><span class="nm">Refused (BLOCK) requests, ${esc(rt)}</span><span class="meta strong">${s ? fmtInt(s.byDecision.BLOCK) : '—'}</span></div>
      <div class="status-row"><span class="nm">Blocked transaction amounts</span><span class="src unavail" title="The engine does not record which argument of a blocked request is its amount">UNAVAILABLE</span></div>
      <p class="muted" style="font-size:11px;margin:10px 0 0">${esc(CURRENCY_NOTE)}</p>`, 'Execution ledger'), '', 'data-section="finance"')}
  </div>
  <div class="card" style="margin-top:16px" data-section="recent"><div class="card-head"><h3>Recent decisions</h3><span>${tag(d, d.activity)} <a data-route="activity" role="button" class="pill info" style="cursor:pointer">Open activity</a></span></div>
    ${body(d.activity, (x) => decisionTable(d, x.items.slice(0, 7), 'cc-'), 'Recent decisions')}</div>`;
}

/* ---------------- Agent Activity ---------------- */
function activityView(d: LiveData): string {
  const A = lists.activity;
  const agents = d.agents.data ? [...d.agents.data.byId.values()].map((a) => a.id) : [...new Set((d.activity.data?.items ?? []).map((x) => x.agentId))];
  if (A.agent && !agents.includes(A.agent)) agents.push(A.agent);
  const s = d.stats.data;
  return `${pageHead('Agent Activity', 'Every action an agent submitted and the decision AIF recorded.', d, true)}${liveBanner(d, 'Agent Activity')}
  <div class="toolbar">
    <input type="search" id="actsearch" placeholder="Search the loaded rows: tool, agent, arguments, correlation id…" value="${esc(ui.actQuery)}" aria-label="Search loaded decisions">
    <select id="actagent" aria-label="Filter by agent"><option value="">All agents</option>${agents.map((a) => `<option value="${esc(a)}" ${A.agent === a ? 'selected' : ''}>${esc(agentName(d, a))}</option>`).join('')}</select>
    ${(['ALL', 'ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'] as const).map((f) => `<button class="chip ${A.decision === f ? 'on' : ''}" data-f="${f}">${{ ALL: 'All', ALLOW: 'Allowed', BLOCK: 'Blocked', REQUIRE_APPROVAL: 'Approval' }[f]}${s && !A.agent ? ` <span class="muted">${fmtInt(f === 'ALL' ? s.total : s.byDecision[f])}</span>` : ''}</button>`).join('')}
    <span class="spacer"></span>${tag(d, d.activity)}<span class="muted" id="actcount"></span>
  </div>
  <div class="card" style="padding:0" id="acttable" data-section="activity">${body(d.activity, (x) => decisionTable(d, x.items, 'ac-') + `<div style="padding:10px 16px">${listMeta(x, `decisions in the ${M.RANGE_TEXT[d.range]}${A.decision !== 'ALL' || A.agent ? ' matching the filters' : ''}`, 'activity', ui.actQuery ? ' · the search box filters the loaded rows only' : '')}</div>`, 'Decisions')}${dropped(d.activity)}</div>`;
}

/* ---------------- Threat Monitoring ---------------- */
function tallyList(rows: Array<{ code: string; count: number; worstSeverity: string; firstAt?: number; lastAt?: number }>, empty: string): string {
  if (!rows.length) return `<div class="state" style="padding:18px"><h4>${esc(empty)}</h4></div>`;
  return hbars(rows.slice(0, 10).map((t) => ({ label: t.code, value: t.count, color: t.worstSeverity === 'critical' || t.worstSeverity === 'high' ? 'var(--bad)' : t.worstSeverity === 'medium' ? 'var(--warn)' : 'var(--blue)' })))
    + `<div class="tablewrap" style="margin-top:10px"><table class="compact"><thead><tr><th>Code</th><th>Worst</th><th>First seen</th><th>Last seen</th></tr></thead><tbody>${rows.slice(0, 10).map((t) => `<tr><td class="mono">${esc(t.code)}</td><td>${sev(t.worstSeverity)}</td><td class="nowrap muted">${t.firstAt ? esc(fmtTime(t.firstAt)) : '—'}</td><td class="nowrap muted">${t.lastAt ? esc(fmtTime(t.lastAt)) : '—'}</td></tr>`).join('')}</tbody></table></div>`;
}
function threatsView(d: LiveData): string {
  const s = d.stats.data; const ic = d.incidents.data?.counts; const rt = M.RANGE_TEXT[d.range];
  const sevSel = `<select id="incsev" aria-label="Filter incidents by severity"><option value="">All severities</option>${['critical', 'high', 'medium', 'low', 'info'].map((x) => `<option value="${x}" ${lists.incidents.severity === x ? 'selected' : ''}>${x}${ic ? ` (${fmtInt(ic.bySeverity[x] ?? 0)})` : ''}</option>`).join('')}</select>`;
  return `${pageHead('Threat Monitoring', 'Incidents raised by AIF and the findings recorded on its decisions.', d, true)}${liveBanner(d, 'Threat Monitoring')}
  <div class="banner info"><span class="dot"></span><span>A <b>finding</b> is a signal the engine recorded while deciding (for example a DLP or SSRF match); an <b>anomaly</b> is a behaviour alert that never changes a decision; an <b>incident</b> is what AIF escalated. None is a confirmed attack. Detection is heuristic and pattern-based. MCP tool poisoning and DNS-rebinding detection are <b>not implemented</b>.</span></div>
  <div class="grid cols-4" style="margin-bottom:16px">
    ${statTile('Open incidents', ic ? fmtInt(ic.byStatus.OPEN ?? 0) : '—', 'alert', 'i-bad', d.incidents.state === 'unavailable' ? 'not visible to your role' : ic ? `all time · ${fmtInt(ic.total)} incident(s) in total` : 'all time')}
    ${statTile('Decisions with findings', s ? fmtInt(s.withFindings) : '—', 'shield', 'i-warn', esc(rt))}
    ${statTile('Injection signals', s ? fmtInt(s.injectionSuspected) : '—', 'flame', 'i-bad', 'decisions in a session with signals')}
    ${statTile('Tainted-session decisions', s ? fmtInt(s.tainted) : '—', 'eye', 'i-cyan', 'after untrusted content')}
  </div>
  <div class="grid cols-3">
    ${card('Incidents', `${tag(d, d.incidents)}${sevSel}`, body(d.incidents, (l) => `${ic ? `<div class="sevrow">${['critical', 'high', 'medium', 'low', 'info'].map((x) => `<span>${sev(x)} ${fmtInt(ic.bySeverity[x] ?? 0)}</span>`).join('')}${ic.bySeverity.unclassified ? `<span>${sev('unclassified')} ${fmtInt(ic.bySeverity.unclassified)}</span>` : ''}${ic.lastAt ? `<span class="muted">latest ${esc(fmtTime(ic.lastAt))}</span>` : ''}</div>` : ''}${l.items.length ? `<div class="tablewrap"><table><thead><tr><th>Raised</th><th>Category</th><th>Severity</th><th>Agent</th><th>Status</th></tr></thead><tbody>${l.items.map((i) => `<tr data-exp="in-${esc(i.id)}"><td class="nowrap muted" title="${esc(new Date(i.createdAt).toISOString())}">${esc(fmtTime(i.createdAt))}</td><td>${esc(i.category)}</td><td>${sev(i.severity)}</td><td>${esc(i.agentId ? agentName(d, i.agentId) : '—')}</td><td><span class="pill ${i.status === 'OPEN' ? 'warn' : 'ok'}">${esc(i.status)}</span></td></tr><tr class="detail" id="det-in-${esc(i.id)}" ${ui.expanded.has('in-' + i.id) ? '' : 'hidden'}><td colspan="5"><div class="inner"><div class="reason">${esc(i.summary)}</div><div class="kv"><div class="k">Incident / correlation</div><div class="mono">${esc(i.id)} · ${esc(i.correlationId ?? '—')}</div></div><div class="kv"><div class="k">Containment</div><div>${i.containment.length ? i.containment.map((c) => `<span class="pill mut" style="margin:1px 3px 1px 0">${esc(c)}</span>`).join('') : 'none'}</div></div><div class="kv"><div class="k">Raised at (UTC)</div><div class="mono">${esc(new Date(i.createdAt).toISOString())}</div></div></div></td></tr>`).join('')}</tbody></table></div>${listMeta(l, lists.incidents.severity ? `${lists.incidents.severity} incidents` : 'incidents', 'incidents')}${dropped(d.incidents)}` : `<div class="state" style="padding:18px">${icon('check', 'i-ok')}<h4>No incidents</h4><p>AIF has not raised any ${lists.incidents.severity ? esc(lists.incidents.severity) + ' ' : ''}incident for this organization.</p></div>`}`, 'Incidents'), 'span-2', 'data-section="incidents"')}
    <div>
      ${card('Findings by code', tag(d, d.stats), body(d.stats, (x) => tallyList(x.findings, 'No findings in this period') + `<p class="muted" style="font-size:11px;margin-top:12px">Finding codes on decisions in the ${esc(rt)}, as recorded by the engine (exact counts).</p>`, 'Findings'), '', 'data-section="findings"')}
      <div style="height:16px"></div>
      ${card('Anomalies (alert only)', tag(d, d.stats), body(d.stats, (x) => x.basis.kind === 'sample' ? `<p class="muted">Not available in compatibility mode.</p>` : tallyList(x.anomalies, 'No anomalies in this period') + `<p class="muted" style="font-size:11px;margin-top:12px">Behaviour-baseline alerts; they never changed a decision.</p>`, 'Anomalies'), '', 'data-section="anomalies"')}
    </div>
  </div>`;
}

/* ---------------- Approvals ---------------- */
function approvalsView(d: LiveData): string {
  if (AF.isOpen()) return approvalDetailView(d);
  const c = d.approvals.data?.counts; const by = c?.byEffectiveStatus ?? {};
  const pc = (a: MApproval) => `<div class="card" style="box-shadow:none"><div class="card-head"><div><h3 class="mono" style="font-size:14px">${esc(a.tool)}</h3><div class="ch-sub">${esc(agentName(d, a.agentId))} · requested ${esc(fmtAgo(a.createdAt))}${a.expiresAt ? ` · expires ${esc(fmtTime(a.expiresAt))}` : ''}</div></div>${a.risk ? sev(a.risk.toLowerCase()) : ''}</div>
    <div class="grid cols-2" style="gap:10px"><div class="kv"><div class="k muted" style="font-size:10px;text-transform:uppercase">Recorded amount</div><div style="font-weight:600">${amountCell(a.recordedExposure)}</div></div><div class="kv"><div class="k muted" style="font-size:10px;text-transform:uppercase">Approval ID</div><div class="mono">${esc(a.id)}</div></div></div>
    <p class="muted" style="font-size:11.5px;margin:10px 0 0">Arguments: <span class="mono">${esc(a.argsPreview || '—')}</span></p>
    ${a.reasons.length ? `<p class="muted" style="font-size:11.5px;margin:6px 0 0">${a.reasons.map((r) => esc(r)).join(' · ')}</p>` : ''}
    <p class="muted" style="font-size:11.5px;margin:6px 0 0">Session opened by <b>${esc(a.requestedBy)}</b>: that user cannot approve it (separation of duties).</p>
    <div style="display:flex;gap:8px;margin-top:12px"><button class="chip primary" type="button" data-review="${esc(a.id)}">Review details</button><span class="muted" style="font-size:11px;align-self:center">Decisions are made only in the detail view, after an explicit confirmation.</span></div></div>`;
  return `${pageHead('Approvals', 'Operations held for a human decision, read from the AIF approval store.', d, false)}${liveBanner(d, 'Approvals')}
  <div class="banner info"><span class="dot"></span><span>Open an approval with <b>Review details</b> to see the exact operation. An authorized administrator who did not open the agent's session can then approve or reject it after an explicit confirmation; the AIF backend enforces permissions, separation of duties, expiry and that only one decision is ever recorded. Statuses are <b>effective</b> statuses: an approval past its expiry is shown as EXPIRED, as the engine treats it (its stored record still says PENDING until the engine touches it).</span></div>
  ${c ? `<div class="grid cols-4" style="margin-bottom:16px">${statTile('Pending', fmtInt(by.PENDING ?? 0), 'clock', 'i-appr', 'can still be decided')}${statTile('Approved / consumed', fmtInt((by.APPROVED ?? 0) + (by.CONSUMED ?? 0)), 'check', 'i-ok')}${statTile('Rejected', fmtInt(by.REJECTED ?? 0), 'shield', 'i-bad')}${statTile('Expired / revoked', fmtInt((by.EXPIRED ?? 0) + (by.REVOKED ?? 0)), 'clock', 'i-warn', c.storedPendingButExpired ? `${fmtInt(c.storedPendingButExpired)} past expiry, stored as PENDING` : '')}</div>` : ''}
  <div class="card" data-section="approvals"><div class="card-head"><h3>Pending decisions</h3>${tag(d, d.approvals)}</div>${body(d.approvals, (l) => l.items.length ? `<div class="grid cols-2">${l.items.map(pc).join('')}</div>${listMeta(l, 'pending approvals')}` : `<div class="state" style="padding:18px">${icon('check', 'i-ok')}<h4>No pending approvals</h4><p>Nothing is waiting for a human decision.</p></div>`, 'Approvals')}</div>
  <div class="card" style="padding:0;margin-top:16px" data-section="approval-history"><div class="card-head" style="padding:16px 18px 0"><h3>All approvals</h3>${tag(d, d.history)}</div>${body(d.history, (l) => l.items.length ? `<div class="tablewrap"><table><thead><tr><th>Requested</th><th>Tool</th><th>Agent</th><th>Recorded amount</th><th>Status</th><th>Decided by</th><th></th></tr></thead><tbody>${l.items.map((a) => `<tr><td class="nowrap muted">${esc(fmtTime(a.createdAt))}</td><td class="mono">${esc(a.tool)}</td><td>${esc(agentName(d, a.agentId))}</td><td style="font-variant-numeric:tabular-nums">${amountCell(a.recordedExposure)}</td><td>${apPill(a.effectiveStatus)}${a.storedStatus !== a.effectiveStatus ? ` <span class="muted" style="font-size:11px" title="Status stored by the engine">(stored ${esc(a.storedStatus)})</span>` : ''}</td><td class="muted">${esc(a.decidedBy ?? '—')}${a.decidedAt ? ` · ${esc(fmtTime(a.decidedAt))}` : ''}</td><td class="right"><button class="chip" type="button" data-review="${esc(a.id)}">Details</button></td></tr>`).join('')}</tbody></table></div><div style="padding:10px 16px">${listMeta(l, 'approvals', 'history')}</div>${dropped(d.history)}` : `<p class="muted" style="padding:0 18px 16px">No approval records yet.</p>`, 'Approval history')}</div>`;
}

/* ---------------- Agents ---------------- */
function agentsView(d: LiveData): string {
  const st = (s: string) => (s === 'active' ? 'ok' : s === 'suspended' ? 'warn' : 'bad');
  const by = new Map((d.stats.data?.byAgent ?? []).map((a) => [a.agentId, a]));
  const sc = new Map((d.finance.data?.spendCounter?.perAgent ?? []).map((a) => [a.agentId, a.today]));
  const ledgerToday = M.ledgerSpendToday(d.executions.data?.items ?? [], Date.now());
  const g = d.agents.data; const cnt = g?.counts;
  const banner = !g ? '' : g.referencedOnly
    ? `<div class="banner info"><span class="dot"></span><span><b>Compatibility mode</b>: this backend has no agent-list endpoint. Agents appear here once they are referenced by a decision, execution or approval; a registered agent with no activity is not shown. Agent keys are never requested or displayed.</span></div>`
    : `<div class="banner info"><span class="dot"></span><span>The full <b>agent registry</b> of this organization (GET /v1/monitor/agents), including agents with no recent activity. Agent keys are never requested or displayed.</span></div>`;
  return `${pageHead('Agents', 'Registered agents with their status, grants, limits and activity.', d, true)}${liveBanner(d, 'Agents')}${banner}
  ${cnt ? `<div class="grid cols-4" style="margin-bottom:16px">${statTile(g!.referencedOnly ? 'Referenced agents' : 'Registered agents', fmtInt(cnt.registered), 'users', 'i-cyan')}${statTile('Active', fmtInt(cnt.byStatus.active ?? 0), 'check', 'i-ok')}${statTile('Suspended', fmtInt(cnt.byStatus.suspended ?? 0), 'pause', 'i-warn')}${statTile('Revoked', fmtInt(cnt.byStatus.revoked ?? 0), 'shield', 'i-bad')}</div>` : ''}
  <div class="toolbar"><input type="search" id="agsearch" placeholder="Search agents…" value="${esc(ui.agQuery)}" aria-label="Search agents"><span class="spacer"></span>${tag(d, d.agents)}<span class="muted">${g ? `${fmtInt(g.items.length)} agent(s)` : ''}</span></div>
  <div class="card" style="padding:0" id="agtable" data-section="agents">${body(d.agents, (m) => m.items.length ? `<div class="tablewrap"><table><thead><tr><th>Agent</th><th>Status</th><th>Environment</th><th>Grants</th><th>Decisions (${esc(d.range)})</th><th>Last decision</th><th>Spend counter today</th></tr></thead><tbody>${[...m.items].sort((a, b) => a.name.localeCompare(b.name) || (a.id < b.id ? -1 : 1)).map((a) => { const ac = by.get(a.id);
    return `<tr data-exp="ag-${esc(a.id)}"><td><b>${esc(a.name)}</b><br><span class="mono" style="font-size:10.5px">${esc(a.id)}</span></td><td><span class="pill ${st(a.status)}"><span class="dot"></span>${esc(a.status)}</span></td><td class="muted">${esc(a.environment ?? '—')}</td><td class="muted">${a.grants.length} tool(s)</td><td style="font-variant-numeric:tabular-nums">${d.stats.data ? fmtInt(ac?.total ?? 0) : '—'}</td><td class="nowrap muted">${ac?.lastAt ? esc(fmtAgo(ac.lastAt)) : d.stats.data ? 'none in range' : '—'}</td><td style="font-variant-numeric:tabular-nums">${sc.has(a.id) ? esc(fmtAmount(sc.get(a.id)!)) : '<span class="muted">—</span>'}${a.dailySpend !== undefined ? ` <span class="muted">/ ${esc(fmtAmount(a.dailySpend))}</span>` : ''}</td></tr>
    <tr class="detail" id="det-ag-${esc(a.id)}" ${ui.expanded.has('ag-' + a.id) ? '' : 'hidden'}><td colspan="7"><div class="inner">
      <div class="kv"><div class="k">Granted tools</div><div>${a.grants.map((x) => `<span class="pill mut" style="margin:2px 4px 2px 0">${esc(x.tool)}${x.maxAmount !== undefined ? ` ≤ ${esc(fmtAmount(x.maxAmount))}` : ''}</span>`).join('') || 'none'}</div></div>
      <div class="kv"><div class="k">Daily spend limit</div><div>${a.dailySpend !== undefined ? esc(fmtAmount(a.dailySpend)) : '<span class="pill warn">none set</span>'}</div></div>
      <div class="kv"><div class="k">Engine spend counter today (UTC)</div><div>${sc.has(a.id) ? esc(fmtAmount(sc.get(a.id)!)) : d.finance.data?.spendCounter ? '0.00' : `<span class="src unavail">UNAVAILABLE</span> <span class="muted">ledger amount today (non-FAILED): ${esc(fmtAmount(ledgerToday.get(a.id) ?? 0))}</span>`}</div></div>
      <div class="kv"><div class="k">Decisions in range</div><div>${ac ? `${fmtInt(ac.ALLOW)} allowed · ${fmtInt(ac.BLOCK)} blocked · ${fmtInt(ac.REQUIRE_APPROVAL)} approval` : 'none'}</div></div>
      <div class="kv"><div class="k">Key epoch / issued</div><div>${a.epoch ?? '—'} · ${a.keyIssuedAt ? esc(fmtTime(a.keyIssuedAt)) : '—'}</div></div></div></td></tr>`; }).join('')}</tbody></table></div><div style="padding:10px 16px">${listMeta(m, g!.referencedOnly ? 'referenced agents' : 'registered agents')}</div>` : `<div class="state" style="padding:18px"><h4>${g?.referencedOnly ? 'No agents referenced yet' : 'No agents registered'}</h4><p>${g?.referencedOnly ? 'No decision, execution or approval mentions an agent.' : 'This organization has no registered agent.'}</p></div>`, 'Agents')}</div>`;
}

/* ---------------- Financial Protection ---------------- */
function financeView(d: LiveData): string {
  const f = d.finance.data; const L = f?.ledger; const sc = f?.spendCounter; const s = d.stats.data;
  const limits = new Map([...(d.agents.data?.byId.values() ?? [])].map((a) => [a.id, a]));
  const ret = L?.retentionMs ? `Finished records (SUCCEEDED / FAILED) are kept by the engine for ${Math.round(L.retentionMs / 3_600_000)} h after they finish; PENDING, EXECUTING and UNKNOWN records are never pruned.` : 'Compatibility mode: figures from the /v1/executions list.';
  const ex = d.approvals.data?.counts.exposure;
  const exRow = (k: string) => { const x = ex?.[k]; return `<tr><td>${apPill(k)}</td><td style="font-variant-numeric:tabular-nums">${fmtInt(x?.withAmount ?? 0)}</td><td style="font-variant-numeric:tabular-nums">${esc(fmtAmount(x?.amount ?? 0))}</td><td class="muted">${fmtInt(x?.withoutAmount ?? 0)}</td></tr>`; };
  const days = sc?.perAgent[0]?.days ?? [];
  const dayTotals = days.map((_, i) => M.microSum(sc!.perAgent.map((a) => a.days[i]?.counted ?? 0)));
  return `${pageHead('Financial Protection', 'Recorded execution amounts, reservations, outcomes and refused requests.', d, true)}${liveBanner(d, 'Financial Protection')}
  ${L ? `<div class="grid cols-4" style="margin-bottom:16px">${statTile('Engine spend counter today', sc ? fmtAmount(sc.totalToday) : 'UNAVAILABLE', 'dollar', 'i-cyan', sc ? 'counted against daily limits (UTC)' : 'compatibility mode')}${statTile('Completed (retained)', fmtAmount(L.byState.SUCCEEDED.amount), 'check', 'i-ok', `${fmtInt(L.byState.SUCCEEDED.withAmount)} SUCCEEDED with an amount`)}${statTile('Reserved', fmtAmount(L.reserved.amount), 'lock', 'i-warn', `${fmtInt(L.reserved.count)} pending / executing / unknown`)}${statTile('UNKNOWN', fmtInt(L.byState.UNKNOWN.count), 'alert', 'i-bad', esc(fmtAmount(L.byState.UNKNOWN.amount)))}</div>` : ''}
  <div class="grid cols-2">
    ${card('Engine spend counter vs daily limit (today, UTC)', tag(d, d.finance), body(d.finance, () => sc ? (sc.perAgent.length ? hbars(sc.perAgent.map((a) => ({ label: agentName(d, a.agentId), value: a.today, max: limits.get(a.agentId)?.dailySpend ?? Math.max(1, ...sc.perAgent.map((x) => x.today)), color: 'var(--grad)' as any }))) : '<p class="muted">No agents registered.</p>') + `<p class="muted" style="font-size:11px;margin-top:12px">The engine's own counter: reservations of authorized executions minus releases (failed or expired), plus late-success recounts. It is what the daily limit is checked against, not completed spend. Bars are scaled to each agent's limit where one is set.</p>` : `<div class="state" style="padding:12px"><span class="src unavail">UNAVAILABLE</span><p>Compatibility mode: no older endpoint exposes the engine's spend counter.</p></div>`, 'Spend counter'), '', 'data-section="limits"')}
    ${card('UNKNOWN executions', tag(d, d.unknownExec), body(d.unknownExec, (l) => l.items.length ? `<div class="state" style="padding:12px 10px">${icon('alert', 'i-warn')}<h4>${fmtInt(l.total)} execution(s) need reconciliation</h4><p>A timeout is not proof of cancellation. These keep their reservation and block identical retries until an administrator resolves them (resolution is not available in this dashboard).</p></div>` + l.items.slice(0, 10).map((e) => `<div class="status-row"><span class="nm mono" style="font-size:11.5px">${esc(e.id)}</span><span class="meta">${esc(agentName(d, e.agentId))} · ${amountCell(e.amount)} · ${esc(fmtAgo(e.authorizedAt))}</span></div>`).join('') + (l.total > 10 ? `<p class="muted" style="font-size:11px">${fmtInt(l.total - 10)} more in the ledger.</p>` : '') : `<div class="state" style="padding:18px">${icon('check', 'i-ok')}<h4>No UNKNOWN executions</h4><p>Every execution in the ledger has a definite outcome or is still in progress.</p></div>`, 'Executions'), '', 'data-section="unknown"')}
  </div>
  <div class="grid cols-2" style="margin-top:16px">
    ${card('Ledger by state (retained records)', tag(d, d.finance), body(d.finance, (x) => `<div class="tablewrap"><table class="compact"><thead><tr><th>State</th><th>Records</th><th>With amount</th><th>Amount</th><th>No amount</th></tr></thead><tbody>${(['PENDING', 'EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN'] as const).map((k) => `<tr><td>${execPill(k)}</td><td>${fmtInt(x.ledger.byState[k].count)}</td><td>${fmtInt(x.ledger.byState[k].withAmount)}</td><td style="font-variant-numeric:tabular-nums">${esc(fmtAmount(x.ledger.byState[k].amount))}</td><td class="muted">${fmtInt(x.ledger.byState[k].withoutAmount)}</td></tr>`).join('')}</tbody></table></div><p class="muted" style="font-size:11px;margin-top:10px">${esc(ret)} Reserved = PENDING + EXECUTING + UNKNOWN.</p>`, 'Ledger'), '', 'data-section="ledger-states"')}
    ${card('Refused and held requests', `${tag(d, d.stats)}`, `<div class="status-row"><span class="nm">Blocked (BLOCK) requests, ${esc(M.RANGE_TEXT[d.range])}</span><span class="meta strong">${s ? fmtInt(s.byDecision.BLOCK) : d.stats.state === 'unavailable' ? 'not visible to your role' : '—'}</span></div>
      <div class="status-row"><span class="nm">Blocked transaction amounts</span><span class="src unavail" title="The engine does not record which argument of a blocked request is its amount, and tool definitions can change over time">UNAVAILABLE</span></div>
      <p class="muted" style="font-size:11px;margin:10px 0 8px">Held for approval and not approved: amounts are the financial exposure the engine recorded when it held the request (only where it recorded one).</p>
      ${d.approvals.data ? `<div class="tablewrap"><table class="compact"><thead><tr><th>Status</th><th>With amount</th><th>Amount</th><th>No amount</th></tr></thead><tbody>${['REJECTED', 'EXPIRED', 'REVOKED', 'PENDING'].map(exRow).join('')}</tbody></table></div>` : `<div class="status-row"><span class="nm">Approval amounts</span>${src(d, d.approvals)}</div>`}
      <p class="muted" style="font-size:11px;margin:10px 0 0">No prevented losses or savings are calculated.</p>`, '', 'data-section="refused"')}
  </div>
  ${sc && days.length ? `<div class="card" style="margin-top:16px" data-section="spend-days"><div class="card-head"><h3>Engine spend counter by day (UTC)</h3>${tag(d, d.finance)}</div>${lineChart(days.map((x) => M.bucketLabel(x.start, 86_400_000)), [{ name: 'Counted', color: 'var(--cyan)', points: dayTotals }])}<p class="muted" style="font-size:11px">Sum over all agents of the engine's per-day counter. Days are UTC.</p></div>` : ''}
  <div class="card" style="padding:0;margin-top:16px" data-section="exec-table"><div class="card-head" style="padding:16px 18px 0"><h3>Financial executions</h3>${tag(d, d.executions)}</div>${body(d.executions, (l) => l.items.length ? `<div class="tablewrap"><table><thead><tr><th>Authorized</th><th>Agent</th><th>Tool</th><th>Amount</th><th>State</th><th>Finished</th></tr></thead><tbody>${l.items.map((e) => `<tr><td class="nowrap muted">${esc(fmtTime(e.authorizedAt))}</td><td>${esc(agentName(d, e.agentId))}</td><td class="mono">${esc(e.tool)}</td><td style="font-variant-numeric:tabular-nums">${amountCell(e.amount)}</td><td>${execPill(e.state)}</td><td class="nowrap muted">${e.finishedAt ? esc(fmtTime(e.finishedAt)) : '—'}</td></tr>`).join('')}</tbody></table></div><div style="padding:10px 16px">${listMeta(l, 'executions with an amount in the ledger', 'executions')}</div>${dropped(d.executions)}` : `<p class="muted" style="padding:0 18px 16px">No execution with an amount is in the ledger.</p>`, 'Executions')}
    <p class="muted" style="font-size:11px;padding:0 18px 14px">${esc(CURRENCY_NOTE)} Amounts of <b>refused</b> requests are <span class="src unavail">UNAVAILABLE</span> unless the engine recorded them on an approval (above).</p></div>`;
}

/* ---------------- Audit Center ---------------- */
/** Every audit entry type the engine writes (from the source of src/: audit.append / adminAudit / recordAuthEvent), so the server-side filter can select any of them. */
const KNOWN_TYPES = ['admin.agent.key_rotated', 'admin.agent.registered', 'admin.agent.reinstated', 'admin.agent.revoked', 'admin.agent.suspended', 'admin.bootstrap', 'admin.denied', 'admin.execution.resolved', 'admin.killswitch', 'admin.policy.published', 'admin.restore.lockdown', 'admin.tool.registered', 'admin.user.created', 'admin.user.disabled', 'admin.user.password_reset', 'admin.user.second_factor_reset', 'anomaly.detected', 'approval.decided', 'approval.requested', 'approval.revoked', 'auth.failed', 'auth.login.failed', 'auth.login.succeeded', 'auth.login.throttled', 'auth.logout', 'auth.password.change_failed', 'auth.password.changed', 'auth.second_factor.enabled', 'auth.second_factor.removed', 'auth.second_factor.setup_failed', 'auth.second_factor.started', 'auth.token.issued', 'auth.token.revoked', 'decision', 'exec.rejected', 'execution', 'execution.expired', 'execution.late_result', 'execution.late_result_conflict', 'execution.recovered', 'fail_closed', 'incident.raised', 'notification.accepted', 'notification.recovery_failed', 'notification.refused', 'notification.settled', 'own_connection.refused', 'provenance.ingest', 'session.opened', 'session.resume_refused', 'session.resumed'];
function auditView(d: LiveData): string {
  const types = [...new Set([...KNOWN_TYPES, ...(d.audit.data?.items ?? []).map((e) => e.type), lists.audit.type].filter(Boolean))].sort();
  const vf = d.verify.data;
  const vpill = vf ? `<span class="pill ${vf.ok ? 'ok' : 'bad'}" data-verify="${vf.ok}"><span class="dot"></span>${vf.ok ? `Chain verified (${vf.checked ?? '?'} entries)` : 'Chain verification FAILED'}</span>` : `${src(d, d.verify)}<span class="muted">chain verification ${esc(d.verify.message ?? '')}</span>`;
  return `${pageHead('Audit Center', 'The signed, hash-chained audit log of this organization.', d, false)}${liveBanner(d, 'The Audit Center')}
  <div class="toolbar"><input type="search" id="audsearch" placeholder="Search the loaded rows: actor, type, correlation id…" value="${esc(ui.audQuery)}" aria-label="Search loaded audit entries">
    <select id="audtype" aria-label="Filter by type (server-side)"><option value="">All types</option>${types.map((t) => `<option value="${esc(t)}" ${lists.audit.type === t ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select>
    <span class="spacer"></span>${tag(d, d.audit)}${vpill}</div>
  <div class="card" style="padding:0" id="audtable" data-section="audit">${body(d.audit, (a) => a.items.length ? `<div class="tablewrap"><table><thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Type</th><th>Decision</th><th>Correlation</th><th>Hash</th></tr></thead><tbody>${a.items.map((e) => `<tr data-type="${esc(e.type)}"><td class="mono">#${e.seq}</td><td class="nowrap muted">${esc(fmtTime(e.ts))}</td><td>${esc(e.actor.startsWith('agt_') ? agentName(d, e.actor) : e.actor)}</td><td class="mono">${esc(e.type)}</td><td>${e.decision ? decisionBadge(e.decision) : '—'}</td><td class="mono">${esc(e.correlationId)}</td><td class="mono muted">${esc(e.hash)}…</td></tr>`).join('')}</tbody></table></div>
    <div style="padding:10px 16px">${listMeta(a, lists.audit.type ? `entries of type ${lists.audit.type}` : 'entries', 'audit', `${a.headSeq != null ? ` · chain head #${a.headSeq}` : ''}${ui.audQuery ? ' · the search box filters the loaded rows only' : ''}`)}<p class="muted" style="font-size:11px;margin:6px 0 0">Newest first by sequence number. Chain verification covers the whole log (GET /v1/audit/verify); per-entry verification is not exposed.</p></div>${dropped(d.audit)}` : `<div class="state" style="padding:18px"><h4>No audit entries${lists.audit.type ? ` of type ${esc(lists.audit.type)}` : ''}</h4></div>`, 'Audit log')}</div>`;
}

function settingsView(d: LiveData): string {
  return `${pageHead('Settings', 'Organization, policy and account configuration.', d, false)}
  <div class="card unavail"><div class="state">${icon('settings', 'i-blue')}<h4>Settings: planned</h4><p>Policy editing, agent management and account settings are <b>not part of this batch</b> (read-only integration). Signed in as <b>${esc(d.session.userId)}</b> (${esc(d.session.role)}) in <b>${esc(d.session.orgId)}</b>.</p><span class="pill mut">Planned for a later batch</span></div></div>`;
}

export function liveView(route: string, d: LiveData): string {
  switch (route) {
    case 'command': return commandView(d); case 'activity': return activityView(d); case 'threats': return threatsView(d);
    case 'approvals': return approvalsView(d); case 'agents': return agentsView(d); case 'finance': return financeView(d);
    case 'audit': return auditView(d); case 'settings': return settingsView(d); default: return '';
  }
}

/** Filters: decision / agent / type / severity are applied by the SERVER (complete totals); the search boxes filter the loaded rows. */
export function wireLiveFilters(route: string) {
  const bindDetail = (tr: HTMLElement, ok: boolean) => { const det = document.getElementById('det-' + tr.dataset.exp); if (det && !ok) det.setAttribute('hidden', ''); };
  document.querySelectorAll<HTMLButtonElement>('[data-more]').forEach((b) => b.addEventListener('click', () => { b.disabled = true; b.textContent = 'Loading…'; void loadMore(b.dataset.more as ListKey); }));
  if (route === 'activity') {
    const s = document.querySelector<HTMLInputElement>('#actsearch'); const ag = document.querySelector<HTMLSelectElement>('#actagent');
    const A = lists.activity;
    // the same filter applied to the rows already loaded, instantly; the server request then makes the list complete
    const apply = () => { let n = 0; document.querySelectorAll<HTMLElement>('#acttable tr[data-exp]').forEach((tr) => {
      const ok = (A.decision === 'ALL' || tr.dataset.decision === A.decision) && (!A.agent || tr.dataset.agent === A.agent) && (!ui.actQuery || (tr.textContent ?? '').toLowerCase().includes(ui.actQuery.toLowerCase()) || (document.getElementById('det-' + tr.dataset.exp)?.textContent ?? '').toLowerCase().includes(ui.actQuery.toLowerCase()));
      tr.toggleAttribute('hidden', !ok); bindDetail(tr, ok); if (ok) n++; });
      const c = document.getElementById('actcount'); if (c) c.textContent = `${n} shown`; };
    s?.addEventListener('input', () => { ui.actQuery = s.value; apply(); });
    ag?.addEventListener('change', () => { A.agent = ag.value; apply(); void setFilter('activity', { agent: ag.value }); });
    document.querySelectorAll<HTMLElement>('.toolbar .chip[data-f]').forEach((c) => c.addEventListener('click', () => { A.decision = c.dataset.f!; document.querySelectorAll('.toolbar .chip[data-f]').forEach((x) => x.classList.toggle('on', x === c)); apply(); void setFilter('activity', { decision: c.dataset.f! }); }));
    apply();
  }
  if (route === 'audit') {
    const s = document.querySelector<HTMLInputElement>('#audsearch'); const t = document.querySelector<HTMLSelectElement>('#audtype');
    const apply = () => document.querySelectorAll<HTMLElement>('#audtable tbody tr').forEach((tr) => tr.toggleAttribute('hidden', !((!lists.audit.type || tr.dataset.type === lists.audit.type) && (!ui.audQuery || (tr.textContent ?? '').toLowerCase().includes(ui.audQuery.toLowerCase())))));
    s?.addEventListener('input', () => { ui.audQuery = s.value; apply(); });
    t?.addEventListener('change', () => { lists.audit.type = t.value; apply(); void setFilter('audit', { type: t.value }); }); apply();
  }
  if (route === 'threats') {
    const sv = document.querySelector<HTMLSelectElement>('#incsev');
    sv?.addEventListener('change', () => { void setFilter('incidents', { severity: sv.value }); });
  }
  if (route === 'agents') {
    const s = document.querySelector<HTMLInputElement>('#agsearch');
    const apply = () => document.querySelectorAll<HTMLElement>('#agtable tr[data-exp]').forEach((tr) => { const ok = !ui.agQuery || (tr.textContent ?? '').toLowerCase().includes(ui.agQuery.toLowerCase()); tr.toggleAttribute('hidden', !ok); bindDetail(tr, ok); });
    s?.addEventListener('input', () => { ui.agQuery = s.value; apply(); }); apply();
  }
}
export { LIST_CAP };

/* ---------------- sign-in ---------------- */
export function loginView(opts: { message?: string; error?: string; backend?: 'reachable' | 'unreachable' | 'checking' }): string {
  const b = opts.backend ?? 'checking';
  return `<div class="login-wrap"><div class="login card">
    <div class="brand" style="padding:0 0 18px"><div class="mark">${icon('shield')}</div><div><h1>AIF</h1><div class="sub">Command Center</div></div></div>
    <h2 style="margin:0 0 4px;font-size:20px">Sign in to the AIF backend</h2>
    <p class="muted" style="margin:0 0 16px;font-size:12.5px">Uses the existing AIF administrator login. Your password is sent once to the AIF API and never stored; the session token is kept in this tab's memory only (reloading signs you out of the dashboard).</p>
    <div class="status-row" style="margin-bottom:14px"><span class="nm">AIF backend</span><span class="pill ${b === 'reachable' ? 'ok' : b === 'unreachable' ? 'bad' : 'mut'}" id="loginbackend"><span class="dot"></span>${b === 'reachable' ? 'Reachable (health ok)' : b === 'unreachable' ? 'Unreachable' : 'Checking…'}</span></div>
    ${opts.message ? `<div class="banner stale" role="alert"><span class="dot"></span><span>${esc(opts.message)}</span></div>` : ''}
    ${opts.error ? `<div class="banner err" role="alert" id="loginerror"><span class="dot"></span><span>${esc(opts.error)}</span></div>` : ''}
    <form id="loginform" autocomplete="on" novalidate>
      <label class="fld"><span>Organization</span><input name="orgId" id="orgId" required maxlength="64" autocomplete="organization" spellcheck="false"></label>
      <label class="fld"><span>User</span><input name="userId" id="userId" required maxlength="64" autocomplete="username" spellcheck="false"></label>
      <label class="fld"><span>Password</span><input name="password" id="password" type="password" required maxlength="256" autocomplete="current-password"></label>
      <label class="fld"><span>Code (only if you use a second factor)</span><input name="code" id="code" inputmode="numeric" maxlength="40" autocomplete="one-time-code" spellcheck="false"></label>
      <button class="btn-primary" type="submit" id="loginbtn">Sign in</button>
    </form>
    <div class="login-alt"><span class="muted">No backend? </span><button class="linkbtn" id="demobtn" type="button">Explore with DEMO DATA instead</button></div>
  </div></div>`;
}

/* ---------------- Batch 7.4: approval detail, explicit confirmation, backend result ---------------- */
const kv = (k: string, v: string) => `<div class="kv"><div class="k">${esc(k)}</div><div>${v}</div></div>`;
const until = (t: number) => { const s = Math.round((t - Date.now()) / 1000); return s <= 0 ? 'expired' : s < 120 ? `in ${s} s` : `in ${Math.round(s / 60)} min`; };
function outcomePanel(o: AF.Outcome): string {
  const tone = o.kind === 'recorded' ? 'ok' : o.kind === 'unknown' ? 'bad' : 'warn';
  return `<div class="decision-result ${tone}" role="status" aria-live="assertive" data-outcome="${o.kind}"${o.status !== undefined ? ` data-http="${o.status}"` : ''}><b>${esc(o.title)}</b><div>${esc(o.detail)}</div>${o.code ? `<div class="muted mono" style="font-size:11px">code ${esc(o.code)}${o.status !== undefined ? ` · HTTP ${o.status}` : ''}</div>` : ''}<div class="muted" style="font-size:11px">${esc(fmtClock(o.at))}</div></div>`;
}
function approvalDetailView(d: LiveData): string {
  const st = AF.state; const r = st.record;
  const head = `<div class="page-head"><div><h2>Approval detail</h2><p>The exact operation held for a human decision, read from the AIF approval store.</p></div><div class="ph-actions"><button class="chip" type="button" id="afback" ${st.inFlight ? 'disabled' : ''}>← Back to approvals</button></div></div>`;
  if (!r) return `${head}${liveBanner(d, 'Approvals')}<div class="card" data-section="approval-detail">${st.loading ? `<div class="state" style="padding:18px"><div class="spinner"></div><p>Loading the approval…</p></div>` : `<div class="state" style="padding:18px" data-state="error">${icon('alert', 'i-bad')}<h4>Approval: could not be loaded</h4><p>${esc(st.recordError ?? '')}</p></div>`}${st.outcome ? outcomePanel(st.outcome) : ''}</div>`;
  const ag = d.agents.data?.byId.get(r.agentId);
  const blocked = AF.blockedReason(r);
  const amount = r.recordedExposure !== undefined ? `<b>${esc(fmtAmount(r.recordedExposure))}</b> <span class="muted">(financial exposure recorded by the engine from the request; no currency is recorded)</span>` : '<span class="muted">not recorded</span>';
  const audit = st.audit;
  const auditHtml = !audit ? '<p class="muted">Loading…</p>' : 'unavailable' in audit ? `<p><span class="src unavail">UNAVAILABLE</span> <span class="muted">${esc(audit.unavailable)}</span></p>` : 'error' in audit ? `<p><span class="src err">ERROR</span> <span class="muted">${esc(audit.error)}</span></p>`
    : audit.items.length ? `<div class="tablewrap"><table class="compact"><thead><tr><th>Seq</th><th>Time</th><th>Type</th><th>By / actor</th><th>Detail</th><th>Correlation</th></tr></thead><tbody>${audit.items.map((e) => `<tr><td class="mono">#${e.seq}</td><td class="nowrap muted">${esc(fmtTime(e.ts))}</td><td class="mono">${esc(e.type)}</td><td>${esc(e.actor)}</td><td>${e.decision ? esc(e.decision) : ''}${e.code ? ` <span class="pill warn">${esc(e.code)}</span>` : ''}</td><td class="mono">${esc(e.correlationId)}</td></tr>`).join('')}</tbody></table></div><p class="muted" style="font-size:11px">${fmtInt(audit.total)} audit entr${audit.total === 1 ? 'y names' : 'ies name'} this approval (signed, hash-chained log).</p>` : '<p class="muted">No audit entry names this approval yet.</p>';
  const c = st.confirm;
  const actions = st.inFlight && !c ? '' : c ? confirmPanel(d, r, c) : blocked
    ? `<div class="banner info" data-blocked="1"><span class="dot"></span><span><b>No decision possible here:</b> ${esc(blocked)}.</span></div>`
    : `<div class="decide-actions"><button class="btn-approve" type="button" data-decide="APPROVED">Approve…</button><button class="btn-reject" type="button" data-decide="REJECTED">Reject…</button><span class="muted" style="font-size:11.5px">Each opens a confirmation step; nothing is sent until you confirm.</span></div>`;
  return `${head}${liveBanner(d, 'Approvals')}
  <div class="card" data-section="approval-detail" data-approval="${esc(r.id)}">
    <div class="card-head"><div><h3 class="mono" style="font-size:15px">${esc(r.tool)}</h3><div class="ch-sub">${esc(ag?.name ?? r.agentId)} · requested ${esc(fmtTime(r.createdAt))}</div></div><span>${apPill(r.effectiveStatus)}${r.storedStatus !== r.effectiveStatus ? ` <span class="muted" style="font-size:11px">(stored ${esc(r.storedStatus)})</span>` : ''} <span class="asof muted" title="Time this record was read from the backend">read ${esc(st.recordAt ? fmtClock(st.recordAt) : '—')}</span></span></div>
    ${st.outcome ? outcomePanel(st.outcome) + `<p class="muted" style="font-size:11.5px;margin:6px 0 12px" data-current-status="${esc(r.effectiveStatus)}">Status the backend reports now: <b>${esc(r.effectiveStatus)}</b>${r.decidedBy ? ` · decided by <b>${esc(r.decidedBy)}</b>${r.decidedAt ? ` at ${esc(fmtTime(r.decidedAt))}` : ''}` : ''}.</p>` : ''}
    <div class="grid cols-2" style="gap:6px 18px">
      ${kv('Requested action (tool)', `<span class="mono">${esc(r.tool)}</span>`)}
      ${kv('Agent', `${ag ? `<b>${esc(ag.name)}</b> · ` : ''}<span class="mono">${esc(r.agentId)}</span>${ag ? '' : ' <span class="muted">(name not visible to your role)</span>'}`)}
      ${kv('Target system', r.connectedSystems.length ? r.connectedSystems.map((x) => `<span class="pill mut">${esc(x)}</span>`).join(' ') + ' <span class="muted">(tool catalog)</span>' : '<span class="muted">not recorded</span>')}
      ${kv('Amount', amount)}
      ${kv('Requested by (opened the session)', `${esc(r.requestedBy)} · <span class="mono">${esc(r.sessionId ?? '—')}</span>`)}
      ${kv('Expires', `${esc(fmtTime(r.expiresAt))} <span class="muted">(${esc(until(r.expiresAt))})</span>`)}
      ${kv('Risk', r.risk ? sev(r.risk.toLowerCase()) : '<span class="muted">not supplied</span>')}
      ${kv('Policy version', r.policyVersion !== undefined ? String(r.policyVersion) : '—')}
      ${kv('Impact', [r.affectedCount !== undefined ? `affects ${fmtInt(r.affectedCount)}` : '', r.reversible !== undefined ? (r.reversible ? 'reversible' : '<b>not reversible</b>') : '', r.dataSensitivity ? `sensitivity: ${esc(r.dataSensitivity)}` : ''].filter(Boolean).join(' · ') || '<span class="muted">nothing further recorded</span>')}
      ${kv('Not established by AIF', r.missing.length ? r.missing.map((m) => `<span class="pill warn">${esc(m)}</span>`).join(' ') : '<span class="muted">none</span>')}
      ${kv('Approval ID', `<span class="mono">${esc(r.id)}</span>`)}
      ${kv('Binding (SHA-256 of the bound operation)', `<span class="mono" style="word-break:break-all;font-size:11px">${esc(r.bindingHash)}</span>`)}
    </div>
    ${r.reasons.length ? `<div class="reason" style="margin-top:12px"><b>Why AIF held it:</b><br>${r.reasons.map((x) => esc(x)).join('<br>')}</div>` : ''}
    ${r.notes.length ? `<p class="muted" style="font-size:11.5px">${r.notes.map((x) => esc(x)).join(' · ')}</p>` : ''}
    <div class="kv" style="margin-top:12px"><div class="k">Arguments (as recorded and redacted by AIF)</div><pre class="argsjson mono">${esc(r.argsJson)}${r.argsTruncated ? '\n… (truncated for display)' : ''}</pre></div>
    ${r.decidedBy ? `<div class="kv"><div class="k">Decision</div><div>${apPill(r.storedStatus)} by <b>${esc(r.decidedBy)}</b>${r.decidedAt ? ` at ${esc(fmtTime(r.decidedAt))}` : ''}${r.reason ? `: “${esc(r.reason)}”` : ''}</div></div>` : ''}
    <div style="margin-top:14px" id="afactions">${actions}</div>
  </div>
  <div class="card" style="margin-top:16px" data-section="approval-audit"><div class="card-head"><h3>Decision history and audit references</h3></div>${auditHtml}</div>`;
}
function confirmPanel(d: LiveData, r: NonNullable<typeof AF.state.record>, c: NonNullable<typeof AF.state.confirm>): string {
  const ap = c.decision === 'APPROVED'; const ag = d.agents.data?.byId.get(r.agentId);
  return `<section class="confirm ${ap ? 'approve' : 'reject'}" role="alertdialog" aria-modal="false" aria-labelledby="afctitle" data-confirm="${c.decision}">
    <h4 id="afctitle">${ap ? 'Confirm approval' : 'Confirm rejection'}</h4>
    <p>You are about to <b>${ap ? 'APPROVE' : 'REJECT'}</b> this exact operation:</p>
    <ul class="confirm-list">
      <li>Tool: <span class="mono">${esc(r.tool)}</span>${r.connectedSystems.length ? ` on <b>${esc(r.connectedSystems.join(', '))}</b>` : ''}</li>
      <li>Agent: ${ag ? `<b>${esc(ag.name)}</b> ` : ''}<span class="mono">${esc(r.agentId)}</span></li>
      <li>Amount: ${r.recordedExposure !== undefined ? `<b>${esc(fmtAmount(r.recordedExposure))}</b>` : 'not recorded'}</li>
      <li>Arguments: <span class="mono">${esc(r.argsJson.replace(/\s+/g, ' ').slice(0, 300))}</span></li>
      <li>Approval <span class="mono">${esc(r.id)}</span>, binding <span class="mono">${esc(r.bindingHash.slice(0, 16))}…</span>, expires ${esc(fmtTime(r.expiresAt))} (${esc(until(r.expiresAt))})</li>
    </ul>
    ${ap ? '<p class="muted" style="font-size:11.5px">If approved, the agent may perform this operation once, with exactly these parameters, before the approval expires.</p>' : '<p class="muted" style="font-size:11.5px">If rejected, the agent cannot perform this operation with this approval.</p>'}
    <label class="fld"><span>Reason (optional, recorded in the audit log)</span><textarea id="afreason" maxlength="1000" rows="2" ${AF.state.inFlight ? 'disabled' : ''}>${esc(c.reason)}</textarea></label>
    ${ap ? `<label class="fld"><span>Your password (needed to approve; it is checked by AIF and not stored)</span><input type="password" id="afpassword" autocomplete="current-password" maxlength="1024" ${AF.state.inFlight ? 'disabled' : ''}></label>` : ''}
    ${ap && AF.needsCode() ? `<label class="fld"><span>Code from your authenticator app (or a recovery code). Each code works once</span><input id="afcode" inputmode="numeric" autocomplete="one-time-code" maxlength="40" spellcheck="false" ${AF.state.inFlight ? 'disabled' : ''}></label>` : ''}
    <label class="checkrow"><input type="checkbox" id="afreviewed" ${c.reviewed ? 'checked' : ''} ${AF.state.inFlight ? 'disabled' : ''}> I have reviewed this exact operation and want to ${ap ? 'approve' : 'reject'} it.</label>
    <div class="decide-actions"><button type="button" id="afconfirm" class="${ap ? 'btn-approve' : 'btn-reject'}" ${!AF.ready() || AF.state.inFlight ? 'disabled' : ''} aria-busy="${AF.state.inFlight}">${AF.state.inFlight ? 'Submitting… (waiting for the backend)' : ap ? 'Confirm approval' : 'Confirm rejection'}</button><button type="button" class="chip" id="afcancel" ${AF.state.inFlight ? 'disabled' : ''}>Cancel</button></div>
  </section>`;
}
/** Wires the approval screens. Decisions are reachable ONLY through #afconfirm (after #afreviewed is ticked). */
export function wireApprovals() {
  document.querySelectorAll<HTMLButtonElement>('[data-review]').forEach((b) => b.addEventListener('click', (ev) => { ev.stopPropagation(); void AF.open(b.dataset.review!); }));
  document.getElementById('afback')?.addEventListener('click', () => AF.close());
  document.querySelectorAll<HTMLButtonElement>('[data-decide]').forEach((b) => b.addEventListener('click', () => { AF.startConfirm(b.dataset.decide as AF.Decision); document.getElementById('afreason')?.focus(); }));   // at once: a late focus() could catch a password being typed or filled in
  document.getElementById('afcancel')?.addEventListener('click', () => AF.cancelConfirm());
  const rs = document.getElementById('afreason') as HTMLTextAreaElement | null; rs?.addEventListener('input', () => AF.setReason(rs.value));
  const pw = document.getElementById('afpassword') as HTMLInputElement | null; if (pw && AF.state.confirm) pw.value = AF.state.confirm.password;
  const code = document.getElementById('afcode') as HTMLInputElement | null; if (code && AF.state.confirm) code.value = AF.state.confirm.code;
  const cb = document.getElementById('afreviewed') as HTMLInputElement | null; const cf = document.getElementById('afconfirm') as HTMLButtonElement | null;
  const sync = () => { if (cf && !AF.state.inFlight) cf.disabled = !AF.ready(); };
  cb?.addEventListener('change', () => { AF.setReviewed(cb.checked); sync(); });
  pw?.addEventListener('input', () => { AF.setPassword(pw.value); sync(); });
  code?.addEventListener('input', () => { AF.setCode(code.value); sync(); });
  cf?.addEventListener('click', (ev) => { if (cf.disabled || AF.state.inFlight || ev.detail > 1) return; cf.disabled = true; cf.textContent = 'Submitting… (waiting for the backend)'; void AF.submit(); });
}
