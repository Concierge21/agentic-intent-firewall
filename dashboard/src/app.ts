/**
 * AIF Command Center. Batch 7.1A: visual foundation with SYNTHETIC DEMO DATA (demo views below, unchanged).
 * Batch 7.2: LIVE mode. After signing in with the existing AIF administrator login, every screen is rendered from the
 * read-only AIF API (see live.ts / live-views.ts). The two modes are never mixed: demo screens say DEMO DATA, live
 * screens label each section LIVE / STALE / UNAVAILABLE / ERROR / DISCONNECTED.
 */
import * as D from './demo-data.js';
import { esc, icon, donut, lineChart, hbars } from './ui.js';
import * as API from './api.ts';
import * as L from './live.ts';
import { liveView, loginView, wireLiveFilters, wireApprovals, ui as LUI } from './live-views.ts';
import * as AF from './approval-flow.ts';
import type { RangeKey } from './live-metrics.ts';
import { mountHost, hostChip } from './host.ts';
import { mountSecondFactor } from './second-factor.ts';
import { fmtAgo, fmtClock, fmtTime } from './format.ts';

interface Nav { id: string; label: string; icon: string; desc: string; built: boolean }
const NAV: Nav[] = [
  { id: 'command', label: 'Command Center', icon: 'grid', desc: 'Live protection status and security posture across all monitored agents.', built: true },
  { id: 'activity', label: 'Agent Activity', icon: 'activity', desc: 'Every intent an agent submitted and the decision AIF made.', built: true },
  { id: 'threats', label: 'Threat Monitoring', icon: 'shield', desc: 'Detected prompt injection, data-loss, SSRF and policy events.', built: true },
  { id: 'approvals', label: 'Approvals', icon: 'clock', desc: 'Operations held for a human decision, with risk and financial exposure.', built: true },
  { id: 'agents', label: 'Agents', icon: 'users', desc: 'Registered agents, their status, permissions and recent activity.', built: true },
  { id: 'finance', label: 'Financial Protection', icon: 'dollar', desc: 'Transaction attempts, limits, reservations and UNKNOWN executions.', built: true },
  { id: 'audit', label: 'Audit Center', icon: 'file', desc: 'Searchable, hash-chained record of every decision and administrator action.', built: true },
  { id: 'settings', label: 'Settings', icon: 'settings', desc: 'Organization, policy and account configuration.', built: false },
];

/** Opened from the account menu, not from the navigation. */
const SECOND: Nav = { id: 'second-factor', label: 'Second factor', icon: 'shield', desc: 'A code from an app on your phone, in addition to your password.', built: true };

const state = { route: 'command', range: '7d', navOpen: false, notifOpen: false, acctOpen: false, mode: 'demo' as 'demo' | 'live' | 'login', backendConfigured: false };
/** Host runtime v1: set when the page was opened through the Host Manager's front door. */
let hosted = false; let hostDown = false; let leaveHost: (() => void) | null = null;
const isLive = () => state.mode === 'live' && !!L.current();
const $ = <T extends HTMLElement>(s: string) => document.querySelector(s) as T;

function demoBanner(scope = 'This screen'): string {
  return `<div class="banner demo" role="note"><span class="dot"></span><span><b>DEMO DATA</b> — ${scope} shows synthetic data for visual preview only. It is not connected to the AIF enforcement backend.${state.backendConfigured ? ' <button class="linkbtn" data-signin>Sign in for live data</button>' : ''}</span></div>`;
}
function decisionBadge(d: string): string {
  const m: Record<string,[string,string]> = { ALLOW:['b-allow','Allow'], BLOCK:['b-block','Block'], REQUIRE_APPROVAL:['b-appr','Approval'], UNKNOWN:['b-unknown','Unknown'] };
  const [c, t] = m[d] ?? ['b-allow', d]; return `<span class="badge2 ${c}">${t}</span>`;
}
const sev = (s: string) => `<span class="sev ${s}">${s}</span>`;

/* ---------------- shell ---------------- */
function shell(): void {
  const nav = NAV.map((n) => `<a data-route="${n.id}" class="${n.id===state.route?'active':''}" role="button" tabindex="0">${icon(n.icon)}<span>${n.label}</span>${
    n.id==='approvals'?`<span class="count" id="navpending">${isLive() ? '' : D.APPROVAL_COUNTS.pending}</span>`: !n.built?`<span class="tag">Soon</span>`:''}</a>`).join('');
  document.body.innerHTML = `
  <div class="scrim" id="scrim"></div>
  <div class="app">
    <aside class="sidebar" id="sidebar">
      <div class="brand"><div class="mark">${icon('shield')}</div><div><h1>AIF</h1><div class="sub">Command Center</div></div></div>
      <nav class="nav"><div class="label">Monitoring</div>${nav}</nav>
      <div class="sideftr" id="sideftr">${isLive() ? '' : '<div class="demo"><span class="dot"></span>DEMO MODE</div><div style="margin-top:6px">Not connected to a live backend.</div>'}</div>
    </aside>
    <div class="main">
      <div class="topbar">
        <button class="hamb" id="hamb" aria-label="Toggle navigation">${icon('menu')}</button>
        <div class="crumb">AIF / <b id="crumb">Command Center</b></div>
        <span id="hostchip"></span><span id="conn"></span><div class="search"><label class="sr-only" for="globalsearch">${isLive() ? 'Search live decisions' : 'Search demo data'}</label>${icon('search')}<input id="globalsearch" placeholder="Search agents, actions, events…" autocomplete="off"></div>
        <button class="iconbtn" id="bell" aria-label="${isLive() ? 'Notifications' : 'Notifications (demo)'}" aria-haspopup="dialog" aria-expanded="false" aria-controls="notif">${icon('bell')}<span class="badge" id="bellcount">${isLive() ? '' : D.NOTIFICATIONS.length}</span></button>
        ${isLive() ? liveAccount() : `<div class="acct-wrap"><button class="usermenu" id="usermenu" aria-haspopup="menu" aria-expanded="false" aria-controls="acct"><span class="avatar">${D.USER.initials}</span><span class="who">${D.USER.name}<br><small>${D.USER.role} · ${D.USER.org}</small></span></button><div class="acct" id="acct" role="menu" aria-label="Account"><div class="acct-h"><b>${esc(D.USER.name)}</b><small>Demo identity: synthetic, not a real account</small></div><div class="acct-row"><span>Role</span><b>${esc(D.USER.role)}</b></div><div class="acct-row"><span>Organization</span><b>${esc(D.USER.org)} (demo)</b></div><div class="acct-row"><span>Session</span><b>None: no authentication in this build</b></div><button class="acct-item" role="menuitem" disabled title="Sign-in and sign-out arrive with backend integration">Sign out: unavailable (no session)</button></div></div>`}
      </div>
      <div class="content" id="content"></div>
    </div>
  </div>
  <aside class="panel" id="notif"><div class="ph"><h3>Notifications</h3><button class="iconbtn" id="notifclose" aria-label="Close notifications">${icon('close')}</button></div>
    <div class="pb" id="notifbody">${isLive() ? '' : demoBanner('The notifications list') + D.NOTIFICATIONS.map((n)=>`<div class="ntf"><div class="ni pill ${n.tone}">${icon(n.icon)}</div><div><div class="nt">${esc(n.t)}</div><div class="nd">${esc(n.d)}</div><div class="na">${esc(n.a)}</div></div></div>`).join('')}</div>
  </aside>`;

  document.querySelectorAll('[data-route]').forEach((a) => {
    const go = () => navigate((a as HTMLElement).dataset.route!);
    a.addEventListener('click', go);
    a.addEventListener('keydown', (e) => { if ((e as KeyboardEvent).key === 'Enter' || (e as KeyboardEvent).key === ' ') { e.preventDefault(); go(); } });
  });
  $('#hamb').addEventListener('click', () => toggleNav());
  $('#scrim').addEventListener('click', () => { toggleNav(false); toggleNotif(false); });
  $('#bell').addEventListener('click', () => toggleNotif());
  $('#usermenu').addEventListener('click', (e) => { e.stopPropagation(); toggleAcct(); });
  document.addEventListener('click', (e) => { if (state.acctOpen && !(e.target as HTMLElement).closest('.acct-wrap')) toggleAcct(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { toggleAcct(false); toggleNotif(false); toggleNav(false); } });
  $('#notifclose').addEventListener('click', () => toggleNotif(false));
  document.getElementById('secondfactor')?.addEventListener('click', () => { toggleAcct(false); navigate('second-factor'); });
  document.getElementById('signout')?.addEventListener('click', () => { void signOut(); });
  $<HTMLInputElement>('#globalsearch').addEventListener('input', (e) => onGlobalSearch((e.target as HTMLInputElement).value));
}
function toggleNav(v?: boolean){ state.navOpen = v ?? !state.navOpen; document.getElementById('sidebar')?.classList.toggle('show', state.navOpen); document.getElementById('scrim')?.classList.toggle('show', state.navOpen || state.notifOpen); }
function toggleNotif(v?: boolean){ state.notifOpen = v ?? !state.notifOpen; document.getElementById('notif')?.classList.toggle('show', state.notifOpen); document.getElementById('scrim')?.classList.toggle('show', state.notifOpen || state.navOpen); document.getElementById('bell')?.setAttribute('aria-expanded', String(state.notifOpen)); }
function toggleAcct(v?: boolean){ state.acctOpen = v ?? !state.acctOpen; document.getElementById('acct')?.classList.toggle('show', state.acctOpen); document.getElementById('usermenu')?.setAttribute('aria-expanded', String(state.acctOpen)); }

function navigate(route: string){
  if (route !== state.route || route === 'approvals') { if (!AF.state.inFlight) AF.reset(); }   // Batch 7.4: leaving (or re-entering) Approvals closes a detail view; never while a decision is in flight
  leaveHost?.(); leaveHost = null;
  state.route = route; toggleNav(false);
  document.querySelectorAll('[data-route]').forEach((a)=>a.classList.toggle('active',(a as HTMLElement).dataset.route===route));
  const n = route === SECOND.id ? SECOND : NAV.find((x)=>x.id===route)!; $('#crumb').textContent = n.label;
  const c = $('#content'); c.scrollTo?.(0,0); window.scrollTo(0,0);
  c.innerHTML = `<div class="state"><div class="spinner"></div><p>Loading ${esc(n.label)}…</p></div>`;
  // brief, visible loading state then render (no backend; purely presentational)
  if (route === 'host') { c.innerHTML = `${pageHead(n)}<div id="hostview"></div>`; leaveHost = mountHost(document.getElementById('hostview')!); const d = L.current(); if (d) updateLiveChrome(d); return; }
  if (route === SECOND.id) {
    const s = L.current(); if (!isLive() || !s?.session.secondFactor) { navigate('command'); return; }
    c.innerHTML = `${pageHead(n)}<div id="secondview"></div>`; const mine = s.session;
    leaveHost = mountSecondFactor(document.getElementById('secondview')!, mine.secondFactor!, (now) => { mine.secondFactor = now; AF.setUser({ userId: mine.userId, permissions: mine.permissions, secondFactor: now.active }); const b = document.getElementById('secondfactor'); if (b) b.textContent = `Second factor: ${now.active ? 'on' : 'off'}`; }); updateLiveChrome(s); return;
  }
  if (isLive()) { renderLive(); return; }
  window.setTimeout(() => { try { c.innerHTML = view(route, n); afterRender(route); } catch (err) { c.innerHTML = errorState(String(err)); } }, 120);
}
function pageHead(n: Nav, extra = ''): string {
  return `<div class="page-head"><div><h2>${esc(n.label)}</h2><p>${esc(n.desc)}</p></div>${extra}</div>`;
}
function rangeCtl(): string {
  return `<div class="range" id="range">${['24h','7d','30d'].map((r)=>`<button data-r="${r}" class="${r===state.range?'on':''}">${r}</button>`).join('')}</div>`;
}
function errorState(msg: string): string {
  return `<div class="card"><div class="state">${icon('alert','i-bad')}<h4>Something went wrong rendering this view</h4><p class="mono">${esc(msg)}</p></div></div>`;
}

/* ---------------- views ---------------- */
function view(route: string, n: Nav): string {
  switch(route){
    case 'command': return commandView(n);
    case 'activity': return activityView(n);
    case 'threats': return threatsView(n);
    case 'approvals': return approvalsView(n);
    case 'agents': return agentsView(n);
    case 'finance': return financeView(n);
    case 'audit': return auditView(n);
    case 'settings': return settingsView(n);
    default: return errorState('unknown route');
  }
}

function statTile(k: string, v: string, ic: string, tone: string, delta?: number): string {
  const d = delta===undefined?'': `<div class="d ${delta>=0?'trend-up':'trend-dn'}">${delta>=0?'▲':'▼'} ${Math.abs(delta)}% <span class="muted">vs prev</span></div>`;
  return `<div class="card stat"><div class="top"><div><div class="k">${esc(k)}</div></div><div class="ic ${tone}">${icon(ic)}</div></div><div class="v">${esc(v)}</div>${d}</div>`;
}

function commandView(n: Nav): string {
  const m = D.metricsFor(state.range as D.Range); const tr = D.TREND[state.range as D.Range];
  const dist = [
    { label:'Allowed', value:m.allowed, color:'var(--ok)' },
    { label:'Blocked', value:m.blocked, color:'var(--bad)' },
    { label:'Approval required', value:m.approvalRequired, color:'var(--approve)' },
    { label:'Restricted', value:m.restricted, color:'var(--warn)' },
  ];
  const status = [
    ['AIF service','warn','Demo only','simulated in the browser'],
    ['Enforcement engine','warn','Not verified','no live engine in this build'],
    ['API connectivity','warn','Not connected','no backend in this build'],
    ['Database','warn','Unknown','not verifiable from the frontend'],
  ];
  return `${pageHead(n, rangeCtl())}${demoBanner('The Command Center')}
  <div class="grid cols-4" style="margin-bottom:16px">
    ${statTile('Monitored actions', m.monitored.toLocaleString(), 'activity','i-cyan', m.trend.monitored)}
    ${statTile('Allowed', m.allowed.toLocaleString(), 'check','i-ok', m.trend.allowed)}
    ${statTile('Blocked', m.blocked.toLocaleString(), 'shield','i-bad', m.trend.blocked)}
    ${statTile('Approval required', m.approvalRequired.toLocaleString(), 'clock','i-appr', m.trend.approvalRequired)}
  </div>
  <div class="grid cols-3">
    <div class="card accent"><div class="card-head"><h3>Protection status</h3><span class="pill mut">Demo</span></div>
      ${status.map(([nm,t,txt,meta])=>`<div class="status-row"><span class="pill ${t}"><span class="dot"></span>${esc(txt)}</span><span class="nm">${esc(nm)}</span><span class="meta">${esc(meta)}</span></div>`).join('')}
      <div class="status-row"><span class="nm muted">Last sync</span><span class="meta">Never: no backend connected</span></div>
      <p class="muted" style="font-size:11px;margin:12px 0 0">Status never reads ACTIVE/PROTECTED just because the UI loaded. Every row stays <b>Not verified / Not connected</b> until a live backend is wired in.</p>
    </div>
    <div class="card"><div class="card-head"><h3>Decision distribution</h3><span class="pill mut">${state.range}</span></div>
      <div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap"><div>${donut(dist,150)}</div>
      <div class="legend" style="flex-direction:column;gap:9px">${dist.map((p)=>`<span><i style="background:${p.color}"></i>${p.label} — <b style="color:var(--ink-0);margin-left:3px">${p.value.toLocaleString()}</b></span>`).join('')}</div></div>
    </div>
    <div class="card"><div class="card-head"><h3>Approval overview</h3><a data-route="approvals" role="button" class="pill info" style="cursor:pointer">View all</a></div>
      <div class="grid cols-3" style="gap:10px;margin-bottom:8px">
        <div class="card" style="padding:12px;box-shadow:none"><div class="k" style="font-size:10px;color:var(--ink-2)">PENDING</div><div class="v" style="font-size:22px">${D.APPROVAL_COUNTS.pending}</div></div>
        <div class="card" style="padding:12px;box-shadow:none"><div class="k" style="font-size:10px;color:var(--ink-2)">APPROVED</div><div class="v" style="font-size:22px">${D.APPROVAL_COUNTS.approved}</div></div>
        <div class="card" style="padding:12px;box-shadow:none"><div class="k" style="font-size:10px;color:var(--ink-2)">REJECTED</div><div class="v" style="font-size:22px">${D.APPROVAL_COUNTS.rejected}</div></div>
      </div>
      <div class="tl" style="margin-top:14px">${D.APPROVALS.slice(0,3).map((a)=>`<div class="tl-item ${a.status==='REJECTED'?'bad':a.status==='APPROVED'?'ok':'appr'}"><div class="t">${esc(D.ago(a.ts))}</div><div class="m">${esc(a.action)} · <span class="muted">${a.status.toLowerCase()}</span></div></div>`).join('')}</div>
    </div>
  </div>
  <div class="grid cols-3" style="margin-top:16px">
    <div class="card span-2"><div class="card-head"><h3>Activity trends</h3><span class="pill mut">${D.RANGE_LABEL[state.range as D.Range]}</span></div>
      ${lineChart(tr.map((d)=>d.d), [
        { name:'Monitored', color:'var(--cyan)', points:tr.map((d)=>d.monitored) },
        { name:'Blocked', color:'var(--bad)', points:tr.map((d)=>d.blocked) },
        { name:'Approvals', color:'var(--approve)', points:tr.map((d)=>d.approvals) },
      ])}
      <div class="legend"><span><i style="background:var(--cyan)"></i>Monitored</span><span><i style="background:var(--bad)"></i>Blocked</span><span><i style="background:var(--approve)"></i>Approval required</span></div>
    </div>
    <div class="card"><div class="card-head"><h3>Financial protection</h3><span class="pill mut">Demo</span></div>
      <div class="status-row"><span class="nm">Transaction attempts</span><span class="meta" style="color:var(--ink-0);font-size:14px;font-weight:600">${D.FINANCE.attempts}</span></div>
      <div class="status-row"><span class="nm">Authorized amount</span><span class="meta" style="color:var(--ok);font-size:14px;font-weight:600">${D.fmtMoney(D.FINANCE.authorizedAmount)}</span></div>
      <div class="status-row"><span class="nm">Blocked amount</span><span class="meta" style="color:var(--bad);font-size:14px;font-weight:600">${D.fmtMoney(D.FINANCE.blockedAmount)}</span></div>
      <div class="status-row"><span class="nm">Outstanding reservations</span><span class="meta" style="color:var(--ink-0);font-size:14px;font-weight:600">${D.fmtMoney(D.FINANCE.reservations)}</span></div>
      <div class="status-row"><span class="nm">UNKNOWN executions</span><span class="pill warn">${D.FINANCE.unknownCount} · ${D.fmtMoney(D.FINANCE.unknownAmount)}</span></div>
    </div>
  </div>
  <div class="card" style="margin-top:16px"><div class="card-head"><h3>Recent security events</h3><a data-route="activity" role="button" class="pill info" style="cursor:pointer">Open activity</a></div>
    ${decisionTable(D.DECISIONS.slice(0,7))}</div>`;
}

function decisionTable(rows: D.Decision[]): string {
  return `<div class="tablewrap"><table><thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Decision</th><th>Risk</th><th>Severity</th><th></th></tr></thead>
  <tbody>${rows.map((d)=>`<tr data-exp="${d.id}"><td class="nowrap muted">${esc(D.fmtTime(d.ts))}</td><td>${esc(d.agent)}</td><td>${esc(d.action)}</td><td>${decisionBadge(d.decision)}</td><td class="muted">${d.risk}</td><td>${sev(d.severity)}</td><td class="right muted">▾</td></tr>
  <tr class="detail" id="det-${d.id}" hidden><td colspan="7"><div class="inner">
    <div class="kv"><div class="k">Agent ID</div><div class="mono">${esc(d.agentId)}</div></div>
    <div class="kv"><div class="k">Tool</div><div>${esc(d.tool)}</div></div>
    <div class="kv"><div class="k">Correlation ID</div><div class="mono">${esc(d.correlationId)}</div></div>
    <div class="kv"><div class="k">${d.amount?'Amount':'Destination'}</div><div>${d.amount?D.fmtMoney(d.amount):esc(d.destination??'—')}</div></div>
    <div class="reason">${esc(d.reason)}</div></div></td></tr>`).join('')}</tbody></table></div>`;
}

function activityView(n: Nav): string {
  return `${pageHead(n)}${demoBanner('Agent Activity')}
  <div class="toolbar">
    <input type="search" id="actsearch" placeholder="Search action, agent or correlation id…">
    <select id="actagent"><option value="">All agents</option>${D.AGENTS.map((a)=>`<option>${esc(a.name)}</option>`).join('')}</select>
    <span class="chip" data-f="ALL" >All</span><span class="chip" data-f="ALLOW">Allowed</span><span class="chip" data-f="BLOCK">Blocked</span><span class="chip" data-f="REQUIRE_APPROVAL">Approval</span><span class="chip" data-f="UNKNOWN">Unknown</span>
    <span class="spacer"></span><span class="muted" id="actcount"></span>
  </div>
  <div class="card" style="padding:0" id="acttable">${decisionTable(D.DECISIONS)}</div>`;
}

function threatsView(n: Nav): string {
  return `${pageHead(n)}${demoBanner('Threat Monitoring')}
  <div class="banner demo" style="background:rgba(59,130,246,.07);border-color:rgba(59,130,246,.25);color:#9cc0ff"><span class="dot" style="color:var(--blue)"></span><span>Event categories illustrate the kinds of events the enforcement engine is designed to raise (prompt-injection signals, DLP, SSRF, policy, containment). Their exact mapping to live engine records is verified during backend integration. Detection is heuristic and pattern-based; it is not a guarantee.</span></div>
  <div class="grid cols-4" style="margin-bottom:16px">
    ${statTile('Injection detected','6','flame','i-bad')}${statTile('Secrets blocked (DLP)','11','lock','i-warn')}${statTile('SSRF blocked','9','eye','i-cyan')}${statTile('Policy violations','18','shield','i-blue')}
  </div>
  <div class="grid cols-3">
    <div class="card span-2"><div class="card-head"><h3>Security event history</h3><span class="pill mut">Demo</span></div>
      <div class="tablewrap"><table><thead><tr><th>Time</th><th>Category</th><th>Severity</th><th>Agent</th><th>Status</th></tr></thead><tbody>
      ${D.THREATS.map((t)=>`<tr data-exp="${t.id}"><td class="nowrap muted">${esc(D.fmtTime(t.ts))}</td><td>${esc(t.category)}</td><td>${sev(t.severity)}</td><td>${esc(t.agent)}</td><td><span class="pill ${t.status==='CONTAINED'?'ok':'warn'}">${esc(t.status)}</span></td></tr>
      <tr class="detail" id="det-${t.id}" hidden><td colspan="5"><div class="inner"><div class="reason">${esc(t.summary)}</div></div></td></tr>`).join('')}
      </tbody></table></div></div>
    <div class="card"><div class="card-head"><h3>Detection breakdown</h3></div>${hbars(D.THREAT_KINDS.map((t)=>({label:t.k,value:t.v,color:t.c})))}
      <p class="muted" style="font-size:11px;margin-top:14px">Counts reflect events the enforcement engine raises. MCP tool-poisoning and DNS-rebinding detection are <b>not implemented</b> and are never shown as protected.</p></div>
  </div>`;
}

function approvalsView(n: Nav): string {
  const pending = D.APPROVALS.filter((a)=>a.status==='PENDING');
  const hist = D.APPROVALS.filter((a)=>a.status!=='PENDING');
  const card = (a: typeof D.APPROVALS[number]) => `<div class="card" style="box-shadow:none"><div class="card-head"><div><h3>${esc(a.action)}</h3><div class="ch-sub">${esc(a.agent)} · requested ${esc(D.ago(a.ts))}</div></div><span class="sev ${a.risk.toLowerCase()==='critical'?'critical':a.risk.toLowerCase()==='high'?'high':'medium'}">${a.risk}</span></div>
    <div class="grid cols-2" style="gap:10px"><div class="kv"><div class="k muted" style="font-size:10px;text-transform:uppercase">Financial exposure</div><div style="font-weight:600">${a.amount?D.fmtMoney(a.amount):'—'}</div></div>
    <div class="kv"><div class="k muted" style="font-size:10px;text-transform:uppercase">Approval ID</div><div class="mono">${esc(a.id)}</div></div></div>
    <p class="muted" style="font-size:11.5px;margin:10px 0 0">${esc(a.sod)}</p>
    <div style="display:flex;gap:8px;margin-top:12px"><button class="chip" disabled title="Decision actions require the authenticated backend API (not wired in this build)" style="opacity:.55;cursor:not-allowed">Approve — unavailable</button><button class="chip" disabled style="opacity:.55;cursor:not-allowed">Reject — unavailable</button></div></div>`;
  return `${pageHead(n)}${demoBanner('Approvals')}
  <div class="banner demo" style="background:rgba(167,139,250,.07);border-color:rgba(167,139,250,.25);color:#c9bafc"><span class="dot" style="color:var(--approve)"></span><span>Approve / reject actions are intentionally <b>disabled</b> here: they must go through the authenticated API and separation-of-duties checks, which are not connected in this visual build.</span></div>
  <div class="grid cols-3" style="margin-bottom:16px">${statTile('Pending',String(D.APPROVAL_COUNTS.pending),'clock','i-appr')}${statTile('Approved (7d)',String(D.APPROVAL_COUNTS.approved),'check','i-ok')}${statTile('Rejected (7d)',String(D.APPROVAL_COUNTS.rejected),'shield','i-bad')}</div>
  <h3 style="margin:4px 0 12px;font-size:15px">Pending decisions</h3>
  <div class="grid cols-2">${pending.length?pending.map(card).join(''):`<div class="card"><div class="state">${icon('check','i-ok')}<h4>No pending approvals</h4><p>Nothing is waiting for a human decision in this demo set.</p></div></div>`}</div>
  <h3 style="margin:22px 0 12px;font-size:15px">Approval history</h3>
  <div class="card" style="padding:0"><div class="tablewrap"><table><thead><tr><th>Time</th><th>Action</th><th>Agent</th><th>Risk</th><th>Status</th><th>Decided by</th></tr></thead><tbody>
    ${hist.map((a)=>`<tr><td class="nowrap muted">${esc(D.fmtTime(a.ts))}</td><td>${esc(a.action)}</td><td>${esc(a.agent)}</td><td class="muted">${a.risk}</td><td><span class="pill ${a.status==='APPROVED'?'ok':'bad'}">${esc(a.status)}</span></td><td class="muted">${esc(a.decidedBy??'—')}</td></tr>`).join('')}
  </tbody></table></div></div>`;
}

function agentsView(n: Nav): string {
  const st = (s: string) => s==='active'?'ok':s==='suspended'?'warn':'bad';
  return `${pageHead(n)}${demoBanner('Agents')}
  <div class="toolbar"><input type="search" id="agsearch" placeholder="Search agents…"><span class="spacer"></span><span class="muted">${D.AGENTS.length} registered (demo)</span></div>
  <div class="card" style="padding:0" id="agtable"><div class="tablewrap"><table><thead><tr><th>Agent</th><th>Status</th><th>Environment</th><th>Permissions</th><th>Actions (24h)</th><th>Last seen</th></tr></thead><tbody>
    ${D.AGENTS.map((a)=>`<tr data-exp="ag-${a.id}"><td><b>${esc(a.name)}</b><br><span class="mono" style="font-size:10.5px">${esc(a.id)}</span></td><td><span class="pill ${st(a.status)}"><span class="dot"></span>${esc(a.status)}</span></td><td class="muted">${esc(a.env)}</td><td class="muted">${a.grants.length} tools</td><td style="font-variant-numeric:tabular-nums">${a.actions24h}</td><td class="nowrap muted">${esc(D.ago(a.lastSeen))}</td></tr>
    <tr class="detail" id="det-ag-${a.id}" hidden><td colspan="6"><div class="inner">
      <div class="kv"><div class="k">Granted tools</div><div>${a.grants.map((g)=>`<span class="pill mut" style="margin:2px 4px 2px 0">${esc(g)}</span>`).join('')}</div></div>
      <div class="kv"><div class="k">Daily spend limit</div><div>${a.limitDaily?D.fmtMoney(a.limitDaily):'none set'}</div></div>
      <div class="kv"><div class="k">Environment</div><div>${esc(a.env)}</div></div>
      <div class="kv"><div class="k">Status</div><div>${esc(a.status)}</div></div></div></td></tr>`).join('')}
  </tbody></table></div></div>`;
}

function financeView(n: Nav): string {
  const f = D.FINANCE;
  return `${pageHead(n)}${demoBanner('Financial Protection')}
  <div class="grid cols-4" style="margin-bottom:16px">
    ${statTile('Transaction attempts',String(f.attempts),'dollar','i-cyan')}
    ${statTile('Authorized',D.fmtMoney(f.authorizedAmount),'check','i-ok')}
    ${statTile('Blocked',D.fmtMoney(f.blockedAmount),'shield','i-bad')}
    ${statTile('Reservations',D.fmtMoney(f.reservations),'lock','i-warn')}
  </div>
  <div class="grid cols-2">
    <div class="card"><div class="card-head"><h3>Spend vs daily limit (per agent)</h3><span class="pill mut">Demo</span></div>
      ${hbars(f.limitByAgent.map((a)=>({label:a.agent.split('-')[0],value:a.spent,max:a.limit,color:'var(--grad)' as any,suffix:'$'})))}
      <p class="muted" style="font-size:11px;margin-top:12px">Bars show reserved spend against each agent's configured daily limit. An agent with no limit set has no bar — a gap the engine permits by default.</p></div>
    <div class="card"><div class="card-head"><h3>UNKNOWN executions</h3><span class="pill warn">${f.unknownCount} open</span></div>
      <div class="state" style="padding:18px 10px"><div>${icon('alert','i-warn')}</div><h4>${f.unknownCount} execution(s) need reconciliation</h4><p>A timeout is not proof of cancellation. These keep their spend reservation (${D.fmtMoney(f.unknownAmount)}) and block identical retries until an administrator resolves them.</p></div>
    </div>
  </div>`;
}

function auditView(n: Nav): string {
  return `${pageHead(n)}${demoBanner('Audit Center')}
  <div class="toolbar"><input type="search" id="audsearch" placeholder="Search actor, action or correlation id…">
    <select id="audtype"><option value="">All types</option><option value="decision">Decisions</option><option value="admin">Administrator</option></select>
    <span class="spacer"></span><span class="pill ok"><span class="dot"></span>Chain verified (demo)</span></div>
  <div class="card" style="padding:0" id="audtable"><div class="tablewrap"><table><thead><tr><th>Seq</th><th>Time</th><th>Actor</th><th>Action</th><th>Decision</th><th>Correlation</th><th>Verified</th></tr></thead><tbody>
    ${D.AUDIT.map((a)=>`<tr><td class="mono">#${a.seq}</td><td class="nowrap muted">${esc(D.fmtTime(a.ts))}</td><td>${esc(a.actor)}</td><td class="mono">${esc(a.action)}</td><td>${a.decision?decisionBadge(a.decision):'—'}</td><td class="mono">${esc(a.correlationId)}</td><td>${a.verified?`<span class="pill ok">${icon('check')}ok</span>`:'<span class="pill bad">fail</span>'}</td></tr>`).join('')}
  </tbody></table></div></div>`;
}

function settingsView(n: Nav): string {
  return `${pageHead(n)}
  <div class="card unavail"><div class="state">${icon('settings','i-blue')}<h4>Settings — planned</h4>
    <p>Organization, policy editor and account configuration are <b>not implemented</b> in this batch. This screen is shown as planned rather than presented as working.</p>
    <span class="pill mut">Planned for a later batch</span></div></div>`;
}

/* ---------------- interactions ---------------- */
function afterRender(route: string){
  // expandable rows (activity, threats, agents, command events)
  document.querySelectorAll('tr[data-exp]').forEach((tr)=>tr.addEventListener('click',()=>{
    const id=(tr as HTMLElement).dataset.exp!; const det=document.getElementById('det-'+id);
    if(det){ const open=det.hasAttribute('hidden'); det.toggleAttribute('hidden',!open); tr.classList.toggle('open',open); if(open) LUI.expanded.add(id); else LUI.expanded.delete(id); }
  }));
  document.querySelectorAll('[data-route]').forEach((a)=>{ if(a.closest('.content')) a.addEventListener('click',()=>navigate((a as HTMLElement).dataset.route!)); });
  const range=document.getElementById('range');
  if(range) range.querySelectorAll('button').forEach((b)=>b.addEventListener('click',()=>{ state.range=(b as HTMLElement).dataset.r!; if(isLive()){ L.setRange(state.range as RangeKey); renderLive(); } else navigate(route); }));
  document.getElementById('refreshnow')?.addEventListener('click',()=>{ void L.refreshNow(); });
  document.querySelectorAll('[data-signin]').forEach((b)=>b.addEventListener('click',()=>showLogin({})));
  if(isLive()){ wireLiveFilters(route); if (route === 'approvals') wireApprovals(); return; }

  if(route==='activity') wireActivity();
  if(route==='agents') wireSimpleSearch('#agsearch','#agtable tr[data-exp]');
  if(route==='audit') wireAuditFilter();
}
function wireActivity(){
  const search=document.querySelector<HTMLInputElement>('#actsearch')!;
  const agent=document.querySelector<HTMLSelectElement>('#actagent')!;
  const chips=Array.from(document.querySelectorAll<HTMLElement>('.chip[data-f]')); let filter='ALL';
  chips.find((c)=>c.dataset.f==='ALL')!.classList.add('on');
  const apply=()=>{
    const q=search.value.toLowerCase(), ag=agent.value; let shown=0;
    document.querySelectorAll<HTMLElement>('#acttable tr[data-exp]').forEach((tr)=>{
      const txt=tr.textContent!.toLowerCase(); const d=D.DECISIONS.find((x)=>x.id===tr.dataset.exp)!;
      const ok=(filter==='ALL'||d.decision===filter)&&(!ag||d.agent===ag)&&(!q||txt.includes(q));
      tr.toggleAttribute('hidden',!ok); const det=document.getElementById('det-'+tr.dataset.exp); if(det&&!ok){det.setAttribute('hidden','');tr.classList.remove('open');}
      if(ok)shown++;
    });
    const cnt=document.getElementById('actcount'); if(cnt)cnt.textContent=`${shown} event${shown===1?'':'s'}`;
  };
  search.addEventListener('input',apply); agent.addEventListener('change',apply);
  chips.forEach((c)=>c.addEventListener('click',()=>{chips.forEach((x)=>x.classList.remove('on'));c.classList.add('on');filter=c.dataset.f!;apply();}));
  apply();
}
function wireSimpleSearch(inputSel: string, rowSel: string){
  const input=document.querySelector<HTMLInputElement>(inputSel); if(!input)return;
  input.addEventListener('input',()=>{ const q=input.value.toLowerCase();
    document.querySelectorAll<HTMLElement>(rowSel).forEach((tr)=>{ const ok=tr.textContent!.toLowerCase().includes(q); tr.toggleAttribute('hidden',!ok); const det=document.getElementById('det-'+tr.dataset.exp); if(det&&!ok)det.setAttribute('hidden',''); }); });
}
function wireAuditFilter(){
  const search=document.querySelector<HTMLInputElement>('#audsearch')!; const type=document.querySelector<HTMLSelectElement>('#audtype')!;
  const apply=()=>{ const q=search.value.toLowerCase(), t=type.value;
    document.querySelectorAll<HTMLElement>('#audtable tbody tr').forEach((tr,i)=>{ const a=D.AUDIT[i]; if(!a)return; const ok=(!t||a.type===t)&&(!q||tr.textContent!.toLowerCase().includes(q)); tr.toggleAttribute('hidden',!ok); }); };
  search.addEventListener('input',apply); type.addEventListener('change',apply);
}
function onGlobalSearch(q: string){
  if(!q)return;
  if(isLive()){ LUI.actQuery=q; if(state.route!=='activity') navigate('activity'); else renderLive(); return; }
  if(state.route!=='activity') navigate('activity');
  window.setTimeout(()=>{ const s=document.querySelector<HTMLInputElement>('#actsearch'); if(s){ s.value=q; s.dispatchEvent(new Event('input')); s.focus(); } },180);
}

/* ---------------- Batch 7.2: live mode ---------------- */
function liveAccount(): string {
  const s = L.current()!.session;
  return `<div class="acct-wrap"><button class="usermenu" id="usermenu" aria-haspopup="menu" aria-expanded="false" aria-controls="acct"><span class="avatar">${esc(s.userId.slice(0,2).toUpperCase())}</span><span class="who">${esc(s.userId)}<br><small>${esc(s.role)} · ${esc(s.orgId)}</small></span></button>
    <div class="acct" id="acct" role="menu" aria-label="Account"><div class="acct-h"><b>${esc(s.userId)}</b><small class="live-note">Signed in to the AIF backend</small></div>
    <div class="acct-row"><span>Role</span><b>${esc(s.role)}</b></div><div class="acct-row"><span>Organization</span><b>${esc(s.orgId)}</b></div>
    <div class="acct-row"><span>Session expires</span><b>${s.expiresAt ? esc(fmtTime(s.expiresAt)) : 'unknown'}</b></div><div class="acct-row"><span>Permissions</span><b>${s.permissions.length}</b></div>
    ${s.secondFactor ? `<button class="acct-item live" role="menuitem" id="secondfactor">Second factor: ${s.secondFactor.active ? 'on' : s.secondFactor.required ? 'needed' : 'off'}</button>` : ''}<button class="acct-item live" role="menuitem" id="signout">Sign out</button></div></div>`;
}
/** Re-renders the current live screen, keeping filters, expanded rows and the focused search box. */
function renderLive(force = false){
  const d = L.current(); if (!d) return;
  // Batch 7.4: polling never re-renders the Approvals screen while a confirmation is open or a decision is in flight
  if (!force && state.route === 'approvals' && AF.holding()) { updateLiveChrome(d); return; }
  if (state.route === 'host' || state.route === SECOND.id) { updateLiveChrome(d); return; }        // the host screen refreshes itself; a poll must not empty a form
  const c = $('#content'); const n = NAV.find((x)=>x.id===state.route)!;
  const act = document.activeElement as HTMLInputElement | null; const focusId = act && c.contains(act) && act.id ? act.id : null; const caret = focusId ? act!.selectionStart : null;
  const y = window.scrollY;
  try { c.innerHTML = liveView(state.route, d); afterRender(state.route); } catch (err) { c.innerHTML = errorState(String(err)); }
  if (focusId) { const el = document.getElementById(focusId) as HTMLInputElement | null; if (el) { el.focus(); if (caret !== null) try { el.setSelectionRange(caret, caret); } catch {} } }
  window.scrollTo(0, y); void n;
  updateLiveChrome(d);
}
function updateLiveChrome(d: NonNullable<ReturnType<typeof L.current>>){
  const stale = !d.lastSuccess || Date.now() - d.lastSuccess > L.STALE_AFTER_MS || d.connection === 'disconnected' || hostDown;
  const conn = document.getElementById('conn');
  if (conn) conn.innerHTML = d.connection === 'disconnected' || hostDown ? `<span class="conn disc" role="status">DISCONNECTED · last ${d.lastSuccess ? esc(fmtClock(d.lastSuccess)) : 'never'}</span>`
    : stale ? `<span class="conn stale" role="status">STALE · last ${d.lastSuccess ? esc(fmtClock(d.lastSuccess)) : 'never'}</span>`
    : d.connection === 'degraded' ? `<span class="conn stale" role="status">PARTIAL · ${esc(fmtClock(d.lastSuccess!))}</span>`
    : `<span class="conn live" role="status" title="Last successful update">${d.refreshing ? 'LIVE · refreshing…' : `LIVE · ${esc(fmtClock(d.lastSuccess!))}`}</span>`;
  const f = document.getElementById('sideftr');
  if (f) f.innerHTML = `<div class="${d.connection === 'connected' && !stale ? 'live' : 'demo'}"><span class="dot"></span>${d.connection === 'disconnected' || hostDown ? 'DISCONNECTED' : stale ? 'STALE DATA' : d.connection === 'degraded' ? 'PARTIAL DATA' : 'LIVE DATA'}</div><div style="margin-top:6px">${esc(d.session.orgId)} · ${esc(d.session.role)}</div>`;
  // Batch 7.3: counts over ALL records (server-side), pending by EFFECTIVE status (the engine's expiry rule)
  const pend = d.approvals.data?.counts.byEffectiveStatus.PENDING;
  const np = document.getElementById('navpending'); if (np) np.textContent = pend === undefined ? '' : String(pend);
  const items: string[] = [];
  if (pend) items.push(ntf('appr', 'clock', `${pend} approval(s) pending`, 'Waiting for a human decision', 'approvals'));
  const unk = d.finance.data?.ledger.byState.UNKNOWN.count ?? d.unknownExec.data?.total ?? 0; if (unk) items.push(ntf('warn', 'alert', `${unk} UNKNOWN execution(s)`, 'Outcome not confirmed; reservation kept until reconciled', 'finance'));
  const openN = d.incidents.data?.counts.byStatus.OPEN ?? 0;
  const open = (d.incidents.data?.items ?? []).filter((i)=>i.status==='OPEN'); open.slice(0,5).forEach((i)=>items.push(ntf(i.severity==='critical'||i.severity==='high'?'bad':'warn', 'shield', i.category, `${i.summary.slice(0,120)} · ${fmtAgo(i.createdAt)}`, 'threats')));
  if (openN > open.slice(0,5).length) items.push(ntf('warn', 'shield', `${openN} open incident(s) in total`, 'See Threat Monitoring for the full list', 'threats'));
  if (d.verify.data && !d.verify.data.ok) items.unshift(ntf('bad', 'alert', 'Audit chain verification FAILED', 'GET /v1/audit/verify reported a problem', 'audit'));
  if (d.connection === 'disconnected') items.unshift(ntf('bad', 'plug', 'Backend unreachable', 'Retrying automatically; data shown may be stale', 'command'));
  const nb = document.getElementById('notifbody');
  if (nb) nb.innerHTML = `<div class="banner live"><span class="dot"></span><span><b>LIVE</b>: derived from backend records (pending approvals, UNKNOWN executions, open incidents, audit verification). The API has no notification feed.</span></div>${items.join('') || '<p class="muted">Nothing needs attention.</p>'}`;
  nb?.querySelectorAll('[data-goto]').forEach((x)=>x.addEventListener('click',()=>{ toggleNotif(false); navigate((x as HTMLElement).dataset.goto!); }));
  const bc = document.getElementById('bellcount'); if (bc) { bc.textContent = items.length ? String(items.length) : ''; bc.toggleAttribute('hidden', !items.length); }
}
const ntf = (tone: string, ic: string, t: string, dsc: string, go: string) => `<div class="ntf" role="button" tabindex="0" data-goto="${go}"><div class="ni pill ${tone}">${icon(ic)}</div><div><div class="nt">${esc(t)}</div><div class="nd">${esc(dsc)}</div></div></div>`;

let loginBusy = false;
function showLogin(o: { message?: string; error?: string }){
  state.mode = 'login'; L.stop(); AF.reset(); API.clearToken(); state.acctOpen = false; state.notifOpen = false; state.navOpen = false;
  document.body.innerHTML = loginView({ ...o, backend: 'checking' });
  void API.get('/v1/health', 5000).then((d)=>(d as any)?.status==='ok').catch(()=>false).then((ok)=>{ const b=document.getElementById('loginbackend'); if(b){ b.className=`pill ${ok?'ok':'bad'}`; b.innerHTML=`<span class="dot"></span>${ok?'Reachable (health ok)':'Unreachable'}`; } });
  const form = document.getElementById('loginform') as HTMLFormElement;
  (document.getElementById('orgId') as HTMLInputElement)?.focus();
  form.addEventListener('submit', async (e) => {
    e.preventDefault(); if (loginBusy) return;
    const org = (document.getElementById('orgId') as HTMLInputElement).value.trim(); const user = (document.getElementById('userId') as HTMLInputElement).value.trim();
    const pwEl = document.getElementById('password') as HTMLInputElement; const pw = pwEl.value; pwEl.value = ''; const code = (document.getElementById('code') as HTMLInputElement).value.trim();
    if (!org || !user || !pw) { showLogin({ error: 'Enter organization, user and password.' }); return; }
    loginBusy = true; const btn = document.getElementById('loginbtn') as HTMLButtonElement; btn.disabled = true; btn.textContent = 'Signing in…';
    try { await API.login(org, user, pw, code); await startLive(); }
    catch (err) {
      const k = err instanceof API.ApiError ? err.kind : 'invalid';
      const msg = k === 'unauthorized' ? 'Sign-in failed: invalid credentials, or the account is locked or disabled. If you use a second factor, enter a new code; each works once.' : k === 'rate_limited' ? 'Too many sign-in attempts. Wait and try again.' : k === 'network' || k === 'timeout' || k === 'unavailable' ? 'The AIF backend cannot be reached. Check that it is running.' : 'Sign-in failed: unexpected response from the backend.';
      API.clearToken(); showLogin({ error: msg });
    } finally { loginBusy = false; }
  });
  document.getElementById('demobtn')?.addEventListener('click', () => startDemo());
}
async function startLive(){
  await L.start(state.range as RangeKey);
  state.mode = 'live'; L.onSessionExpired((msg)=>showLogin({ message: msg }));
  const s = L.current()!.session; AF.setUser({ userId: s.userId, permissions: s.permissions, secondFactor: s.secondFactor?.active });
  AF.configure({ onChange: () => { if (isLive() && state.route === 'approvals') renderLive(true); }, onSessionEnded: (msg) => showLogin({ message: msg }) });
  L.subscribe(()=>{ if (isLive()) { renderLive(); if (state.route === 'approvals' && AF.isOpen()) void AF.poll(); } });
  shell(); navigate(s.secondFactor?.required && !s.secondFactor.active ? SECOND.id : state.route);   // required and not set up yet: first things first
}
async function signOut(){ L.stop(); await API.logout().catch(()=>{}); showLogin({ message: 'Signed out. The session token was revoked on the backend.' }); }
function startDemo(){ L.stop(); API.clearToken(); state.mode = 'demo'; shell(); navigate('command'); }
setInterval(()=>{ const d = L.current(); if (d && isLive()) updateLiveChrome(d); }, 5000);   // ages the "last update" / stale indicators between polls

/* ---------------- boot ---------------- */
async function boot(){
  let cfg: { liveBackend?: boolean; host?: string } = {};
  try { const r = await fetch('/dashboard-config.json', { cache: 'no-store', credentials: 'same-origin' }); if (r.ok) cfg = await r.json(); else if (r.status === 401) { location.replace('/host/pair'); return; } } catch { /* no config: demo only */ }
  state.backendConfigured = cfg.liveBackend === true;
  hosted = cfg.host === 'local' || cfg.host === 'remote';
  if (hosted) { NAV.push({ id: 'host', label: 'Host & access', icon: 'plug', desc: 'The computer AIF runs on, who can reach it from outside, and what that costs.', built: true }); const tick = async () => { const h = await hostChip(); const el = document.getElementById('hostchip'); if (el && el.innerHTML !== h.html) el.innerHTML = h.html; if (h.down !== hostDown) { hostDown = h.down; const d = L.current(); if (d && isLive()) updateLiveChrome(d); } }; setInterval(() => void tick(), 5000); void tick(); }
  if (state.backendConfigured) showLogin({}); else startDemo();
  (window as any).__AIF_MODE__ = () => state.mode;
  window.dispatchEvent(new Event('aif:ready'));
}
void boot();
