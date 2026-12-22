/**
 * Host runtime v1: the "Host & access" screen. Shown inside the dashboard and alone at /host/ (first setup, or when AIF is down).
 * Everything here comes from the Host Manager's own API (/host/api/*), never from the AIF API, and uses no AIF token.
 * If the host stops answering, the screen says so; the last known values are not shown as current.
 */
import { esc } from './ui.ts';
import { fmtAgo, fmtTime } from './format.ts';

export interface HostStatus { [k: string]: any }
export class HostError extends Error { code: string; constructor(code: string, m: string) { super(m); this.code = code; } }
export async function hostCall(path: string, body?: unknown): Promise<any> {
  let r: Response; try { r = await fetch('/host/api' + path, { method: body === undefined ? 'GET' : 'POST', headers: body === undefined ? {} : { 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), cache: 'no-store', credentials: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(15_000) }); }
  catch { throw new HostError('HOST_OFFLINE', 'The host computer does not answer. It may be off, asleep or offline, or AIF was shut down.'); }
  const j = await r.json().catch(() => null); if (!r.ok || !j?.ok) throw new HostError(j?.error?.code ?? 'HTTP_' + r.status, j?.error?.message ?? `The host answered with an error (${r.status}).`); return j.data;
}
const pill = (tone: string, t: string) => `<span class="pill ${tone}"><span class="dot"></span>${esc(t)}</span>`;
const row = (k: string, v: string, note = '') => `<div class="status-row"><span class="nm">${esc(k)}${note ? `<small class="host-note">${esc(note)}</small>` : ''}</span><span>${v}</span></div>`;
const TONE: Record<string, string> = { online: 'ok', healthy: 'ok', working: 'ok', on: 'ok', starting: 'warn', verifying: 'warn', waiting: 'warn', unhealthy: 'bad', unavailable: 'bad', unreachable: 'bad', failed: 'bad', unsafe: 'bad', offline: 'bad', 'waiting-for-internet': 'warn', stopping: 'warn' };
const WORD: Record<string, string> = { online: 'Online', healthy: 'Working', working: 'Working', on: 'On', off: 'Off', starting: 'Starting', verifying: 'Checking', waiting: 'Restarting', unhealthy: 'Not answering', unavailable: 'Not available', unreachable: 'Not reachable', failed: 'Stopped working', unsafe: 'Not safe to use', offline: 'Offline', stopped: 'Stopped', unknown: 'Not known yet', 'not-checked': 'Not checked', 'waiting-for-internet': 'Waiting for internet', setup: 'Not set up', stopping: 'Shutting down', 'not-connected': 'Not connected' };
const st = (s: string) => pill(TONE[s] ?? 'mut', WORD[s] ?? s);
const list = (x: string[]) => `<ul class="host-list">${x.map((t) => `<li>${esc(t)}</li>`).join('')}</ul>`;
const MODES = [
  { id: 'local', name: 'Local', text: 'Only this computer. Works without internet and without paid hosting.' },
  { id: 'private', name: 'Private remote', text: 'Devices in your own private network, after pairing. There is no public website.' },
  { id: 'public', name: 'Public online', text: 'Anyone can reach the address; only paired devices with an AIF account get in. Works only while this computer is on and connected. The tunnel company carries the traffic.' },
];

export function mountHost(root: HTMLElement, o: { standalone?: boolean } = {}): () => void {
  let timer = 0, alive = true, s: HostStatus | null = null, pick = '', code: { code: string; url: string; expiresAt: number } | null = null, offline = false, notice = '', confirmStop = false;
  root.innerHTML = ['alert', 'state', 'remote', 'devices', 'more', 'log', 'power'].map((x) => `<section data-host="${x}"></section>`).join('');
  const last = new Map<string, string>();
  const put = (id: string, html: string, force = false) => { const el = root.querySelector(`[data-host="${id}"]`) as HTMLElement | null; if (!el || (last.get(id) === html && !force)) return; if (!force && el.contains(document.activeElement) && document.activeElement !== document.body && /INPUT|SELECT/.test(document.activeElement!.tagName)) return; last.set(id, html); el.innerHTML = html; };

  function draw(force = false): void {
    if (offline) { put('alert', `<div class="banner err" role="alert" data-offline><span class="dot"></span><span><b>The host computer does not answer.</b> It may be off, asleep or without internet, or AIF was shut down. ${o.standalone ? 'Start AIF again on that computer.' : ''} This page tries again every few seconds.</span></div>`); }
    else { put('alert', notice ? `<div class="banner stale" role="alert"><span class="dot"></span><span>${esc(notice)}</span></div>` : ''); }
    // Nothing that was true a moment ago is shown as if it still were
    if (offline) { for (const x of ['state', 'remote', 'devices', 'more', 'log', 'power']) put(x, '', true); code = null; return; }
    if (!s) return; const r = s.remote; const local = s.view === 'local'; const mode = r.state === 'off' ? 'local' : r.mode;
    put('state', `<div class="card"><div class="card-head"><h3>${esc(s.headline)}</h3><span>${o.standalone && s.overall === 'online' ? '<a class="chip" href="/">Open AIF</a>' : ''}${st(s.overall)}</span></div>
      ${local ? row('Address on this computer', `<span class="mono">${esc(s.localUrl)}</span>`) + s.services.map((x: any) => row(x.label, st(x.state), x.state === 'healthy' ? (x.restarts ? `restarted ${x.restarts} time(s) since AIF was started` : '') : x.detail)).join('') + row('Database', st(s.database.state), s.database.state === 'healthy' ? 'On this computer only; it has no network address' : s.database.detail) + row('Internet', st(s.internet.state), s.internet.state === 'offline' ? 'AIF keeps working on this computer' : '') : ''}
      <div class="host-modes" role="list">${MODES.map((m) => `<div role="listitem" class="host-mode${m.id === mode ? ' on' : ''}" data-mode="${m.id}"><b>${m.name}</b>${m.id === mode ? '<span class="pill ok">In use</span>' : ''}<p>${m.text}</p></div>`).join('')}</div></div>`, force);
    put('remote', r.state === 'off' ? (local ? drawOff() : '') : drawOn(r, local), force);
    put('devices', local && r.state !== 'off' ? drawDevices() : '', force);
    put('more', local ? `<div class="grid cols-2"><div class="card"><div class="card-head"><h3>Connections</h3></div>${s.integrations.map((i: any) => row(i.name, st(i.state), i.note)).join('')}</div>
      <div class="card" id="hostcosts"><div class="card-head"><h3>What this costs</h3><span class="muted">prices checked ${esc(s.costsCheckedOn)}</span></div>${s.costs.map((c: any) => row(c.item, `<b>${esc(c.amount)}</b>`, c.note)).join('')}
      <details><summary>Calculate electricity</summary><form id="costform" class="host-form"><label>Watts<input name="watts" type="number" min="0" max="5000" step="any" value="${s.settings.cost.watts || ''}"></label><label>Hours a day<input name="hoursPerDay" type="number" min="0" max="24" step="any" value="${s.settings.cost.hoursPerDay || ''}"></label><label>Price per kWh<input name="pricePerKwh" type="number" min="0" step="any" value="${s.settings.cost.pricePerKwh || ''}"></label><label>Currency<input name="currency" maxlength="3" value="${esc(s.settings.cost.currency)}"></label><label class="host-check"><input name="commercialUse" type="checkbox" ${s.settings.cost.commercialUse ? 'checked' : ''}> I use AIF for business</label><button class="chip" type="submit">Save</button></form></details></div></div>` : '', force);
    put('log', local ? `<div class="card"><div class="card-head"><h3>What happened on this host</h3></div><div class="host-log" tabindex="0" aria-label="Host log">${s.recovery.map((l: any) => `<div class="${esc(l.level)}"><time>${esc(fmtTime(l.at))}</time><span>${esc(l.text)}</span></div>`).join('') || '<p class="muted">Nothing yet.</p>'}</div></div>` : '', force);
    put('power', local ? `<div class="host-power"><button class="chip" data-act="restart">Restart AIF</button>${confirmStop ? '<span>Shut AIF down? Agents that use it will be refused until it runs again.</span><button class="chip host-danger" data-act="stop-yes">Shut down</button><button class="chip" data-act="stop-no">Keep running</button>' : '<button class="chip" data-act="stop">Shut down AIF</button>'}</div>` : '', force);
  }
  function drawOff(): string {
    const p = s!.providers.find((x: any) => x.id === pick);
    const opt = (x: any) => `<label class="host-opt${x.id === pick ? ' on' : ''}"><input type="radio" name="prov" value="${x.id}" ${x.id === pick ? 'checked' : ''}><span><b>${esc(x.label)}</b><small>${x.permanence === 'temporary' ? 'temporary address' : 'address stays the same'} · ${x.installed ? 'program found' : `needs ${esc(x.program)}, not installed`}</small></span></label>`;
    return `<div class="card" id="hostremote"><div class="card-head"><h3>Open AIF from another device</h3>${st('off')}</div><p class="muted">Remote access is optional and always starts switched off.</p>
      <div class="host-cols"><fieldset><legend>Private: your own network</legend>${s!.providers.filter((x: any) => x.mode === 'private').map(opt).join('')}</fieldset><fieldset><legend>Public: an internet address</legend>${s!.providers.filter((x: any) => x.mode === 'public').map(opt).join('')}</fieldset></div>
      ${p ? `<div class="host-explain"><div><b>You need</b>${list(p.needs)}</div><div><b>Know before you turn it on</b>${list([...p.risks, 'It works only while this computer is on, awake and connected', p.seesTraffic ? 'Do not use it for data the tunnel company must not be able to see' : 'The tunnel company passes the traffic on without being able to read it'])}</div></div>
      <p>Cost: <b>${esc(p.cost.amount)}</b>. ${esc(p.cost.note)}.</p>
      ${p.id === 'cloudflare-named' ? `<form id="namedform" class="host-form"><label>Your host name<input name="hostname" placeholder="aif.example.com" value="${esc(s!.settings.remote.hostname)}"></label><label>Remote port<input name="remotePort" type="number" min="1024" max="65535" value="${s!.settings.remotePort || ''}" placeholder="4183"></label><button class="chip" type="submit">Save</button></form>` : ''}
      <form id="onform" class="host-form"><label>Turn off by itself after<select name="hours">${[1, 4, 8, 24, 72].filter((h) => h <= s!.settings.remote.maxHours).map((h) => `<option value="${h}">${h} hour${h > 1 ? 's' : ''}</option>`).join('')}</select></label><label class="host-check"><input type="checkbox" name="understood"> I have read this and want to turn on ${p.mode} access</label><button class="btn-primary" type="submit" ${p.installed && s!.overall === 'online' ? '' : 'disabled'}>Turn on remote access</button></form>${!p.installed ? `<p class="host-why">Install ${esc(p.program)} on this computer first, then come back to this page. AIF does not download it for you.</p>` : s!.overall !== 'online' ? '<p class="host-why">AIF must be running normally first.</p>' : ''}` : ''}</div>`;
  }
  function drawOn(r: any, local: boolean): string {
    return `<div class="card accent" id="hostremote"><div class="card-head"><h3>${r.mode === 'public' ? 'Public online access' : 'Private remote access'}</h3>${r.state === 'online' && !r.usable ? st('unavailable') : st(r.state)}</div>
      ${r.url ? `<div class="host-url"><span class="mono" id="hosturl">${esc(r.url)}</span>${pill(r.permanence === 'temporary' ? 'warn' : 'info', r.permanence === 'temporary' ? 'Temporary address' : 'Address stays the same')}</div>` : ''}
      <p>${esc(r.detail)}.${r.expiresAt ? ` Turns off by itself at ${esc(fmtTime(r.expiresAt))}.` : ''}${r.verifiedAt ? ` Last checked ${esc(fmtAgo(r.verifiedAt))}.` : ''}</p>
      <div class="host-power">${r.url && r.usable && local ? `<a class="chip" href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">Open in a new window</a><button class="chip" data-act="copy">Copy address</button>` : ''}<button class="chip host-danger" data-act="off">Turn off remote access now</button>${local ? '' : '<button class="chip" data-act="unpair">Sign this device out</button>'}</div></div>`;
  }
  function drawDevices(): string {
    if (code && code.expiresAt < Date.now()) code = null;
    return `<div class="card"><div class="card-head"><h3>Devices</h3></div>
      ${code ? `<div class="host-code" role="status"><p>On the other device, open <span class="mono">${esc(code.url)}</span> and type this code. It works once, until ${esc(fmtTime(code.expiresAt))}.</p><output class="mono">${esc(code.code.slice(0, 5))} ${esc(code.code.slice(5))}</output><button class="chip" data-act="codeoff">Cancel code</button></div>` : `<form id="pairform" class="host-form"><label>Name of the device<input name="name" maxlength="60" placeholder="My phone" required></label><button class="chip" type="submit">Create pairing code</button></form>`}
      ${s!.devices.filter((d: any) => d.active).map((d: any) => row(d.name, `<button class="chip" data-revoke="${esc(d.id)}">Remove</button>`, `last seen ${fmtAgo(d.lastSeenAt)}, access ends ${fmtTime(d.expiresAt)}`)).join('') || '<p class="muted">No device is paired. After pairing, the AIF sign-in is still required.</p>'}</div>`;
  }
  async function act(f: () => Promise<unknown>): Promise<void> { notice = ''; try { await f(); } catch (e) { notice = (e as Error).message; } await poll(true); }
  async function poll(force = false): Promise<void> {
    clearTimeout(timer);
    try { s = await hostCall('/status'); offline = false; } catch (e) { const c = (e as HostError).code; if (c === 'OWNER_ONLY' || c === 'DEVICE_NOT_PAIRED') { s = null; root.innerHTML = `<div class="card"><h3>${c === 'OWNER_ONLY' ? 'Open AIF with its launcher to use this page' : 'This device no longer has access'}</h3><p class="muted">${esc((e as Error).message)}.</p></div>`; return; } offline = true; }
    if (!alive) return; draw(force); timer = window.setTimeout(() => void poll(), 3000);
  }
  const onClick = (e: Event) => {
    const b = (e.target as HTMLElement).closest('[data-act],[data-revoke]') as HTMLElement | null; if (!b) return; const a = b.dataset.act;
    if (b.dataset.revoke) void act(() => hostCall('/device/revoke', { id: b.dataset.revoke }));
    else if (a === 'off') void act(async () => { code = null; await hostCall('/remote/off', {}); });
    else if (a === 'restart') void act(() => hostCall('/restart', {})); else if (a === 'stop' || a === 'stop-no') { confirmStop = a === 'stop'; draw(true); } else if (a === 'stop-yes') void act(async () => { confirmStop = false; await hostCall('/shutdown', {}); });
    else if (a === 'copy') void navigator.clipboard?.writeText(s?.remote.url ?? '').then(() => { b.textContent = 'Copied'; }).catch(() => { b.textContent = 'Select and copy the address'; });
    else if (a === 'codeoff') void act(async () => { code = null; await hostCall('/pair/cancel', {}); });
    else if (a === 'unpair') void act(() => hostCall('/unpair', {}));
  };
  const onChange = (e: Event) => { const t = e.target as HTMLInputElement; if (t.name === 'prov') { pick = t.value; draw(true); (root.querySelector(`[name=prov][value="${pick}"]`) as HTMLElement | null)?.focus(); } };
  const onSubmit = (e: Event) => {
    e.preventDefault(); const f = e.target as HTMLFormElement; const v = new FormData(f); const n = (k: string) => Number(v.get(k) || 0);
    if (f.id === 'onform') { if (!v.get('understood')) { notice = 'Tick the box to confirm that you have read what this mode does.'; draw(); return; } void act(() => hostCall('/remote/on', { provider: pick, hours: n('hours'), understood: true })); }
    else if (f.id === 'pairform') void act(async () => { code = await hostCall('/pair/new', { name: String(v.get('name') ?? '') }); });
    else if (f.id === 'costform') void act(() => hostCall('/settings', { cost: { watts: n('watts'), hoursPerDay: n('hoursPerDay'), pricePerKwh: n('pricePerKwh'), currency: String(v.get('currency') ?? '').toUpperCase(), commercialUse: !!v.get('commercialUse') } }));
    else if (f.id === 'namedform') void act(() => hostCall('/settings', { remotePort: n('remotePort'), remote: { hostname: String(v.get('hostname') ?? '').trim().toLowerCase() } }));
  };
  root.addEventListener('click', onClick); root.addEventListener('change', onChange); root.addEventListener('submit', onSubmit);
  void poll(true);
  return () => { alive = false; clearTimeout(timer); root.removeEventListener('click', onClick); root.removeEventListener('change', onChange); root.removeEventListener('submit', onSubmit); };
}
/** One line for the dashboard's top bar: says when AIF is reachable from outside, and when the host stops answering. */
export async function hostChip(): Promise<{ html: string; down: boolean }> {
  try { const s = await hostCall('/status'); const r = s.remote; if (r.state === 'off') return { html: '', down: false }; return { down: false, html: `<span class="conn ${r.usable ? 'live' : 'stale'}" role="status" title="${esc(r.url)}">${r.mode === 'public' ? 'PUBLIC' : 'PRIVATE'} ACCESS · ${esc((r.usable ? 'on' : WORD[r.state] ?? r.state).toUpperCase())}</span>` }; }
  catch (e) { const down = (e as HostError).code === 'HOST_OFFLINE'; return { down, html: down ? '<span class="conn disc" role="status">HOST NOT ANSWERING</span>' : '' }; }
}
