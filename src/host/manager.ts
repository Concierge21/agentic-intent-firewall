/**
 * Host Manager: starts AIF on the owner's computer, watches it, brings it back safely, and turns remote access on and off.
 *
 * Order at start: lock -> host records -> front door -> database health check -> API server -> dashboard server -> reconcile -> browser.
 * What it reports is what its last checks showed. "Online" always means: AIF answered a health check a few seconds ago; for the
 * remote address: a request sent out through the tunnel came back from THIS computer with the right answer.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { HostConfigError, PROVIDER_IDS, ensureDirs, isSetUp, loadConfig, parseConfig, writePrivate } from './config.ts';
import type { HostConfig, Paths, ProviderId } from './config.ts';
import { waitLock } from './lock.ts';
import type { Lock } from './lock.ts';
import { HostLogs } from './logs.ts';
import { Service, TIMING, baseEnv } from './service.ts';
import type { Timing } from './service.ts';
import { Connectivity, probeInternet } from './connectivity.ts';
import { OfflineQueue, receiverOf, sendAlert } from './queue.ts';
import { originOf, withPermit } from '../netguard.ts';
import { alertRecord } from '../notification-boundary.ts';
import type { AlertRecord, HostAlert } from '../notification-boundary.ts';
import { Devices } from './devices.ts';
import { Gate, OWNER_COOKIE, pingAnswer } from './gate.ts';
import type { ApiCall, ApiReply } from './gate.ts';
import { PROVIDERS, ProviderProblem, findBinary } from './providers.ts';
import type { Provider } from './providers.ts';
import { costs, CHECKED_ON } from './costs.ts';
import type { DbHealth } from './db-task.ts';
import { restrictToOwner } from '../platform.ts';
import { passwordProblem } from '../auth/password.ts';
import { ID_RE } from '../auth/admin-auth.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const at = (p: string) => path.join(ROOT, p);
export type Phase = 'starting' | 'setup' | 'running' | 'blocked' | 'stopping';
export type RemoteState = 'off' | 'starting' | 'verifying' | 'online' | 'unreachable' | 'waiting-for-internet' | 'failed';
export interface HostOptions {
  paths: Paths; openBrowser?: (url: string) => void; echo?: boolean; timing?: Partial<Timing>;
  internetProbe?: () => Promise<boolean>; internetEveryMs?: number;
  /** Test hook: how the "does the public address really lead here" request is sent. Default: normal HTTPS with certificate checks. */
  probeRemote?: (url: string) => Promise<any>; remoteProbeMs?: number; remoteStartMs?: number; /** how long after the start the internal agents run for the first time */ agentsFirstMs?: number; onExit?: (code: number) => void;
}
interface Remote { state: RemoteState; provider: Provider | null; url: string; verifiedAt: number; expiresAt: number; detail: string; since: number; misses: number }
const OFF = (detail = 'Remote access is off'): Remote => ({ state: 'off', provider: null, url: '', verifiedAt: 0, expiresAt: 0, detail, since: Date.now(), misses: 0 });
const err = (status: number, code: string, message: string): ApiReply => ({ status, error: { code, message } });
const same = (a: string, b: string) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && timingSafeEqual(x, y); };
export class AlreadyRunning extends Error {}

/** One of the fixed connections of this program; every other one is refused (closeProcess in main.ts). */
function permitted<T>(url: string, fn: () => T): T { const o = originOf(url), i = o.lastIndexOf(':'); return withPermit(o.slice(0, i), Number(o.slice(i + 1)), fn); }
export class HostManager {
  readonly o: HostOptions; readonly p: Paths; cfg!: HostConfig; phase: Phase = 'starting'; blocked = ''; readonly instance = 'host_' + randomBytes(6).toString('hex'); readonly startedAt = Date.now();
  logs!: HostLogs; gate!: Gate; devices!: Devices; queue!: OfflineQueue; net!: Connectivity; backend!: Service; dashboard!: Service; tunnel?: Service;
  remote: Remote = OFF(); db: { state: 'unknown' | 'healthy' | 'unsafe'; detail: string; checkedAt: number; executions?: DbHealth['executions'] } = { state: 'unknown', detail: 'not checked yet', checkedAt: 0 };
  private lock?: Lock; private t: Timing; private control = randomBytes(32).toString('hex'); private gateToken = randomBytes(32).toString('hex'); private launch = new Map<string, number>(); private owners = new Map<string, number>();
  private tick?: NodeJS.Timeout; private lastTick = Date.now(); private fullCheck = false; private busy = false; private remoteTimer?: NodeJS.Timeout; private remoteEpoch = 0; private announced = false; private resumed = false; private stopped?: Promise<void>;
  constructor(o: HostOptions) { this.o = o; this.p = o.paths; this.t = { ...TIMING, ...o.timing }; }

  /* ---------------- start and stop ---------------- */
  async start(): Promise<void> {
    ensureDirs(this.p); const acl = restrictToOwner(this.p.home); if (acl) throw new HostConfigError(acl);
    this.lock = (await waitLock(this.p.at('host.lock'), 2000)) ?? undefined;   // a copy that was just killed may hold it a moment longer
    if (!this.lock) throw new AlreadyRunning('AIF is already running on this computer');
    try {
      this.cfg = loadConfig(this.p); this.logs = new HostLogs(this.p, this.o.echo ?? true);
      const j = this.logs.journal.verify(); if (!j.ok) this.logs.note('error', `The host journal does not verify (${j.reason}). Older host records may have been changed`);
      this.devices = new Devices(this.p.at('devices.db'), this.logs.secret); this.queue = new OfflineQueue(this.p.at('queue.db'));
      this.fullCheck = fs.existsSync(this.p.at('running'));
      if (this.fullCheck) { this.logs.note('warn', 'AIF was not shut down normally last time (power loss, crash or forced stop). Running the full database check'); if (isSetUp(this.p)) this.alert('aif.host.unclean_restart', 'AIF restarted after an unexpected stop'); }
      else this.logs.note('info', 'Starting AIF on this computer');
      writePrivate(this.p.at('running'), new Date().toISOString() + '\n');
      this.services();
      this.gate = new Gate({ publicDir: at('dashboard/public'), gateToken: this.gateToken, instanceSecret: this.control, devices: this.devices, logs: this.logs, dashboardPort: () => (this.ready() ? Number(this.dashboard.readyValue) : null), unavailable: () => this.headline(), api: (c) => this.api(c),
        isOwner: (c) => { const e = c ? this.owners.get(c) : undefined; return !!e && e > Date.now(); }, isControl: (h) => typeof h === 'string' && same(h, this.control) });
      const port = await this.gate.openLocal(this.cfg.port); if (port !== this.cfg.port && this.cfg.port !== 0) this.logs.note('warn', `Port ${this.cfg.port} is used by another program, so AIF opened on port ${port}`);
      writePrivate(this.p.at('control.json'), JSON.stringify({ instance: this.instance, pid: process.pid, port, secret: this.control }));
      this.net = new Connectivity({ enabled: this.cfg.connectivity.enabled, everyMs: this.o.internetEveryMs ?? 20_000, probe: this.o.internetProbe ?? (() => probeInternet(this.cfg.connectivity.probes)), onChange: (s, from) => this.onInternet(s, from) }); this.net.start();
      this.planBackup(); this.planAgents(); this.lastTick = Date.now(); this.tick = setInterval(() => this.onTick(), 1000);
    } catch (e) { await this.release(); throw e; }
    if (isSetUp(this.p)) await this.bring(); else { this.phase = 'setup'; this.logs.note('info', 'First start: create your administrator account in the browser'); this.openOwner('/host/'); }
  }
  url(): string { return `http://127.0.0.1:${this.gate.localPort()}`; }
  private services(): void {
    let port = '0', served = '';               // the engine keeps its port across restarts, so the dashboard server still finds it
    const note = (s: Service, from: string) => {
      if (s === this.backend && s.state === 'healthy') { port = s.readyValue; if (served && served !== port && this.phase !== 'stopping') void this.dashboard.stop().then(() => (this.phase !== 'stopping' ? this.dashboard.start() : undefined)); }
      if (s === this.backend && s.state === 'waiting' && from === 'starting') port = '0';          // the old port may have been taken: use any free one
      if (s.state === 'healthy') { this.logs.note('info', s.restarts && from !== 'unhealthy' ? `${s.spec.label} is running again` : `${s.spec.label} is running`); if (this.ready()) this.onReady(); }
      else if (s.state === 'unhealthy' || s.state === 'waiting') this.logs.note('warn', `${s.spec.label}: ${s.detail}`);
      else if (s.state === 'failed') { this.logs.note('error', `${s.spec.label}: ${s.detail}`); this.alert('aif.service.failed', s.spec.name === 'dashboard' ? 'Dashboard could not be kept running' : 'AIF engine could not be kept running'); this.openOwnerOnce(); }
    };
    const http200 = async (url: string, ms: number, headers: Record<string, string> = {}) => { const r = await permitted(url, () => fetch(url, { signal: AbortSignal.timeout(ms), headers })); const b: any = await r.json(); return r.status === 200 && b; };
    this.backend = new Service({ name: 'backend', label: 'AIF engine', lockFile: this.p.at('backend.lock'), onChange: note, gate: () => this.checkDb(),
      command: () => ({ target: at('src/server-main.ts'), args: [], env: { AIF_DB_PATH: this.p.db, AIF_ANCHOR_DIR: this.p.anchors, AIF_SIGNING_KEY_FILE: this.p.signingKey, AIF_KEYRING_DIR: this.p.keyring, AIF_HTTP_HOST: '127.0.0.1', AIF_HTTP_PORT: port, AIF_TRUST_PROXY: '127.0.0.1', AIF_REQUIRE_SECOND_FACTOR: this.cfg.requireSecondFactor ? '1' : '0', ...(this.cfg.legacyAgentKeysUntil && Date.parse(this.cfg.legacyAgentKeysUntil) > Date.now() ? { AIF_LEGACY_AGENT_KEYS_UNTIL: this.cfg.legacyAgentKeysUntil } : {}), ...(this.cfg.remoteAgents.length ? { AIF_REMOTE_AGENTS: this.cfg.remoteAgents.join(',') } : {}), ...(fs.existsSync(this.p.at('development-exception.json')) ? { AIF_DEVELOPMENT_EXCEPTION_FILE: this.p.at('development-exception.json') } : {}), ...(process.platform === 'linux' && this.p.at('engine.sock').length < 100 ? { AIF_ENGINE_SOCKET: this.p.at('engine.sock') } : {}), ...(fs.existsSync(this.p.connectors) ? { AIF_CONNECTORS_FILE: this.p.connectors } : {}) } }),
      ready: (l) => { try { const j = JSON.parse(l); return j.event === 'listening' ? String(j.port) : null; } catch { return null; } },
      probe: async (port, ms) => (await http200(`http://127.0.0.1:${port}/v1/health`, ms))?.data?.status === 'ok' }, this.t);
    this.dashboard = new Service({ name: 'dashboard', label: 'Dashboard', lockFile: this.p.at('dashboard.lock'), onChange: note,
      command: () => { served = port; return { target: at('dashboard/serve.mjs'), args: ['0'], env: { AIF_API_URL: `http://127.0.0.1:${port}`, AIF_DASHBOARD_GATE_TOKEN: this.gateToken, AIF_DASHBOARD_LOG: '0' } }; },
      ready: (l) => /AIF Command Center → http:\/\/127\.0\.0\.1:(\d+)/.exec(l)?.[1] ?? null,
      probe: async (port, ms) => (await http200(`http://127.0.0.1:${port}/dashboard-config.json`, ms, { 'x-aif-gate': this.gateToken }))?.liveBackend === true }, this.t);
  }
  /** Database gate, run before EVERY start of the engine. Full check after an unexpected stop, quick check otherwise. */
  private async checkDb(): Promise<string | null> {
    const h = await this.dbTask(['check', this.fullCheck ? 'full' : 'quick']); this.db = { state: h.ok ? 'healthy' : 'unsafe', detail: h.detail, checkedAt: Date.now(), executions: h.executions };
    if (!h.ok) { this.logs.note('error', `AIF was not started because the database is not safe to use: ${h.detail}`); this.phase = 'blocked'; this.blocked = `The database is not safe to use: ${h.detail}`; return `database not safe: ${h.detail}`; }
    this.logs.note('info', `Database checked (${h.mode}): ${h.detail}`); this.fullCheck = false; return null;
  }
  private dbTask(args: string[], input?: unknown): Promise<DbHealth> {
    return new Promise((ok) => {
      const k = spawn(process.execPath, ['--no-warnings', at('src/host/db-task.ts'), ...args], { env: { ...baseEnv(), AIF_HOME: this.p.home }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true }); let o = '', e = '';
      k.stdout.on('data', (d) => (o += d)); k.stderr.on('data', (d) => (e = (e + d).slice(-500))); k.on('error', (x) => (e = x.message)); k.stdin.on('error', () => { /* reported below */ });
      k.on('close', () => { try { ok(JSON.parse(o.trim().split('\n').pop()!)); } catch { ok({ ok: false, mode: args[1] ?? '', detail: `the check did not finish${e ? ': ' + e.trim().split('\n').pop()!.slice(0, 200) : ''}` }); } });
      k.stdin.end(input === undefined ? '' : JSON.stringify(input));
    });
  }
  private nextBackup = 0; backup: { state: 'never' | 'ok' | 'failed'; at: number; detail: string; file?: string } = { state: 'never', at: 0, detail: 'no automatic backup yet' }; private backingUp?: Promise<void>;
  /** Reads when the last good backup was made, so a restart neither skips one nor makes an extra one. */
  private planBackup(): void { try { const x = JSON.parse(fs.readFileSync(this.p.at('last-backup.json'), 'utf8')); if (Number.isFinite(x.at) && x.at <= Date.now() && fs.existsSync(x.file)) { this.backup = { state: 'ok', at: x.at, detail: String(x.detail), file: x.file }; this.nextBackup = x.at + this.cfg.backup.everyHours * 3_600_000; } } catch { /* none yet: due now */ } }
  backupNow(): Promise<void> {
    return (this.backingUp ??= (async () => {
      this.nextBackup = Date.now() + 3_600_000;                                    // after a failure: again in an hour
      const r = (await this.dbTask(['backup', this.cfg.backup.folder || this.p.backups])) as DbHealth & { file?: string }; const at = Date.now();
      if (r.ok) { this.backup = { state: 'ok', at, detail: r.detail, file: r.file }; writePrivate(this.p.at('last-backup.json'), JSON.stringify({ at, file: r.file, detail: r.detail }) + '\n'); this.nextBackup = at + this.cfg.backup.everyHours * 3_600_000; this.logs.note('info', `Automatic backup made: ${r.file}`); }
      else { this.backup = { ...this.backup, state: 'failed', detail: r.detail }; this.logs.note('error', `The automatic backup failed: ${r.detail}. AIF tries again in an hour`); this.alert('aif.backup.failed', 'The automatic backup failed'); }
    })().catch(() => { this.backup = { ...this.backup, state: 'failed', detail: 'the result could not be recorded' }; }).finally(() => { this.backingUp = undefined; }));
  }
  private nextAgents = 0; private cycle?: ChildProcess; private cycling?: Promise<void>;
  internal: { state: 'never' | 'ok' | 'attention' | 'failed' | 'unavailable'; at: number; detail: string; needsYou: string[] } = { state: 'never', at: 0, detail: 'not run yet', needsYou: [] };
  private planAgents(): void { try { const x = JSON.parse(fs.readFileSync(this.p.at('last-agents.json'), 'utf8')); if (Number.isFinite(x.at) && x.at <= Date.now()) { this.internal = { state: x.state, at: x.at, detail: String(x.detail), needsYou: x.needsYou ?? [] }; this.nextAgents = x.at + this.cfg.agents.everyHours * 3_600_000; } } catch { /* never run */ } this.nextAgents = Math.max(this.nextAgents, Date.now() + this.agentsFirstMs); }
  private get agentsFirstMs(): number { return this.o.agentsFirstMs ?? 60_000; }
  /** One cycle of AIF's five internal agents, each without network. One that fails does not stop the others, and none of them can stop AIF. */
  runAgents(): Promise<void> {
    return (this.cycling ??= (async () => {
      this.nextAgents = Date.now() + 3_600_000;                                    // after a failure: again in an hour
      const end = (state: typeof this.internal.state, detail: string, needsYou: string[] = []) => { this.internal = { state, at: Date.now(), detail, needsYou }; };
      if (process.platform !== 'linux') { this.nextAgents = Infinity; return end('unavailable', 'the internal agents need Linux: only there AIF can start them without network'); }
      const prep = (await this.dbTask(['agents'])) as DbHealth & { file?: string }; if (!prep.ok) { end('failed', prep.detail); this.logs.note('error', `The internal agents could not start: ${prep.detail}`); this.alert('aif.agents.failed', 'The internal agents could not start'); return; }
      if (this.phase === 'stopping') return;
      const r = await new Promise<{ code: number | null; out: string; err: string }>((ok) => {
        const k = (this.cycle = spawn(process.execPath, ['--no-warnings', at('src/host/child.ts'), this.p.at('agents.lock'), at('src/ops/cycle.ts'), '--config', prep.file!], { env: baseEnv(), stdio: ['ignore', 'pipe', 'pipe', 'ipc'], windowsHide: true })); let out = '', err = ''; const t = setTimeout(() => k.kill('SIGKILL'), 45 * 60_000);
        k.stdout!.on('data', (d) => (out += d)); k.stderr!.on('data', (d) => (err = (err + d).slice(-2000))); k.on('error', (e) => (err += e.message)); k.on('close', (code) => { clearTimeout(t); this.cycle = undefined; ok({ code, out, err }); });
      });
      if ((this.phase as Phase) === 'stopping') return;
      let v: { reports: Array<{ ok: boolean; role: string }>; needsHuman: string[] } | undefined; try { v = JSON.parse(r.out); } catch { /* reported below */ }
      if (!v || (r.code !== 0 && r.code !== 1)) { const why = r.err.trim().split('\n').pop()?.slice(0, 200) || `ended with code ${r.code}`; end('failed', why); this.logs.note('error', `The cycle of the internal agents failed: ${why}. AIF tries again in an hour`); this.alert('aif.agents.failed', 'The cycle of the internal agents failed'); return; }
      const n = v.needsHuman.length; end(n ? 'attention' : 'ok', `${v.reports.filter((x) => x.ok).length} of ${v.reports.length} runs in order${n ? `; ${n} point(s) need you` : ''}`, v.needsHuman.map((x) => String(x).slice(0, 300)).slice(0, 20));
      writePrivate(this.p.at('last-agents.json'), JSON.stringify(this.internal) + '\n'); this.nextAgents = Date.now() + this.cfg.agents.everyHours * 3_600_000;
      this.logs.note(n ? 'warn' : 'info', `Internal agents: ${this.internal.detail}`); for (const x of this.internal.needsYou) this.logs.note('warn', `Needs you: ${x}`); if (n) this.alert('aif.agents.attention', 'The internal agents need you');
    })().catch((e) => { this.internal = { ...this.internal, state: 'failed', detail: (e as Error).message.slice(0, 200) }; }).finally(() => { this.cycling = undefined; }));
  }
  private async bring(): Promise<void> {
    this.phase = 'starting'; this.blocked = ''; this.announced = false;
    await this.backend.start(); if (!(await this.until(() => this.backend.state === 'healthy' || this.backend.state === 'failed', 180_000)) || this.backend.state === 'failed') { if (this.phase === 'starting') { this.phase = 'blocked'; this.blocked = `${this.backend.spec.label}: ${this.backend.detail}`; } this.openOwnerOnce(); return; }
    await this.dashboard.start(); if (!(await this.until(() => this.dashboard.state === 'healthy' || this.dashboard.state === 'failed', 180_000)) || this.dashboard.state === 'failed') { this.phase = 'blocked'; this.blocked = `${this.dashboard.spec.label}: ${this.dashboard.detail}`; this.openOwnerOnce(); }
  }
  private async until(f: () => boolean, ms: number): Promise<boolean> { const end = Date.now() + ms; while (!f()) { if (Date.now() > end || this.phase === 'stopping') return false; await new Promise((r) => setTimeout(r, 50)); } return true; }
  /** Both parts answered a check a few seconds ago. */
  ready(): boolean { return this.phase !== 'stopping' && this.phase !== 'setup' && this.backend.fresh() && this.dashboard.fresh(); }
  private onReady(): void {
    if (this.phase === 'starting' || this.phase === 'blocked') { this.phase = 'running'; this.blocked = ''; }
    const ex = this.exception(); if (ex) { this.logs.security('isolation-weakened', { until: ex.until, agents: ex.agents.length }); this.logs.note('warn', `Agents: ${this.agents(ex)}`); this.alert('aif.isolation.weakened', 'Agents may act without isolation'); }
    if (this.announced) return; this.announced = true;
    const x = this.db.executions; if (x && x.unknown + x.executing > 0) this.logs.note('warn', `${x.unknown + x.executing} earlier operation(s) have an unknown or unfinished outcome. AIF will not repeat them: check the outside system, then settle them in AIF`);
    this.logs.note('info', `AIF is ready at ${this.url()}`); this.openOwner('/'); void this.drain();
    const f = this.p.at('remote-wanted'); if (!this.resumed && fs.existsSync(f)) { this.resumed = true; let id = ''; try { id = fs.readFileSync(f, 'utf8').trim(); } catch { /* none */ }
      if (this.cfg.remote.resumeAfterRestart && PROVIDER_IDS.includes(id as ProviderId)) { this.logs.note('info', 'Turning remote access back on, as you chose in the settings'); void this.enableRemote(id as ProviderId, this.cfg.remote.maxHours); } else { fs.rmSync(f, { force: true }); this.logs.note('info', 'Remote access stays off after a restart. Turn it on again when you need it'); } }
  }
  private onTick(): void {
    const now = Date.now(); const gap = now - this.lastTick; this.lastTick = now;
    if (gap > 15_000) {                                                          // the computer slept: nothing known before is current
      this.logs.note('warn', `This computer was asleep or stopped for about ${Math.round(gap / 1000)} s. Checking everything again`);
      this.backend.recheck(); this.dashboard.recheck(); void this.net.check(); if (this.remote.state === 'online') this.setRemote('verifying', 'Checking the address again after sleep');
    }
    if (this.remote.provider && this.remote.expiresAt && now > this.remote.expiresAt) void this.disableRemote('The time you set for remote access is over', 'host');
    for (const m of [this.launch, this.owners]) for (const [k, e] of m) if (e < now) m.delete(k);
    if (now % 30_000 < 1000) void this.drain();
    if (this.phase === 'running' && this.cfg.backup.everyHours > 0 && now >= this.nextBackup) void this.backupNow();
    if (this.phase === 'running' && this.cfg.agents.everyHours > 0 && now >= this.nextAgents) void this.runAgents();
  }
  private onInternet(s: string, from: string): void {
    if (s === 'offline') { this.logs.note('warn', 'No internet connection. AIF keeps working on this computer; remote access and alerts wait'); if (this.remote.provider) this.setRemote('waiting-for-internet', 'No internet connection'); }
    else if (s === 'online' && from !== 'unknown') { this.logs.note('info', 'The internet connection is back'); this.queue.dueNow(); void this.drain(); if (this.remote.provider && this.tunnel) { if (this.tunnel.state === 'failed') void this.tunnel.start(); this.scheduleRemote(0); } }
  }
  shutdown(why: string, code = 0): Promise<void> {
    return (this.stopped ??= (async () => {
      this.phase = 'stopping'; this.logs.note('info', `Shutting down (${why})`); clearInterval(this.tick); this.net.stop();
      const wanted = this.remote.provider?.id; await this.disableRemote('AIF is shutting down', 'host', true); if (wanted && this.cfg.remote.resumeAfterRestart) writePrivate(this.p.at('remote-wanted'), wanted);
      if (this.cycle?.connected) this.cycle.send('stop'); await this.cycling;
      await this.backingUp; await this.dashboard.stop(); await this.backend.stop(); this.logs.note('info', 'AIF is stopped. Your data is saved');
      fs.rmSync(this.p.at('running'), { force: true }); await this.release(); this.o.onExit?.(code);
    })());
  }
  private async release(): Promise<void> { clearInterval(this.tick); this.net?.stop(); await this.gate?.close(); this.devices?.close(); this.queue?.close(); this.logs?.close(); if (this.lock) { fs.rmSync(this.p.at('control.json'), { force: true }); this.lock.release(); this.lock = undefined; } }
  private async restart(): Promise<void> { if (this.busy) return; this.busy = true; try { this.logs.note('info', 'Restarting AIF at your request'); await this.dashboard.stop(); await this.backend.stop(); await this.bring(); } finally { this.busy = false; } }

  /* ---------------- browser and owner session ---------------- */
  launchUrl(to: string): string { const c = randomBytes(24).toString('base64url'); this.launch.set(c, Date.now() + 120_000); return `${this.url()}/host/#open=${c}${to === '/' ? '&to=app' : ''}`; }
  private opened = false;
  private openOwner(to: string): void { if (this.opened && to !== '/') return; if (this.opened) return; this.opened = true; if (this.cfg.openBrowser) this.o.openBrowser?.(this.launchUrl(to)); }
  private openOwnerOnce(): void { this.openOwner('/host/'); }

  /* ---------------- alerts (the only user of the offline queue) ---------------- */
  private alert(type: HostAlert['type'], text: HostAlert['text']): void {
    if (!this.cfg.alerts.webhookUrl) return; const payload = { type, text };
    try { this.queue.add('alert.webhook', payload, receiverOf(this.cfg.alerts.webhookUrl)); } catch { this.alertEnded(alertRecord({ payload, reason: 'NOT_QUEUED', now: Date.now() })); }
    void this.drain();
  }
  /** R04: an alert nobody will get stands in the journal and in the owner's list, without a word of what was in it. */
  private alertEnded(r: AlertRecord): void { this.logs.security('alert-ended', { ...r }); this.logs.note('warn', `An alert ${r.outcome === 'UNKNOWN' ? 'may not have arrived' : 'was not delivered'} (${r.category}, ${r.reason})`); }
  private alertsWait = false;
  private async drain(): Promise<void> {
    const { webhookUrl: url, allowPrivateNetwork } = this.cfg.alerts;
    if (!url || !this.net || this.net.state === 'offline' || this.net.state === 'unknown' || this.phase === 'stopping') return;
    if (this.backend.state !== 'healthy' && this.phase !== 'blocked') return;          // reconcile first, then resume
    try {
      if (!fs.existsSync(this.p.alertSecret)) writePrivate(this.p.alertSecret, randomBytes(32).toString('hex') + '\n');
      const r = await this.queue.drain((i) => sendAlert(i, url, fs.readFileSync(this.p.alertSecret, 'utf8').trim(), undefined, { allowPrivateNetwork }), { receiver: receiverOf(url), ended: (e) => this.alertEnded(e) });
      if (r.sent) { this.alertsWait = false; this.logs.note('info', `${r.sent} waiting alert(s) delivered`); }
      if (r.failed > r.dropped && !this.alertsWait) { this.alertsWait = true; this.logs.note('warn', 'The receiver of the alerts did not confirm. AIF tries again later'); }
    } catch { if (!this.alertsWait && (this.phase as string) !== 'stopping') { this.alertsWait = true; try { this.logs.note('warn', 'Waiting alerts could not be worked on. They stay in the queue'); } catch { /* the journal is closed */ } } }
  }

  /* ---------------- remote access ---------------- */
  private setRemote(state: RemoteState, detail: string): void { const from = this.remote.state; if (from !== state) this.remote.since = Date.now(); this.remote.state = state; this.remote.detail = detail; }
  async enableRemote(id: ProviderId, hours: number): Promise<ApiReply> {
    const pr = PROVIDERS[id]; if (this.remote.provider || this.busy) return err(409, 'ALREADY_ON', 'Remote access is already on or starting. Turn it off first');
    if (!this.ready()) return err(409, 'AIF_NOT_READY', 'AIF must be running normally before it can be reached from outside');
    this.busy = true; const epoch = ++this.remoteEpoch;
    try {
      const bin = findBinary(pr.binary); if (!bin) return err(409, 'NOT_INSTALLED', `${pr.binary} is not installed on this computer. AIF does not download it for you`);
      let port: number; try { port = await this.gate.openRemote(this.cfg.remotePort); } catch { return err(409, 'PORT_IN_USE', `Remote port ${this.cfg.remotePort} is used by another program`); }
      let pre; try { pre = await pr.prepare({ port, cfg: this.cfg, paths: this.p, bin }); } catch (e) { this.gate.closeRemote(); return err(409, 'PROVIDER_NOT_READY', e instanceof ProviderProblem ? e.message : `${pr.label} could not be prepared`); }
      if (epoch !== this.remoteEpoch) { this.gate.closeRemote(); return err(409, 'CANCELLED', 'Remote access was turned off again'); }
      this.remote = { ...OFF(), provider: pr, state: 'starting', detail: `Starting ${pr.label}`, expiresAt: Date.now() + hours * 3_600_000 };
      this.tunnel = new Service({ name: 'tunnel', label: `Tunnel (${pr.label})`, lockFile: this.p.at('tunnel.lock'), command: () => pre.command,
        ready: (l) => (pre.url ? (pre.running!.test(l) ? pre.url : null) : pr.readUrl(l)),
        probe: async (url) => { if (epoch === this.remoteEpoch && this.remote.url !== url) this.newAddress(url); return true; },   // the process runs; whether the ADDRESS works is checked separately
        onChange: (s) => {
          if (epoch !== this.remoteEpoch) return;
          if (s.state === 'waiting') { this.logs.note('warn', `Remote access: the tunnel program ${s.detail}`); this.setRemote(this.net.state === 'offline' ? 'waiting-for-internet' : 'unreachable', `The tunnel program ${s.detail}`); this.remote.verifiedAt = 0; }
          if (s.state === 'failed') { this.logs.note('error', `Remote access: the tunnel program ${s.detail}`); this.setRemote(this.net.state === 'offline' ? 'waiting-for-internet' : 'failed', `The tunnel program ${s.detail}`); this.remote.verifiedAt = 0; this.alert('aif.remote.failed', 'Remote access stopped working'); }
          if (s.state === 'healthy') this.scheduleRemote(0);
        } }, { ...this.t, startTimeoutMs: this.o.remoteStartMs ?? 45_000 });
      if (this.cfg.remote.resumeAfterRestart) writePrivate(this.p.at('remote-wanted'), id);
      this.logs.security('remote-access-on', { provider: id, mode: pr.mode, hours }); this.logs.note('info', `Turning on ${pr.mode} remote access with ${pr.label} for up to ${hours} h`); this.alert('aif.remote.on', pr.mode === 'private' ? 'Remote access was turned on (private)' : 'Remote access was turned on (public)');
      void this.tunnel.start(); return { status: 202, data: { state: 'starting' } };
    } finally { this.busy = false; }
  }
  private newAddress(url: string): void {
    if (this.remote.url && this.remote.url !== url) this.logs.note('warn', 'The temporary address changed. Devices must be paired again at the new address');
    this.remote.url = url; this.remote.verifiedAt = 0; this.remote.misses = 0; this.setRemote('verifying', 'Checking that the address really leads to this computer');
    const pr = this.remote.provider!; this.gate.allowRemote({ origin: url, clientIpHeader: pr.clientIpHeader, identityHeader: pr.identityHeader, allowedLogins: pr.mode === 'private' ? this.cfg.remote.allowedLogins : [] });
  }
  private scheduleRemote(ms: number): void { clearTimeout(this.remoteTimer); const e = this.remoteEpoch; this.remoteTimer = setTimeout(() => void this.verifyRemote(e), ms); }
  /** Goes out to the public/private address and must come back here with an answer only this host can give. */
  private async verifyRemote(epoch: number): Promise<void> {
    if (epoch !== this.remoteEpoch || !this.remote.url || !this.tunnel) return; const every = this.o.remoteProbeMs ?? 15_000; const url = this.remote.url;
    const nonce = randomBytes(16).toString('hex'); let good = false;
    try { const f = this.o.probeRemote ?? (async (u: string) => (await permitted(u, () => fetch(u, { redirect: 'error', signal: AbortSignal.timeout(10_000) }))).json()); const b = await f(`${url}/host/ping?n=${nonce}`); good = typeof b?.answer === 'string' && same(b.answer, pingAnswer(this.control, nonce)); } catch { /* not reachable */ }
    if (epoch !== this.remoteEpoch || url !== this.remote.url) return;
    if (good && this.tunnel.state === 'healthy') { this.remote.misses = 0; this.remote.verifiedAt = Date.now(); if (this.remote.state !== 'online') { this.setRemote('online', 'A test request through the tunnel reached this computer'); this.logs.note('info', `Remote access works at ${url}`); } }
    else if (this.net.state === 'offline') this.setRemote('waiting-for-internet', 'No internet connection');
    else {
      this.remote.misses++; const first = this.remote.verifiedAt === 0;
      if (this.remote.misses >= (first ? 12 : 2) && this.remote.state !== 'unreachable') { this.setRemote('unreachable', first ? 'The tunnel program runs, but the address does not lead to this computer' : 'The address stopped answering'); this.logs.note('warn', `Remote access: ${this.remote.detail}`); }
      if (this.remote.misses > 0 && this.remote.misses % 20 === 0) { this.logs.note('warn', 'Restarting the tunnel program because the address does not answer'); const t = this.tunnel; this.remote.verifiedAt = 0; await t.stop(true); if (epoch === this.remoteEpoch) await t.start(); }
    }
    if (epoch === this.remoteEpoch) this.scheduleRemote(this.remote.state === 'online' ? every : Math.min(every, 3000));
  }
  /** The off switch. Access ends in the first line, before anything that could fail or wait. */
  async disableRemote(why: string, by: string, quiet = false): Promise<{ devicesSignedOut: number }> {
    this.gate.closeRemote(); this.remoteEpoch++; clearTimeout(this.remoteTimer);
    const was = this.remote.provider; const t = this.tunnel; this.tunnel = undefined; this.remote = OFF(); const n = this.devices.revokeAll();
    fs.rmSync(this.p.at('remote-wanted'), { force: true });
    if (was) { this.logs.security('remote-access-off', { why, by, devicesSignedOut: n }); this.logs.note('info', `Remote access is off: ${why}`); if (!quiet) this.alert('aif.remote.off', 'Remote access was turned off'); }
    if (t) await t.stop(true); return { devicesSignedOut: n };
  }

  /* ---------------- status ---------------- */
  /** The development exception the engine runs with now; it ends by itself. */
  private exception(): { agents: string[]; until: string } | undefined { try { const x = JSON.parse(fs.readFileSync(this.p.at('development-exception.json'), 'utf8')); return Date.parse(x.until) > Date.now() ? x : undefined; } catch { return undefined; } }
  private agents(x = this.exception()): string {
    return x ? `WEAKENED until ${x.until}: ${x.agents.length} agent(s) may act without isolation (development exception). AIF does not protect against them` : process.platform === 'linux' ? `only agents in a verified agent room${this.cfg.remoteAgents.length ? `, and from ${this.cfg.remoteAgents.length} listed computer(s)` : ''}`
      : this.cfg.remoteAgents.length ? `only from ${this.cfg.remoteAgents.length} listed computer(s); agent rooms need Linux` : 'none can act: agent rooms need Linux. AIF shows and administers only (docs/platform/PLATFORMS.md)';
  }
  headline(): string {
    if (this.phase === 'stopping') return 'AIF is shutting down'; if (this.phase === 'setup') return 'AIF has not been set up yet'; if (this.phase === 'blocked') return this.blocked || 'AIF could not start';
    if (this.ready()) return 'AIF is running on this computer'; if (this.phase === 'starting') return 'AIF is starting';
    const s = [this.backend, this.dashboard].find((x) => !x.fresh()); return s ? `${s.spec.label}: ${s.state === 'healthy' ? 'no recent answer' : s.detail}` : 'AIF is not available';
  }
  overall(): 'online' | 'starting' | 'setup' | 'unavailable' | 'stopping' { return this.phase === 'setup' ? 'setup' : this.phase === 'stopping' ? 'stopping' : this.ready() ? 'online' : this.phase === 'starting' ? 'starting' : 'unavailable'; }
  status(remoteView = false): Record<string, unknown> {
    const r = this.remote, pr = r.provider; const usable = r.state === 'online' && this.ready();
    const remote = { state: r.state, usable, detail: r.state === 'online' && !usable ? 'The address works, but AIF is not available behind it' : r.detail, provider: pr?.id ?? null, label: pr?.label ?? '', mode: pr?.mode ?? null, permanence: pr?.permanence ?? null, url: r.url, verifiedAt: r.verifiedAt || null, expiresAt: r.expiresAt || null };
    const base = { now: Date.now(), overall: this.overall(), headline: this.headline(), remote, view: remoteView ? 'remote' : 'local' }; if (remoteView) return { ...base, headline: this.headline().replace('on this computer', 'on the host computer') };
    const view = (s: Service) => ({ name: s.spec.name, label: s.spec.label, state: s.state === 'healthy' && !s.fresh() ? 'unhealthy' : s.state, detail: s.detail, restarts: s.restarts, lastOkAt: s.lastOkAt || null });
    const ex = this.exception(); const inet = this.net.state; const a = this.cfg.alerts.webhookUrl; const q = this.queue.counts();
    return { ...base, instance: this.instance, startedAt: this.startedAt, phase: this.phase, localUrl: this.url(), home: this.p.home, agents: this.agents(ex), services: [view(this.backend), view(this.dashboard), ...(this.tunnel ? [view(this.tunnel)] : [])],
      database: { ...this.db, publiclyReachable: false }, backup: { ...this.backup, everyHours: this.cfg.backup.everyHours, encrypted: true }, internet: { state: inet, checkedAt: this.net.checkedAt || null },
      integrations: [
        { name: 'Agent isolation', state: ex ? 'weakened' : 'on', note: this.agents(ex) },
        { name: 'Internal agents', state: !this.cfg.agents.everyHours ? 'off' : this.internal.state === 'failed' || this.internal.state === 'unavailable' ? 'unavailable' : 'on', note: !this.cfg.agents.everyHours ? 'Switched off in the settings file' : `${this.internal.detail}${this.internal.needsYou.length ? ': ' + this.internal.needsYou[0] : ''}` },
        { name: 'Remote access', state: !pr ? 'off' : inet === 'offline' ? 'unavailable' : usable ? 'working' : 'unavailable', note: !pr ? 'Turn it on below when you need it' : remote.detail },
        { name: 'Alerts to your webhook', state: !a ? 'off' : inet === 'offline' ? 'unavailable' : 'on', note: !a ? 'Not set up' : `${q.queued} waiting, ${q.sent} delivered, ${q.dropped} given up` },
        { name: 'Business tools (payments, email, CRM)', state: 'not-connected', note: 'This edition connects none by itself. When an outside system does not answer, AIF records the outcome as unknown and never repeats the operation' },
      ],
      queue: q, devices: this.devices.list(), pairingUntil: this.devices.codePending(), costs: costs(this.cfg, pr?.id ?? null), costsCheckedOn: CHECKED_ON, recovery: this.logs.recovery(),
      providers: PROVIDER_IDS.map((id) => { const x = PROVIDERS[id]; return { id, label: x.label, mode: x.mode, permanence: x.permanence, installed: !!findBinary(x.binary), program: x.binary, needs: x.needs, risks: x.risks, seesTraffic: x.seesTraffic, cost: costs(this.cfg, id)[1] }; }),
      settings: { remote: this.cfg.remote, remotePort: this.cfg.remotePort, cost: this.cfg.cost, alerts: this.cfg.alerts, port: this.cfg.port } };
  }

  /* ---------------- control API (called by the gate, which has checked origin and body) ---------------- */
  private async api(c: ApiCall): Promise<ApiReply> {
    const { method: m, path: p, body: b } = c;
    if (c.side === 'remote') {                        // a paired device can look, sign itself out, and switch remote access OFF. It can never widen access.
      if (m === 'GET' && p === '/status') return { status: 200, data: this.status(true) };
      if (m === 'POST' && p === '/unpair') { this.devices.revoke(c.device!.id); return { status: 200, data: {} }; }
      if (m === 'POST' && p === '/remote/off') { setTimeout(() => void this.disableRemote('switched off from a paired device', c.device!.id), 150); return { status: 202, data: {} }; }
      return err(403, 'HOST_ONLY', 'this can only be done on the host computer');
    }
    if (m === 'GET' && p === '/health') return { status: 200, data: { instance: this.instance, overall: this.overall() } };
    if (m === 'POST' && p === '/session') {
      const e = typeof b.code === 'string' ? this.launch.get(b.code) : undefined; if (!e || e < Date.now()) return err(401, 'LINK_EXPIRED', 'This link was used already or is too old. Start AIF again to get a new one');
      this.launch.delete(b.code); const s = randomBytes(32).toString('base64url'); this.owners.set(s, Date.now() + 12 * 3_600_000); c.setCookie(`${OWNER_COOKIE}=${s}; Path=/host; HttpOnly; SameSite=Strict; Max-Age=43200`); return { status: 200, data: {} };
    }
    if (!c.owner && !c.control) return err(401, 'OWNER_ONLY', 'Open AIF with its launcher on this computer to use the host controls');
    if (m === 'GET' && p === '/status') return { status: 200, data: this.status() };
    if (m === 'GET' && p === '/launch' && c.control) return { status: 200, data: { url: this.launchUrl(this.phase === 'running' ? '/' : '/host/') } };
    if (m !== 'POST') return err(404, 'NOT_FOUND', 'unknown host control');
    if (p === '/remote/off') return { status: 200, data: await this.disableRemote('switched off by the owner', c.control ? 'command' : 'owner') };
    if (p === '/shutdown') { setTimeout(() => void this.shutdown('requested by the owner'), 150); return { status: 202, data: {} }; }
    if (this.phase === 'stopping') return err(409, 'STOPPING', 'AIF is shutting down');
    if (p === '/setup') return this.setup(b);
    if (p === '/restart') { if (this.phase === 'setup') return err(409, 'NOT_SET_UP', 'Set up AIF first'); void this.restart(); return { status: 202, data: {} }; }
    if (p === '/remote/on') {
      if (!PROVIDER_IDS.includes(b.provider)) return err(400, 'INVALID', 'choose a way to connect'); if (b.understood !== true) return err(400, 'CONFIRM', 'Confirm that you have read what this mode does');
      const h = b.hours ?? this.cfg.remote.maxHours; if (typeof h !== 'number' || !(h >= 0.25 && h <= this.cfg.remote.maxHours)) return err(400, 'INVALID', `choose between 0.25 and ${this.cfg.remote.maxHours} hours`); return this.enableRemote(b.provider, h);
    }
    if (p === '/pair/new') { if (!this.gate.remoteOpen()) return err(409, 'REMOTE_OFF', 'Turn on remote access first'); const name = typeof b.name === 'string' ? b.name.trim().slice(0, 60) : ''; if (!name) return err(400, 'INVALID', 'Give the device a name'); const x = this.devices.newCode(name); this.logs.security('pairing-code-created', {}); return { status: 200, data: { ...x, url: `${this.remote.url}/host/pair` } }; }
    if (p === '/pair/cancel') { this.devices.cancelCode(); return { status: 200, data: {} }; }
    if (p === '/device/revoke') { if (typeof b.id !== 'string' || !this.devices.revoke(b.id)) return err(404, 'NOT_FOUND', 'no such device'); this.logs.security('device-revoked', { device: b.id }); return { status: 200, data: {} }; }
    if (p === '/settings') {
      try { const next = parseConfig({ ...this.cfg, ...(b.remotePort !== undefined ? { remotePort: b.remotePort } : {}), remote: { ...this.cfg.remote, ...b.remote }, cost: { ...this.cfg.cost, ...b.cost }, alerts: { ...this.cfg.alerts, ...b.alerts } }); writePrivate(this.p.config, JSON.stringify(next, null, 2) + '\n'); this.cfg = next; this.logs.security('settings-changed', { sections: Object.keys(b).slice(0, 5) }); if (!next.remote.resumeAfterRestart) fs.rmSync(this.p.at('remote-wanted'), { force: true }); return { status: 200, data: {} }; }
      catch (e) { return err(400, 'INVALID', e instanceof HostConfigError ? e.message : 'the settings could not be saved'); }
    }
    return err(404, 'NOT_FOUND', 'unknown host control');
  }
  private async setup(b: any): Promise<ApiReply> {
    if (this.phase !== 'setup' || this.busy) return err(409, 'ALREADY_SET_UP', 'AIF is already set up');
    const orgName = typeof b.orgName === 'string' ? b.orgName.trim() : ''; if (!orgName || orgName.length > 100) return err(400, 'INVALID', 'Enter your organization name');
    const orgId = orgName.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'my-organization';
    if (typeof b.userId !== 'string' || !ID_RE.test(b.userId)) return err(400, 'INVALID', 'The user name may use letters, digits, dot, dash and underscore');
    const bad = passwordProblem(b.password, b.userId); if (bad) return err(400, 'INVALID', bad);
    this.busy = true; try { const r = await this.dbTask(['setup'], { orgId, orgName, userId: b.userId, password: b.password }); if (!r.ok) { this.logs.note('error', `Setup did not finish: ${r.detail}`); return err(500, 'SETUP_FAILED', r.detail); } } finally { this.busy = false; }
    this.logs.note('info', 'Setup is complete'); void this.bring(); return { status: 200, data: { orgId, userId: b.userId } };
  }
}
