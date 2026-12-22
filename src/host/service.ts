/**
 * One supervised program. Health is what the last probe actually showed, never "the process exists".
 *   stopped -> starting -> healthy <-> unhealthy -> (stopped, waiting) -> starting ... -> failed (too many restarts: needs the owner)
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const CHILD = fileURLToPath(new URL('./child.ts', import.meta.url));
export type ServiceState = 'stopped' | 'starting' | 'healthy' | 'unhealthy' | 'waiting' | 'failed';
export interface Timing { probeMs: number; probeTimeoutMs: number; startTimeoutMs: number; failuresBeforeRestart: number; backoffMs: number[]; maxRestarts: number; restartWindowMs: number; stopGraceMs: number }
export const TIMING: Timing = { probeMs: 2000, probeTimeoutMs: 3000, startTimeoutMs: 45_000, failuresBeforeRestart: 3, backoffMs: [1000, 2000, 4000, 8000, 16_000, 30_000], maxRestarts: 5, restartWindowMs: 5 * 60_000, stopGraceMs: 36_000 };
export interface ServiceSpec {
  name: string; label: string; lockFile: string;
  command: () => { target: string; args: string[]; env?: Record<string, string> };
  /** Reads the program's output; returns the value (port, address) that says it has started. */
  ready: (line: string) => string | null;
  probe: (readyValue: string, timeoutMs: number) => Promise<boolean>;
  /** Checked before EVERY start. A reason means: do not start (and do not keep trying). */
  gate?: () => Promise<string | null>;
  onChange?: (s: Service, from: ServiceState) => void;
}
export class Service {
  readonly spec: ServiceSpec; state: ServiceState = 'stopped'; detail = 'not started'; readyValue = ''; lastOkAt = 0; restarts = 0; pid: number | undefined;
  private t: Timing; private k?: ChildProcess; private timer?: NodeJS.Timeout; private wanted = false; private fails = 0; private history: number[] = []; private tail: string[] = []; private epoch = 0; private external = false;
  constructor(spec: ServiceSpec, t: Timing) { this.spec = spec; this.t = t; }
  private set(s: ServiceState, detail: string): void { const from = this.state; this.state = s; this.detail = detail; if (from !== s) this.spec.onChange?.(this, from); }
  /** True only if a probe succeeded recently. */
  fresh(now = Date.now()): boolean { return this.state === 'healthy' && now - this.lastOkAt < this.t.probeMs * 2 + this.t.probeTimeoutMs + 1000; }

  async start(): Promise<void> { this.wanted = true; this.history = []; clearTimeout(this.timer); if (this.k) return; await this.launch(); }
  private async launch(): Promise<void> {
    if (!this.wanted || this.k) return;
    const epoch = ++this.epoch;
    this.set('starting', 'starting');
    const refused = await this.spec.gate?.().catch((e) => String((e as Error).message));
    if (!this.wanted || epoch !== this.epoch) return;
    if (refused) { this.wanted = false; this.set('failed', refused); return; }
    const c = this.spec.command(); this.external = c.target.startsWith('exec:'); this.tail = []; this.fails = 0; this.readyValue = '';
    const k = spawn(process.execPath, ['--no-warnings', CHILD, this.spec.lockFile, c.target, ...c.args], { env: { ...baseEnv(), ...c.env }, stdio: ['ignore', 'pipe', 'pipe', 'ipc'], windowsHide: true });
    this.k = k; this.pid = k.pid;
    let buf = ''; const read = (d: Buffer) => { buf += d.toString('utf8'); const lines = buf.split(/\r?\n/); buf = lines.pop()!.slice(-4000); for (const l of lines) { this.tail.push(l.slice(0, 300)); if (this.tail.length > 20) this.tail.shift(); if (!this.readyValue) { const v = this.spec.ready(l); if (v) { this.readyValue = v; this.schedule(0, epoch); } } } };
    k.stdout!.on('data', read); k.stderr!.on('data', read);
    k.on('error', () => { /* reported by exit */ });
    k.on('exit', (code) => { if (this.k !== k) return; this.k = undefined; this.pid = undefined; if (!this.wanted) return; this.recover(this.state === 'starting' ? `did not start (exit code ${code})${this.lastWords()}` : `stopped unexpectedly (exit code ${code})`); });
    clearTimeout(this.timer);
    this.timer = setTimeout(() => { if (this.k === k && !this.readyValue) { this.recover(`did not become ready in time${this.lastWords()}`); } }, this.t.startTimeoutMs);
  }
  /** The last thing the program said, without anything that looks like a secret. */
  lastWords(): string { const l = [...this.tail].reverse().find((x) => x.trim()); return l ? ': ' + l.replace(/[A-Za-z0-9_\-+/=]{32,}/g, '[hidden]').slice(0, 220) : ''; }
  private schedule(ms: number, epoch: number): void { clearTimeout(this.timer); this.timer = setTimeout(() => void this.check(epoch), ms); }
  private async check(epoch: number): Promise<void> {
    if (epoch !== this.epoch || !this.k) return;
    const good = await this.spec.probe(this.readyValue, this.t.probeTimeoutMs).catch(() => false);
    if (epoch !== this.epoch || !this.k || !this.wanted) return;
    if (good) { this.lastOkAt = Date.now(); this.fails = 0; this.set('healthy', 'answering health checks'); }
    else { this.fails++; if (this.state === 'healthy') this.set('unhealthy', 'not answering health checks'); if (this.fails >= this.t.failuresBeforeRestart && this.state !== 'starting' || this.fails > 20) { this.recover('stopped answering health checks'); return; } }
    this.schedule(this.state === 'starting' ? 250 : this.t.probeMs, epoch);
  }
  /** Ends what is left of the program and starts it again after a growing pause; gives up after too many attempts. */
  private recover(why: string): void {
    this.epoch++; clearTimeout(this.timer);
    const k = this.k; this.k = undefined; this.pid = undefined; if (k) this.end(k);
    const now = Date.now(); this.history = this.history.filter((x) => now - x < this.t.restartWindowMs); this.history.push(now);
    if (this.history.length > this.t.maxRestarts) { this.wanted = false; this.set('failed', `${why}. Stopped trying after ${this.t.maxRestarts} restarts`); return; }
    this.restarts++; const wait = this.t.backoffMs[Math.min(this.history.length - 1, this.t.backoffMs.length - 1)];
    this.set('waiting', `${why}. Restarting in ${Math.max(1, Math.round(wait / 1000))} s`);
    this.timer = setTimeout(() => void this.launch(), wait);
  }
  /** Ends a program at once. An external program is ended by its wrapper (closing the channel), so the wrapper must live a moment longer. */
  private end(k: ChildProcess): void {
    if (!this.external || !k.connected) { k.kill('SIGKILL'); return; }
    k.disconnect(); setTimeout(() => { if (k.exitCode === null) k.kill('SIGKILL'); }, 3000).unref();
  }
  recheck(): void { if (this.k && this.readyValue) { this.lastOkAt = 0; this.schedule(0, this.epoch); } }
  async stop(immediately = false): Promise<void> {
    this.wanted = false; this.epoch++; clearTimeout(this.timer); const k = this.k; this.k = undefined; this.pid = undefined;
    if (k && k.exitCode === null && k.signalCode === null) await new Promise<void>((done) => {
      const t = setTimeout(() => k.kill('SIGKILL'), this.t.stopGraceMs); k.once('exit', () => { clearTimeout(t); done(); });
      if (immediately || !k.connected) this.end(k); else k.send('stop', () => { /* exit follows */ });
    });
    this.set('stopped', 'stopped');
  }
}
/** Children receive only what they need: no inherited AIF_* settings and nothing that looks like a credential. */
export function baseEnv(): Record<string, string> {
  const keep = /^(PATH|PATHEXT|HOME|USERPROFILE|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|PROGRAMDATA|PROGRAMFILES|SYSTEMROOT|WINDIR|COMSPEC|TEMP|TMP|TMPDIR|LANG|LC_ALL|TZ|USER|USERNAME|LOGNAME|XDG_[A-Z_]+|AIF_CHILD_LOCK_WAIT_MS|AIF_TEST_[A-Z_]+)$/i;
  return Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && keep.test(k))) as Record<string, string>;
}
