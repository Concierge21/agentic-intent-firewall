/** Internet reachability: opens (and immediately closes) a TCP connection to the configured addresses. Sends no data. */
import net from 'node:net';
import os from 'node:os';
import { withPermit } from '../netguard.ts';
export type NetState = 'unknown' | 'online' | 'offline' | 'not-checked';
const tcp = (hp: string, ms: number) => new Promise<boolean>((r) => { const i = hp.lastIndexOf(':'); const host = hp.slice(0, i), port = Number(hp.slice(i + 1)), s = withPermit(host, port, () => net.connect({ host, port })); const end = (v: boolean) => { s.destroy(); r(v); }; s.setTimeout(ms, () => end(false)); s.once('connect', () => end(true)); s.once('error', () => end(false)); });
export async function probeInternet(probes: string[], ms = 4000): Promise<boolean> {
  if (!Object.values(os.networkInterfaces()).flat().some((a) => a && !a.internal)) return false;
  return (await Promise.all(probes.map((p) => tcp(p, ms)))).some(Boolean);
}
export class Connectivity {
  state: NetState = 'unknown'; checkedAt = 0; private probe: () => Promise<boolean>; private onChange: (s: NetState, from: NetState) => void; private ms: number; private timer?: NodeJS.Timeout; private misses = 0; private running = false; private busy?: Promise<void>;
  constructor(o: { enabled: boolean; probe: () => Promise<boolean>; everyMs: number; onChange: (s: NetState, from: NetState) => void }) { this.probe = o.probe; this.ms = o.everyMs; this.onChange = o.onChange; if (!o.enabled) this.state = 'not-checked'; }
  start(): void { if (this.state === 'not-checked' || this.running) return; this.running = true; const loop = async () => { await this.check(); if (this.running) this.timer = setTimeout(loop, this.misses ? Math.min(this.ms, 5000) : this.ms); }; void loop(); }
  check(): Promise<void> { return (this.busy ??= this.run().finally(() => { this.busy = undefined; })); }
  private async run(): Promise<void> {
    if (this.state === 'not-checked') return;
    const ok = await this.probe().catch(() => false); this.checkedAt = Date.now(); const from = this.state;
    this.misses = ok ? 0 : this.misses + 1;
    if (ok) this.state = 'online'; else if (this.misses >= 2 || from === 'unknown') this.state = 'offline';   // one lost probe is not an outage
    if (this.state !== from) this.onChange(this.state, from);
  }
  stop(): void { this.running = false; clearTimeout(this.timer); }
}
