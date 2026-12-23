/**
 * Connector host (finding AUD-1): every connector runs in its own process, in a closed room (sandbox.ts), WITHOUT its credential and WITHOUT
 * a network. When AIF has authorized an operation, the connector may ask for the requests the owner configured for that tool. AIF itself then
 * writes the request from the approved arguments, adds the credential and sends it (src/egress.ts: allowed host only, address checked
 * and pinned, no redirects). So a compromised connector cannot read a key, reach another address, change an approved value or send twice.
 *
 * What it can still do: return a false answer to the agent, refuse to work, or, where the owner configured body 'free', choose that body.
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { AdapterRejected } from '../adapters.ts';
import type { Adapter, AdapterContext } from '../adapters.ts';
import { linkLocal, privateV4, privateV6 } from '../dlp.ts';
import { refusalNote } from '../netguard.ts';
import { EgressRefused, egressFetch } from '../egress.ts';
import type { Resolver } from '../egress.ts';
import { buildRequest, loadConnectors, readCredential } from './config.ts';
import type { ConnectorSpec } from './config.ts';
import { availableLevel, freeUid, room, roomProblem } from './sandbox.ts';
import type { Launch, Level } from './sandbox.ts';

const MAX_FRAME = 2 * 1024 * 1024, MAX_ANSWER = 1_000_000;
type Log = (e: Record<string, unknown>) => void;
export interface HostOptions { hidden?: string[]; log?: Log; resolver?: Resolver; level?: Level; /** pause before a stopped connector is started again */ restartMs?: number }
interface Call { spec: ConnectorSpec['tools'][string]; args: Record<string, unknown>; key?: string; used: Map<string, number>; note: (what: string) => void; /** true as soon as something outside may have happened */ maybe: boolean; ac: AbortController; ok: (v: unknown) => void; no: (e: Error) => void }

export class ConnectorAdapter implements Adapter {
  readonly name: string; readonly mode = 'live' as const; readonly level: Level; readonly ready: Promise<void>;
  private c: ConnectorSpec; private o: HostOptions; private uid: number; private secret?: string; private child?: ChildProcess; private open = false; private calls = new Map<number, Call>(); private n = 0; private closed = false; private stops = 0; private refusals = 0; private timer?: NodeJS.Timeout;
  private started!: () => void; private broken!: (e: Error) => void;
  constructor(c: ConnectorSpec, o: HostOptions = {}) {
    this.c = c; this.o = o; this.uid = freeUid(); this.name = c.name; this.level = o.level ?? availableLevel();
    if (c.type === 'module' && this.level === 'process') throw new Error(`connector '${c.name}' is a module, and this computer offers no closed room for it (Linux with namespaces is needed)`);
    if (c.module && this.level === 'account' && ((fs.statSync(c.module).mode & 0o004) === 0 || (fs.statSync(path.dirname(c.module)).mode & 0o005) !== 0o005)) throw new Error(`connector '${c.name}' runs under its own account, which cannot read ${c.module}; make its folder and files readable (chmod -R a+rX)`);
    this.secret = readCredential(c); this.ready = new Promise((ok, no) => { this.started = ok; this.broken = no; }); this.ready.catch(() => {}); this.start();
  }
  validateResult(r: unknown): boolean { return r !== null && typeof r === 'object'; }

  private start(): void {
    let l: Launch; try { l = room({ level: this.level, uid: this.uid, module: this.c.module, hidden: this.o.hidden ?? [] }); } catch (e) { this.broken(e as Error); return; }
    const k = spawn(l.command, l.args, { env: l.env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, cwd: '/' }); this.child = k; this.refusals = 0; let buf = '', checked = false, last = '';
    const stop = (why: string) => { if (this.child === k) this.o.log?.({ event: 'connector-stopped', connector: this.name, why }); k.kill('SIGKILL'); };
    k.stdin!.on('error', () => {}); k.on('error', (e) => { last = e.message; });
    k.stderr!.on('data', (d) => { last = String(d).replace(/[^\x20-\x7e]+/g, ' ').replace(/[A-Za-z0-9_\-+/=]{32,}/g, '[hidden]').slice(-300); });
    k.stdout!.setEncoding('utf8'); k.stdout!.on('data', (d: string) => {
      buf += d; let i;
      while (this.child === k && (i = buf.indexOf('\n')) >= 0) {
        let m: any; try { m = JSON.parse(buf.slice(0, i)); } catch { return stop('it does not follow the protocol'); } buf = buf.slice(i + 1);
        if (!checked) { const p = m?.t === 'room' ? roomProblem(m.facts, l) : 'it did not report its room'; if (p) { last = `the closed room is not closed: ${p}`; return stop(last); } checked = true; continue; }
        if (!m || typeof m !== 'object') return stop('it does not follow the protocol');
        if (m.t === 'ready') { this.open = true; this.stops = 0; this.o.log?.({ event: 'connector-ready', connector: this.name, type: this.c.type, isolation: this.level }); this.started(); } else this.heard(m, k);
      }
      if (buf.length > MAX_FRAME) stop('its answer is too large');
    });
    k.on('close', () => {
      l.cleanup(); if (this.child !== k) return; this.child = undefined; this.open = false;
      for (const [id, x] of this.calls) { this.calls.delete(id); x.ac.abort(); x.no(this.verdict(x, 'the connector stopped')); }
      if (this.closed) return; this.broken(new Error(`connector '${this.name}' did not start: ${last || 'no message'}`));
      if (++this.stops > 5) { this.o.log?.({ event: 'connector-failed', connector: this.name, why: 'stopped too often; restart AIF after repairing it' }); return; }
      this.timer = setTimeout(() => this.start(), (this.o.restartMs ?? 500) * this.stops); this.timer.unref();
    });
  }
  /** Only AIF's own record of what was sent decides whether "nothing happened" is believed. */
  private verdict(x: Call, why: string): Error { return x.maybe ? new Error(why) : new AdapterRejected(why); }

  execute(tool: string, args: Record<string, unknown>, ctx: AdapterContext): Promise<unknown> {
    const spec = Object.hasOwn(this.c.tools, tool) ? this.c.tools[tool] : undefined;
    if (!spec) return Promise.reject(new AdapterRejected(`connector '${this.name}' has no tool '${tool}'`));
    if (!this.open || !this.child) return Promise.reject(new AdapterRejected(`connector '${this.name}' is not running; nothing was sent`));
    const id = ++this.n; const k = this.child;
    return new Promise((ok, no) => {
      const ac = new AbortController(); const x: Call = { spec, args, key: ctx.stableIdempotencyKey ?? ctx.executionId, used: new Map(), note: refusalNote(), maybe: false, ac, ok, no }; this.calls.set(id, x);
      const end = (why: string) => { if (this.calls.get(id) !== x) return; this.calls.delete(id); ac.abort(); no(this.verdict(x, why)); if (this.c.type === 'module') k.kill('SIGKILL'); };   // foreign code that does not answer is not left running
      const t = setTimeout(() => end('the connector did not answer in time'), this.c.timeoutMs); const stop = () => end('cancelled'); ctx.signal?.addEventListener('abort', stop);
      const fin = <T>(f: (v: T) => void) => (v: T) => { clearTimeout(t); ctx.signal?.removeEventListener('abort', stop); f(v); }; x.ok = fin(ok); x.no = fin(no);
      k.stdin!.write(JSON.stringify({ t: 'call', id, tool, args, requests: Object.keys(spec.requests), idempotencyKey: ctx.stableIdempotencyKey }) + '\n');
    });
  }
  private heard(m: any, k: ChildProcess): void {
    const x = this.calls.get(m.id);
    if (m.t === 'request') { const back = (r: object) => { if (this.child === k) k.stdin!.write(JSON.stringify({ t: 'response', n: m.n, ...r }) + '\n'); }; void this.send(x, m).then(back, (e) => back({ error: e instanceof Refusal ? e.message : 'the request failed' })); return; }
    if (!x || (m.t !== 'done' && m.t !== 'failed')) return;                       // an answer to nothing is ignored
    this.calls.delete(m.id); x.ac.abort();                                           // nothing can be sent for this operation from here on
    if (m.t === 'done') return x.ok(m.result);
    const why = this.clean(String(m.message ?? '').slice(0, 300)); x.no(m.rejected === true ? this.verdict(x, why) : x.maybe ? new Error(why) : new AdapterRejected(why));
  }
  private clean(s: string): string { return this.secret ? s.replaceAll(this.secret, '[credential]') : s; }

  private async send(x: Call | undefined, m: any): Promise<object> {
    const refuse = (why: string, violation = true): never => {
      if (violation) { x?.note(`request '${String(m.name).slice(0, 60)}': ${why}`); if (++this.refusals > 100) this.child?.kill('SIGKILL'); }
      this.o.log?.({ event: 'connector-refused', connector: this.name, why, request: String(m.name).slice(0, 60) }); throw new Refusal(why); };
    if (!x) return refuse('no authorized operation is under way');
    const rule = typeof m.name === 'string' && Object.hasOwn(x.spec.requests, m.name) ? x.spec.requests[m.name] : undefined; if (!rule) return refuse('this request is not configured for the tool');
    const used = x.used.get(m.name) ?? 0; if (used >= rule.times!) return refuse('this request was already sent'); x.used.set(m.name, used + 1);
    let r: ReturnType<typeof buildRequest>; try { r = buildRequest(this.c, rule, x.args, m.body); } catch (e) { return refuse((e as Error).message, false); }          // the agent's argument, not the connector
    const before = x.maybe; x.maybe = true;
    try {
      const a = await egressFetch(r.url, { method: r.method, body: r.body, signal: x.ac.signal, headers: { accept: 'application/json', ...(r.body === undefined ? {} : { 'content-type': 'application/json' }), ...(this.secret ? { [this.c.credential!.header]: this.c.credential!.prefix + this.secret } : {}),
        ...(x.key && rule.method !== 'GET' ? { 'idempotency-key': Object.keys(x.spec.requests).length === 1 && rule.times === 1 ? x.key : `${x.key}.${m.name}.${used}` } : {}) } },
      { allowHosts: [new URL(this.c.origin!).hostname.replace(/^\[|\]$/g, '')], maxRedirects: 0, timeoutMs: this.c.timeoutMs, maxBytes: MAX_ANSWER, resolver: this.o.resolver, addressAllowed: (ip, f) => (f === 4 ? !privateV4(ip) : !privateV6(ip)) || (this.c.allowPrivateNetwork && !linkLocal(ip)) });
      // 4xx: the provider refused, nothing happened. Not so for 408 and 409, which can mean "still working on it".
      if (a.status >= 400 && a.status < 500 && a.status !== 408 && a.status !== 409) x.maybe = before;
      return { status: a.status, body: this.clean(a.body) };
    } catch (e) {
      if (e instanceof EgressRefused && !e.afterConnect && e.code !== 'EGRESS_TOO_MANY_REDIRECTS' && e.code !== 'EGRESS_RESPONSE_TOO_LARGE') { x.maybe = before; return refuse(e.message); }
      throw e;
    }
  }
  async close(): Promise<void> { this.closed = true; clearTimeout(this.timer); const k = this.child; if (k && k.exitCode === null && k.signalCode === null) { const gone = new Promise((r) => k.once('close', r)); k.kill('SIGKILL'); await gone; } }
}
class Refusal extends Error {}

export interface ConnectorHost { adapters: ConnectorAdapter[]; /** files with passwords */ credentials: string[]; close(): Promise<void> }
/** Starts every connector of the file; refuses all of them when one cannot be started safely. `secret`: AIF's own files and folders. */
export async function startConnectors(file: string, o: HostOptions & { secret?: string[] } = {}): Promise<ConnectorHost> {
  const list = loadConnectors(file, o.secret); const hidden = [file, ...(o.secret ?? []), ...list.flatMap((c) => (c.credential ? [c.credential.file] : []))]; const adapters: ConnectorAdapter[] = []; const close = async () => { await Promise.all(adapters.map((a) => a.close())); };
  try {
    for (const c of list) adapters.push(new ConnectorAdapter(c, { ...o, hidden }));
    await Promise.all(adapters.map((a) => a.ready)); return { adapters, credentials: list.flatMap((c) => (c.credential ? [c.credential.file] : [])), close };
  } catch (e) { await close(); throw e; }
}
