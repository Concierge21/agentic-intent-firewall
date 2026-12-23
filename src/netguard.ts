/**
 * Outbound guard for adapters (criterion 9). The engine runs every adapter call inside a context; while it is active, a network
 * connection may go only to
 *   (a) a destination the adapter DECLARED when it was registered (reviewed configuration, never agent input), or
 *   (b) the exact host and port that src/egress.ts has just validated and pinned.
 * Anything else is refused before a packet is sent, and the execution is reported as failed even if the adapter hides the
 * error. Starting a process is refused too, unless the adapter declared it, because a process would leave the guard.
 *
 * What this is NOT: a sandbox. It stops mistakes, forgotten checks and agent-chosen addresses in adapter code the owner installed. Code
 * that is hostile runs in the same process and could undo it, and native add-ons are not covered. For that, run the adapter
 * in a separate account or container whose network the operating system limits.
 */
import { AsyncLocalStorage, } from 'node:async_hooks';
import childProcess from 'node:child_process';
import dgram from 'node:dgram';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import workers from 'node:worker_threads';

export interface NetworkDeclaration {
  /** "host:port" (any address the host resolves to is accepted: the operator vouches for it) or "unix:/path". */
  destinations?: string[];
  /** The adapter starts local programs. */
  processes?: boolean;
}
export interface GuardContext { adapter: string; allow: Set<string>; processes: boolean; refused: string[] }
export class UndeclaredConnection extends Error { code = 'EGRESS_UNDECLARED'; }

const als = new AsyncLocalStorage<GuardContext>();
const key = (host: unknown, port: unknown) => `${String(host ?? 'localhost').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')}:${Number(port)}`;
/** "https://api.example.com/v1" -> "api.example.com:443" */
export function originOf(url: string): string { const u = new URL(url); return key(u.hostname, u.port || (u.protocol === 'https:' ? 443 : 80)); }
export function guardFor(adapter: string, d: NetworkDeclaration | undefined): GuardContext {
  return { adapter, allow: new Set((d?.destinations ?? []).map((x) => (x.startsWith('unix:') ? x : x.toLowerCase()))), processes: d?.processes === true, refused: [] };
}
export function runGuarded<T>(c: GuardContext, fn: () => T): T { install(); return als.run(c, fn); }
/** Used by egress.ts only, for the host and port it has validated; the address itself is pinned by its lookup function. */
export function withPermit<T>(host: string, port: number, fn: () => T): T {
  const c = als.getStore(); if (!c) return fn();
  return als.run({ ...c, allow: new Set([key(host, port)]) }, fn);
}
/** For the connector host: a connector asked for something it may not have. Recorded like a refused connection, so the engine reports it. */
export function refusalNote(): (what: string) => void { const c = als.getStore(); return (what) => { if (c && c.refused.length < 100) c.refused.push(what.slice(0, 200)); }; }
function refusal(target: string): UndeclaredConnection | undefined {
  const c = als.getStore(); if (!c || c.allow.has(target)) return undefined;
  c.refused.push(target.slice(0, 200)); return new UndeclaredConnection(`adapter '${c.adapter}' tried to reach ${target.slice(0, 200)}, which it did not declare`);
}
function targetOfRequest(args: any[]): string {
  const url = typeof args[0] === 'string' ? new URL(args[0]) : args[0] instanceof URL ? args[0] : undefined; const o = (url ? args[1] : args[0]) ?? {}; const opt = typeof o === 'object' ? o : {};
  if (opt.socketPath) return 'unix:' + opt.socketPath;
  const secure = (opt.protocol ?? url?.protocol) === 'https:';
  return key(opt.hostname ?? opt.host ?? url?.hostname, opt.port || url?.port || opt.defaultPort || (secure ? 443 : 80));
}
let installed = false;
/** Wraps the ways out of the process ONCE. Outside an adapter call every wrapper does nothing. Checked at request level too, because a kept-alive connection is reused without a new connect. */
function install(): void {
  if (installed) return; installed = true;
  const connect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (this: net.Socket, ...a: any[]) {
    if (als.getStore()) {
      const f = Array.isArray(a[0]) ? a[0][0] : a[0];
      const t = f && typeof f === 'object' ? (f.path ? 'unix:' + f.path : key(f.host, f.port)) : typeof f === 'string' && !/^\d+$/.test(f) ? 'unix:' + f : key(typeof a[1] === 'string' ? a[1] : undefined, f);
      const e = refusal(t); if (e) { process.nextTick(() => this.destroy(e)); return this; }
    }
    return (connect as any).apply(this, a);
  } as any;
  for (const [mod, secure] of [[http, false], [https, true]] as const) {
    const request = mod.request as any;
    const guarded = function (...a: any[]) {
      if (als.getStore()) { const o = typeof a[0] === 'string' || a[0] instanceof URL ? a : [{ protocol: secure ? 'https:' : 'http:', ...a[0] }]; const e = refusal(targetOfRequest(o)); if (e) throw e; }
      return request.apply(mod, a);
    };
    (mod as any).request = guarded; (mod as any).get = (...a: any[]) => { const r = guarded(...a); r.end(); return r; };
  }
  const f = globalThis.fetch;
  globalThis.fetch = function (input: any, init?: any) {
    if (als.getStore()) { let t: string; try { t = originOf(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url); } catch (e) { return Promise.reject(e); } const e = refusal(t); if (e) return Promise.reject(e); }
    return f(input, init);
  } as typeof fetch;
  const h2 = http2.connect as any; (http2 as any).connect = (a: any, ...r: any[]) => { if (als.getStore()) { const e = refusal(originOf(String(a))); if (e) throw e; } return h2(a, ...r); };
  const send = dgram.Socket.prototype.send as any; dgram.Socket.prototype.send = function (this: any, ...a: any[]) { if (als.getStore()) { const e = refusal('udp'); if (e) throw e; } return send.apply(this, a); } as any;
  const proc = (what: string) => { const c = als.getStore(); if (c && !c.processes) { const e = refusal(what); if (e) throw e; } };
  for (const k of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'] as const) { const g = (childProcess as any)[k]; const w = (...a: any[]) => { proc('process'); return g(...a); }; Object.defineProperties(w, Object.getOwnPropertyDescriptors(g)); (childProcess as any)[k] = w; }
  const W = workers.Worker; (workers as any).Worker = class extends W { constructor(...a: any[]) { proc('worker thread'); super(...(a as [any])); } };
  syncBuiltinESMExports();
}
