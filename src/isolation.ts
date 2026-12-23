/**
 * Default: an agent may act only when the engine is inside its boundary, and only from an agent room that was looked at (src/agent-room/verify.ts). Everything else is refused:
 * AIF's own account, the administrator, other accounts on this computer, places that cannot be determined, and other computers.
 * Two ways to widen it, both the owner's, both written down in every start line, in the status and in the audit:
 *  - remote agents: exact addresses of other computers. AIF cannot see how an agent runs there; the owner vouches for it;
 *  - a development exception: named agents, at most 24 hours, only while nothing real is connected.
 */
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { modeTooOpen } from './platform.ts';

export interface DevelopmentException { agents: string[]; until: number; reason: string; /** the named agents are test programs that read nothing AIF does not see: their changes are not held for that reason */ readsNothingElse?: boolean }
/**
 * `protectedEngine`: this engine runs inside the boundary (src/boundary), and that was tested. Without it any program of AIF's account can read the keys and
 * provider passwords, so a room around the agent proves nothing: then no agent is accepted, wherever it runs. Set by the program that starts the engine, never by a file.
 */
export interface IsolationPolicy { protectedEngine?: boolean; remoteAgents?: string[]; exception?: DevelopmentException }
export class IsolationConfigError extends Error {}
const bad = (m: string): never => { throw new IsolationConfigError(m); };
export const MAX_EXCEPTION_MS = 24 * 3_600_000;
const plain = (a: string) => a.toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
const loopback = (a: string) => /^127\./.test(a) || a === '::1' || a === 'localhost';

export function parseRemoteAgents(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > 200) return bad('remote agents must be a list of addresses'); const own = new Set(Object.values(os.networkInterfaces()).flatMap((l) => (l ?? []).map((i) => plain(i.address))));
  return v.map((x) => { const a = typeof x === 'string' ? plain(x.trim()) : ''; if (!net.isIP(a)) bad(`remote agents: '${String(x).slice(0, 60)}' is not one address (no names, no ranges)`);
    if (loopback(a) || own.has(a) || a === '0.0.0.0' || a === '::') bad(`remote agents: ${a} is this computer. A local agent needs an agent room (docs/platform/AGENT_ROOM.md)`); return a; });
}
/** What makes this AIF more than a development installation. Any of it rules the exception out. */
export interface Surroundings { httpHost?: string; origins?: string[]; production?: boolean }
export function parseException(raw: any, now: number, s: Surroundings = {}): DevelopmentException {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('development exception: must be a JSON object'); for (const k of Object.keys(raw)) if (!['agents', 'until', 'reason', 'readsNothingElse'].includes(k)) bad(`development exception: unknown setting '${k.slice(0, 40)}'`);
  if (!Array.isArray(raw.agents) || !raw.agents.length || raw.agents.length > 20 || !raw.agents.every((a: unknown) => typeof a === 'string' && /^[A-Za-z0-9_-]{3,80}$/.test(a))) bad('development exception: agents must name 1 to 20 agent ids (no wildcard)');
  if (typeof raw.reason !== 'string' || raw.reason.trim().length < 10 || raw.reason.length > 300) bad('development exception: reason must be a sentence (10 to 300 characters)');
  const until = typeof raw.until === 'string' ? Date.parse(raw.until) : NaN; if (!Number.isFinite(until)) bad('development exception: until must be a time such as 2026-01-31T18:00:00Z');
  if (until > now + MAX_EXCEPTION_MS) bad('development exception: until may be at most 24 hours away');
  if (raw.readsNothingElse !== undefined && typeof raw.readsNothingElse !== 'boolean') bad('development exception: readsNothingElse must be true or false');
  if (s.production) bad('development exception: not possible with NODE_ENV=production');
  if (s.httpHost && !loopback(s.httpHost)) bad(`development exception: not possible while AIF listens on ${s.httpHost}`);
  for (const o of s.origins ?? []) { let h = ''; try { h = new URL(o).hostname.replace(/^\[|\]$/g, ''); } catch { /* counts as outside */ } if (!loopback(h)) bad(`development exception: not possible while a connector reaches ${o}`); }
  return { agents: [...raw.agents], until, reason: raw.reason.trim(), ...(raw.readsNothingElse ? { readsNothingElse: true } : {}) };
}
/** For the programs that start an engine. AIF_REMOTE_AGENTS: addresses, comma-separated. AIF_DEVELOPMENT_EXCEPTION_FILE: a private JSON file. */
export function isolationFromEnv(env: NodeJS.ProcessEnv, s: Surroundings = {}, now = Date.now()): IsolationPolicy {
  const p: IsolationPolicy = {}; const list = (env.AIF_REMOTE_AGENTS ?? '').split(',').map((x) => x.trim()).filter(Boolean); if (list.length) p.remoteAgents = parseRemoteAgents(list);
  const f = env.AIF_DEVELOPMENT_EXCEPTION_FILE;
  if (f) { if (modeTooOpen(fs.statSync(f).mode, 0o022)) bad(`${f} can be changed by other accounts; chmod 600 it`); let raw: unknown; try { raw = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { bad(`${f} is not valid JSON`); } p.exception = parseException(raw, now, { ...s, production: s.production ?? env.NODE_ENV === 'production' }); }
  return p;
}
export function describeIsolation(p: IsolationPolicy, now: number, platform = process.platform): { mode: 'ENFORCED' | 'WATCHING_ONLY' | 'WEAKENED_FOR_DEVELOPMENT'; protectedEngine: boolean; roomsPossible: boolean; remoteAgents: string[]; exception?: { agents: string[]; until: string; reason: string; readsNothingElse?: true } } {
  const x = p.exception && p.exception.until > now ? p.exception : undefined;
  return { mode: x ? 'WEAKENED_FOR_DEVELOPMENT' : p.protectedEngine ? 'ENFORCED' : 'WATCHING_ONLY', protectedEngine: p.protectedEngine === true, roomsPossible: platform === 'linux' && p.protectedEngine === true, remoteAgents: p.remoteAgents ?? [], ...(x ? { exception: { agents: x.agents, until: new Date(x.until).toISOString(), reason: x.reason, ...(x.readsNothingElse ? { readsNothingElse: true as const } : {}) } } : {}) };
}
