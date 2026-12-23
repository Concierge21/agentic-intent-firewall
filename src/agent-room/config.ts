/**
 * Agent room: the owner's file for one agent (JSON). Strict: an unknown setting, a wrong type or a folder that would show the agent something
 * of AIF stops the start. See docs/platform/AGENT_ROOM.md.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { modeTooOpen } from '../platform.ts';

export interface AgentRoomConfig {
  engineSocket: string; keyFile: string; sessionFile: string;
  /** The only folder of this computer the agent may change. */
  workspace: string;
  /** Files and folders it may read besides the system programs, at the same place as outside. */
  programs: string[];
  /** Addresses it may reach (https), for example the model provider. Empty: no network at all. */
  hosts: string[];
  /** Outgoing proxy of your network: an address, or 'env' for HTTPS_PROXY. */
  upstreamProxy?: string;
  env: Record<string, string>;
  /** Names of variables handed over from the launcher's environment, for example the model key. The agent can read them. */
  passEnv: string[];
  leases: boolean; command: string[];
}
export class AgentRoomError extends Error {}
const bad = (m: string): never => { throw new AgentRoomError(m); };
const ENV = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/; const HOST = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(:\d{1,5})?$/;
/** Places the room makes itself. */
const OWN = ['/aif', '/proc', '/dev', '/tmp', '/home/agent', '/old', '/etc', '/sys', '/run'];
export const inside = (dir: string, f: string): boolean => { const r = path.relative(dir, f); return r === '' || (r !== '..' && !r.startsWith('..' + path.sep) && !path.isAbsolute(r)); };

export function parseAgentRoom(raw: any): AgentRoomConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('the agent file must be a JSON object');
  const keys = ['engineSocket', 'keyFile', 'sessionFile', 'workspace', 'programs', 'hosts', 'upstreamProxy', 'env', 'passEnv', 'leases', 'command'];
  for (const k of Object.keys(raw)) if (!keys.includes(k)) bad(`unknown setting '${k.slice(0, 40)}'`);
  const file = (k: string): string => (typeof raw[k] === 'string' && path.isAbsolute(raw[k]) && !/[\n\0]/.test(raw[k]) ? path.resolve(raw[k]) : bad(`${k} must be a full path`));
  const list = (k: string, ok: (x: string) => boolean, what: string): string[] => { const v = raw[k] ?? []; return Array.isArray(v) && v.length <= 100 && v.every((x) => typeof x === 'string' && ok(x)) ? v : bad(`${k} must be a list of ${what}`); };
  const env = raw.env ?? {}; const own = (k: string) => /^AIF_/.test(k);
  if (typeof env !== 'object' || Array.isArray(env) || !Object.entries(env).every(([k, v]) => ENV.test(k) && !own(k) && typeof v === 'string' && !v.includes('\0'))) bad('env must hold names and texts (names starting with AIF_ are not possible)');
  if (raw.leases !== undefined && typeof raw.leases !== 'boolean') bad('leases must be true or false');
  if (raw.upstreamProxy !== undefined && raw.upstreamProxy !== 'env' && !/^http:\/\/[^\s/]+\/?$/.test(String(raw.upstreamProxy))) bad("upstreamProxy must be 'env' or an address such as http://proxy.example:3128");
  return { engineSocket: file('engineSocket'), keyFile: file('keyFile'), sessionFile: file('sessionFile'), workspace: file('workspace'),
    programs: list('programs', (x) => path.isAbsolute(x) && !/[\n\0]/.test(x), 'full paths').map((x) => path.resolve(x)), hosts: list('hosts', (x) => HOST.test(x), 'host names such as api.example.com'),
    upstreamProxy: raw.upstreamProxy, env: { ...env }, passEnv: list('passEnv', (x) => ENV.test(x) && !own(x), 'variable names'), leases: raw.leases === true, command: list('command', (x) => !x.includes('\0'), 'texts') };
}
const real = (p: string): string => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
/** Refuses folders through which the agent would see something of AIF. `secret`: what the running AIF names, plus the files of this agent. */
export function checkPlaces(c: AgentRoomConfig, secret: string[], self = process.getuid?.() ?? -1): { account?: { uid: number; gid: number }; secret: string[] } {
  const keep = [...new Set([...secret, path.dirname(c.engineSocket), c.keyFile, c.sessionFile].flatMap((x) => [path.resolve(x), real(x)]))];
  const st = fs.existsSync(c.workspace) ? fs.statSync(c.workspace) : undefined; if (!st?.isDirectory()) return bad(`workspace ${c.workspace} is not a folder`);
  for (const p of [c.workspace, ...c.programs]) {
    if (!fs.existsSync(p)) bad(`${p} does not exist`); if (real(p) !== p) bad(`${p} leads to ${real(p)}; name that place instead`);
    if (p === '/' || p === os.homedir() || OWN.some((o) => inside(o, p) && !(o === '/tmp' && p !== '/tmp'))) bad(`${p} cannot be shown to the agent`);
    for (const s of keep) if (inside(p, s) || (fs.existsSync(s) && fs.statSync(s).isDirectory() && inside(s, p))) bad(`${p} would show the agent ${s}, which belongs to AIF`);
  }
  for (const p of c.programs) if (inside(c.workspace, p) || inside(p, c.workspace)) bad(`${p} and the workspace overlap`);
  if (self !== 0) return { secret: keep };
  if (st.uid === 0) bad(`the agent works under the account that owns the workspace, and that is the administrator. Give the folder to an account of its own: chown -R 60599:60599 ${c.workspace}`);
  return { account: { uid: st.uid, gid: st.gid === 0 ? st.uid : st.gid }, secret: keep };
}
export function loadAgentRoom(file: string): AgentRoomConfig {
  if (modeTooOpen(fs.statSync(file).mode, 0o022)) bad(`${file} can be changed by other accounts; chmod 600 it`);
  let raw: unknown; try { raw = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { bad(`${file} is not valid JSON`); }
  return parseAgentRoom(raw);
}
export function readPrivate(file: string): string { if (modeTooOpen(fs.statSync(file).mode, 0o077)) bad(`${file} is accessible by other accounts; chmod 600 it`); return fs.readFileSync(file, 'utf8').trim(); }
