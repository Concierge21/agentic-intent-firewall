/**
 * Agent room: the owner's file for one agent (JSON). Strict: an unknown setting, a wrong type or a folder that would show the agent something
 * of AIF stops the start. See docs/platform/AGENT_ROOM.md.
 */
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { modeTooOpen } from '../platform.ts';

/** One listed host. The agent may send the listed requests, signed in by AIF. */
export interface HostRule {
  host: string; port: number;
  /** 'POST /v1/messages'; '*' stands for one part of the path */
  requests: string[];
  credential?: { file: string; header: string; prefix: string; value: string };
  /** additional request headers that may pass */
  headers: string[]; maxRequestBytes: number; maxRequestsPerMinute: number;
  /** a server of your own: fixed address, private network, own certificate authority */
  address?: string; allowPrivateNetwork: boolean; caFile?: string; ca?: string;
}
export interface AgentRoomConfig {
  engineSocket: string;
  /** The one-time ticket of the session. */
  ticketFile?: string;
  /** Older files: the long-lived key and the session. Works only while AIF accepts old keys (docs/platform/CREDENTIALS.md). */
  keyFile?: string; sessionFile?: string;
  /** The only folder of this computer the agent may change. */
  workspace: string;
  /** Files and folders it may read besides the system programs, at the same place as outside. */
  programs: string[];
  /** Where it may send requests (https), for example the model provider. Empty: no network at all. */
  hosts: HostRule[];
  /** Files whose text must not leave, wherever the agent got it from. The agent does not see the files themselves. */
  confidential: string[];
  /** Outgoing proxy of your network: an address, or 'env' for HTTPS_PROXY. */
  upstreamProxy?: string;
  env: Record<string, string>;
  /** Names of variables handed over from the launcher's environment. The agent can read them: no keys. */
  passEnv: string[];
  command: string[];
}
export class AgentRoomError extends Error {}
const bad = (m: string): never => { throw new AgentRoomError(m); };
const ENV = /^[A-Za-z_][A-Za-z0-9_]{0,99}$/; const HOST = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/;
/** Places the room makes itself. */
const OWN = ['/aif', '/proc', '/dev', '/tmp', '/home/agent', '/old', '/etc', '/sys', '/run'];
export const inside = (dir: string, f: string): boolean => { const r = path.relative(dir, f); return r === '' || (r !== '..' && !r.startsWith('..' + path.sep) && !path.isAbsolute(r)); };

const SIGN_IN = /key|token|secret|passw|auth|credential/i;
function hosts(raw: unknown): HostRule[] {
  if (!Array.isArray(raw) || raw.length > 20) return bad('hosts must be a list'); const seen = new Set<string>();
  return raw.map((h: any): HostRule => {
    if (!h || typeof h !== 'object' || Array.isArray(h)) return bad(`hosts: '${String(h).slice(0, 60)}' names a host only. Since 2026-12-23 each host needs its allowed requests: {"host": "...", "requests": ["POST /v1/messages"]}`);
    for (const k of Object.keys(h)) if (!['host', 'port', 'requests', 'credential', 'headers', 'maxRequestBytes', 'maxRequestsPerMinute', 'address', 'allowPrivateNetwork', 'caFile'].includes(k)) bad(`hosts: unknown setting '${k.slice(0, 40)}'`);
    if (typeof h.host !== 'string' || !HOST.test(h.host)) bad("hosts: host must be one name such as api.example.com (no '*', no address)"); const at = `hosts: ${h.host}`;
    const num = (k: string, d: number, lo: number, hi: number): number => { const v = h[k] ?? d; return Number.isInteger(v) && v >= lo && v <= hi ? v : bad(`${at}: ${k} must be a number from ${lo} to ${hi}`); }; const port = num('port', 443, 1, 65535);
    if (seen.has(`${h.host}:${port}`)) bad(`${at} is listed twice`); seen.add(`${h.host}:${port}`);
    if (!Array.isArray(h.requests) || !h.requests.length || h.requests.length > 50 || !h.requests.every((r: unknown) => typeof r === 'string' && /^(GET|POST|PUT|PATCH|DELETE) \/(?:[A-Za-z0-9._~:-]+|\*)?(?:\/(?:[A-Za-z0-9._~:-]+|\*))*$/.test(r))) bad(`${at}: requests must list what may be sent, such as "POST /v1/messages" ('*' stands for one part of the path)`);
    const c = h.credential; let credential: HostRule['credential'];
    if (c !== undefined) {
      if (!c || typeof c !== 'object' || Object.keys(c).some((k) => !['file', 'header', 'prefix'].includes(k)) || typeof c.file !== 'string' || !path.isAbsolute(c.file)) bad(`${at}: credential needs "file" (full path), and may have "header" and "prefix"`);
      const header = c.header ?? 'authorization', prefix = c.prefix ?? (header === 'authorization' ? 'Bearer ' : ''); if (typeof header !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(header) || /^(host|content-|transfer-|connection|cookie)/.test(header) || typeof prefix !== 'string' || !/^[\x20-\x7e]{0,40}$/.test(prefix)) bad(`${at}: credential.header (small letters) or prefix is not allowed`);
      credential = { file: path.resolve(c.file), header, prefix, value: '' };
    }
    if (h.headers !== undefined && (!Array.isArray(h.headers) || h.headers.length > 20 || !h.headers.every((x: unknown) => typeof x === 'string' && /^[a-z][a-z0-9-]{0,63}$/.test(x) && !SIGN_IN.test(x) && !/^(host|content-|transfer-|connection|cookie|x-forwarded)/.test(x)))) bad(`${at}: headers must be names in small letters, none that signs in`);
    if (h.address !== undefined && !(typeof h.address === 'string' && net.isIP(h.address))) bad(`${at}: address must be an IP address`); if (h.allowPrivateNetwork !== undefined && typeof h.allowPrivateNetwork !== 'boolean') bad(`${at}: allowPrivateNetwork must be true or false`); if (h.caFile !== undefined && !(typeof h.caFile === 'string' && path.isAbsolute(h.caFile))) bad(`${at}: caFile must be a full path`);
    return { host: h.host, port, requests: [...h.requests], credential, headers: [...(h.headers ?? [])], maxRequestBytes: num('maxRequestBytes', 4_000_000, 1_000, 32_000_000), maxRequestsPerMinute: num('maxRequestsPerMinute', 60, 1, 6_000), address: h.address, allowPrivateNetwork: h.allowPrivateNetwork === true, caFile: h.caFile };
  });
}
export function parseAgentRoom(raw: any): AgentRoomConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('the agent file must be a JSON object');
  const keys = ['engineSocket', 'ticketFile', 'keyFile', 'sessionFile', 'workspace', 'programs', 'hosts', 'confidential', 'upstreamProxy', 'env', 'passEnv', 'leases', 'command'];
  for (const k of Object.keys(raw)) if (!keys.includes(k)) bad(`unknown setting '${k.slice(0, 40)}'`);
  const file = (k: string): string => (typeof raw[k] === 'string' && path.isAbsolute(raw[k]) && !/[\n\0]/.test(raw[k]) ? path.resolve(raw[k]) : bad(`${k} must be a full path`));
  const list = (k: string, ok: (x: string) => boolean, what: string): string[] => { const v = raw[k] ?? []; return Array.isArray(v) && v.length <= 100 && v.every((x) => typeof x === 'string' && ok(x)) ? v : bad(`${k} must be a list of ${what}`); };
  const env = raw.env ?? {}; const own = (k: string) => /^AIF_/.test(k);
  if (typeof env !== 'object' || Array.isArray(env) || !Object.entries(env).every(([k, v]) => ENV.test(k) && !own(k) && typeof v === 'string' && !v.includes('\0'))) bad('env must hold names and texts (names starting with AIF_ are not possible)');
  if (raw.leases !== undefined) bad("'leases' is no longer a setting: every agent gets short-lived credentials. Remove it");
  if (raw.ticketFile === undefined ? raw.keyFile === undefined || raw.sessionFile === undefined : raw.keyFile !== undefined || raw.sessionFile !== undefined) bad('name ticketFile (the ticket of the session), and not keyFile and sessionFile with it');
  if (raw.upstreamProxy !== undefined && raw.upstreamProxy !== 'env' && !/^http:\/\/[^\s/]+\/?$/.test(String(raw.upstreamProxy))) bad("upstreamProxy must be 'env' or an address such as http://proxy.example:3128");
  return { engineSocket: file('engineSocket'), ...(raw.ticketFile !== undefined ? { ticketFile: file('ticketFile') } : { keyFile: file('keyFile'), sessionFile: file('sessionFile') }), workspace: file('workspace'),
    programs: list('programs', (x) => path.isAbsolute(x) && !/[\n\0]/.test(x), 'full paths').map((x) => path.resolve(x)), hosts: hosts(raw.hosts ?? []), confidential: list('confidential', (x) => path.isAbsolute(x) && !/[\n\0]/.test(x), 'full paths').map((x) => path.resolve(x)),
    upstreamProxy: raw.upstreamProxy, env: { ...env }, passEnv: list('passEnv', (x) => ENV.test(x) && !own(x), 'variable names'), command: list('command', (x) => !x.includes('\0'), 'texts') };
}
const real = (p: string): string => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
/** Refuses folders through which the agent would see something of AIF. `secret`: what the running AIF names, plus the files of this agent. */
export function checkPlaces(c: AgentRoomConfig, secret: string[], self = process.getuid?.() ?? -1): { account?: { uid: number; gid: number }; secret: string[] } {
  const keep = [...new Set([...secret, path.dirname(c.engineSocket), ...[c.ticketFile, c.keyFile, c.sessionFile].filter((x) => x !== undefined), ...c.confidential, ...c.hosts.flatMap((h) => (h.credential ? [h.credential.file] : []))].flatMap((x) => [path.resolve(x), real(x)]))];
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
/** Files that usually hold a sign-in. In the workspace the agent could read them, so the start is refused. */
const PRIVATE_NAME = /^(\.env(\..+)?|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.git-credentials|\.htpasswd|id_(rsa|dsa|ecdsa|ed25519)|credentials(\.(json|ya?ml|ini|csv))?|service[-_]account.*\.json|.+\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn))$/i, HARMLESS = /^\.env\.(example|sample|template|dist)$/i;
export function privateFilesIn(dir: string, max = 50_000): string[] {
  const found: string[] = [], todo = [dir]; let n = 0;
  while (todo.length) for (const e of fs.readdirSync(todo.pop()!, { withFileTypes: true })) { const f = path.join(e.parentPath ?? (e as any).path, e.name); if (++n > max) return bad(`the workspace has more than ${max} files; AIF cannot check it for keys`); if (e.isDirectory()) { if (e.name !== 'node_modules') todo.push(f); } else if (e.isFile() && PRIVATE_NAME.test(e.name) && !HARMLESS.test(e.name) && (!/\.pem$/i.test(e.name) || fs.readFileSync(f, 'latin1').includes('PRIVATE KEY'))) found.push(f); }
  return found;
}
export function loadAgentRoom(file: string): AgentRoomConfig {
  if (modeTooOpen(fs.statSync(file).mode, 0o022)) bad(`${file} can be changed by other accounts; chmod 600 it`);
  let raw: unknown; try { raw = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { bad(`${file} is not valid JSON`); }
  return parseAgentRoom(raw);
}
export function readPrivate(file: string): string { if (modeTooOpen(fs.statSync(file).mode, 0o077)) bad(`${file} is accessible by other accounts; chmod 600 it`); return fs.readFileSync(file, 'utf8').trim(); }
