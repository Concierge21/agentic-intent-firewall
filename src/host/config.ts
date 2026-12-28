/**
 * Host runtime v1: where AIF keeps its files on the owner's computer, and the owner's settings (host/config.json).
 *
 *   <home>/data/aif.db        the AIF database           <home>/anchors/     rollback anchors (never back up together with data/)
 *   <home>/keys/              signing key and keyring    <home>/secrets/     tunnel token, alert secret (0600)
 *   <home>/host/              lock, run state, host journal, access log, recovery log, devices, offline queue
 * Settings are validated on every load; an invalid file stops the start with a message instead of being guessed at.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { parseRemoteAgents } from '../isolation.ts';

export type ProviderId = 'tailscale-serve' | 'cloudflare-quick' | 'cloudflare-named' | 'tailscale-funnel';
export const PROVIDER_IDS: readonly ProviderId[] = ['tailscale-serve', 'cloudflare-quick', 'cloudflare-named', 'tailscale-funnel'];
export interface HostConfig {
  port: number;                 // the address the owner opens: http://127.0.0.1:<port>
  remotePort: number;           // loopback port the tunnel program talks to; 0 = any free port (a named Cloudflare tunnel needs a fixed one)
  openBrowser: boolean;
  /** true (default): without a second factor an account can sign in and look, but not approve or change anything that widens authority */
  requireSecondFactor: boolean;
  /** addresses of other computers whose agents you vouch for; agents on this computer always need an agent room */
  remoteAgents: string[];
  /** Only while agents are moved from long-lived keys to tickets: a time at most 30 days away. */
  legacyAgentKeysUntil: string;
  connectivity: { enabled: boolean; probes: string[] };
  remote: { hostname: string; maxHours: number; resumeAfterRestart: boolean; allowedLogins: string[] };
  alerts: { webhookUrl: string; /** the receiver stands in the owner's own network */ allowPrivateNetwork: boolean };
  /** Encrypted copies made while AIF runs. everyHours 0 = off. folder '' = <home>/backups. AIF never deletes a backup. */
  backup: { everyHours: number; folder: string };
  /** AIF's five internal agents, run by the Host Manager on Linux, without network. everyHours 0 = off. */
  agents: { everyHours: number };
  cost: { watts: number; hoursPerDay: number; pricePerKwh: number; currency: string; commercialUse: boolean };
}
export const DEFAULTS: HostConfig = {
  port: 4173, remotePort: 0, openBrowser: true, requireSecondFactor: true, remoteAgents: [], legacyAgentKeysUntil: '',
  connectivity: { enabled: true, probes: ['one.one.one.one:443', 'dns.google:443'] },
  remote: { hostname: '', maxHours: 8, resumeAfterRestart: false, allowedLogins: [] },
  alerts: { webhookUrl: '', allowPrivateNetwork: false },
  backup: { everyHours: 24, folder: '' }, agents: { everyHours: 24 },
  cost: { watts: 0, hoursPerDay: 0, pricePerKwh: 0, currency: 'USD', commercialUse: true },
};
export const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export class HostConfigError extends Error {}
const bad = (m: string): never => { throw new HostConfigError(m); };
const num = (v: unknown, k: string, lo: number, hi: number, int = false): number => (typeof v === 'number' && Number.isFinite(v) && v >= lo && v <= hi && (!int || Number.isInteger(v)) ? v : bad(`${k} must be ${int ? 'a whole number' : 'a number'} from ${lo} to ${hi}`));
const bool = (v: unknown, k: string): boolean => (typeof v === 'boolean' ? v : bad(`${k} must be true or false`));

/** Strict: unknown keys, wrong types and out-of-range values are refused. Missing keys take the default. */
export function parseConfig(raw: unknown): HostConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('config.json must be a JSON object');
  const merge = (d: any, v: any, at: string): any => {
    for (const k of Object.keys(v)) if (!Object.hasOwn(d, k)) bad(`unknown setting ${at}${k}`);
    return Object.fromEntries(Object.entries(d).map(([k, dv]) => {
      if (v[k] === undefined) return [k, structuredClone(dv)];
      if (dv && typeof dv === 'object' && !Array.isArray(dv)) { if (!v[k] || typeof v[k] !== 'object' || Array.isArray(v[k])) bad(`${at}${k} must be an object`); return [k, merge(dv, v[k], `${at}${k}.`)]; }
      return [k, v[k]];
    }));
  };
  const { requireAgentIsolation: _old, ...rest } = raw as Record<string, unknown>;              // a setting of 2026-12-23: isolation is always required now, whatever it says
  const c = merge(DEFAULTS, rest, '') as HostConfig;
  num(c.port, 'port', 1024, 65535, true); if (c.remotePort !== 0) num(c.remotePort, 'remotePort', 1024, 65535, true);
  if (c.remotePort === c.port) bad('remotePort must differ from port');
  bool(c.openBrowser, 'openBrowser'); bool(c.requireSecondFactor, 'requireSecondFactor'); c.remoteAgents = parseRemoteAgents(c.remoteAgents); if (c.legacyAgentKeysUntil !== '' && !(typeof c.legacyAgentKeysUntil === 'string' && /^\d{4}-\d\d-\d\dT/.test(c.legacyAgentKeysUntil))) bad('legacyAgentKeysUntil must be a time such as 2026-01-31T00:00:00Z'); bool(c.connectivity.enabled, 'connectivity.enabled'); bool(c.remote.resumeAfterRestart, 'remote.resumeAfterRestart'); bool(c.cost.commercialUse, 'cost.commercialUse');
  if (!Array.isArray(c.connectivity.probes) || c.connectivity.probes.length > 5 || !c.connectivity.probes.every((p) => typeof p === 'string' && /^[a-z0-9.-]{1,253}:\d{1,5}$/i.test(p))) bad('connectivity.probes must be up to 5 host:port entries');
  if (typeof c.remote.hostname !== 'string' || (c.remote.hostname !== '' && !HOSTNAME.test(c.remote.hostname))) bad('remote.hostname must be a plain host name such as aif.example.com');
  num(c.remote.maxHours, 'remote.maxHours', 0.25, 168);
  if (!Array.isArray(c.remote.allowedLogins) || c.remote.allowedLogins.length > 50 || !c.remote.allowedLogins.every((x) => typeof x === 'string' && x.length > 0 && x.length <= 200)) bad('remote.allowedLogins must be a list of names');
  if (typeof c.alerts.webhookUrl !== 'string') bad('alerts.webhookUrl must be text'); bool(c.alerts.allowPrivateNetwork, 'alerts.allowPrivateNetwork');
  if (c.alerts.webhookUrl) { let u: URL | undefined; try { u = new URL(c.alerts.webhookUrl); } catch { /* below */ } if (!u || u.username || u.password || (u.protocol !== 'https:' && !(u.protocol === 'http:' && u.hostname === '127.0.0.1'))) bad('alerts.webhookUrl must be an https address without credentials'); }
  num(c.backup.everyHours, 'backup.everyHours', 0, 24 * 31); if (typeof c.backup.folder !== 'string' || (c.backup.folder !== '' && !path.isAbsolute(c.backup.folder))) bad('backup.folder must be a full folder path, or empty');
  num(c.agents.everyHours, 'agents.everyHours', 0, 24 * 31);
  num(c.cost.watts, 'cost.watts', 0, 5000); num(c.cost.hoursPerDay, 'cost.hoursPerDay', 0, 24); num(c.cost.pricePerKwh, 'cost.pricePerKwh', 0, 100000);
  if (typeof c.cost.currency !== 'string' || !/^[A-Z]{3}$/.test(c.cost.currency)) bad('cost.currency must be a 3-letter code');
  return c;
}

export interface Paths { home: string; db: string; anchors: string; signingKey: string; keyring: string; host: string; config: string; tunnelToken: string; alertSecret: string; connectors: string; backupKey: string; backups: string; at: (name: string) => string }
export function pathsFor(home = process.env.AIF_HOME || path.join(os.homedir(), '.aif-host')): Paths {
  const h = path.resolve(home); const host = path.join(h, 'host');
  return { home: h, db: path.join(h, 'data', 'aif.db'), anchors: path.join(h, 'anchors'), signingKey: path.join(h, 'keys', 'signing.key'), keyring: path.join(h, 'keys', 'ring'), host,
    config: path.join(host, 'config.json'), tunnelToken: path.join(h, 'secrets', 'tunnel.token'), alertSecret: path.join(h, 'secrets', 'alerts.key'), connectors: path.join(host, 'connectors.json'), backupKey: path.join(h, 'keys', 'backup.key'), backups: path.join(h, 'backups'), at: (n) => path.join(host, n) };
}
export function ensureDirs(p: Paths): void {
  for (const d of [p.home, path.dirname(p.db), p.anchors, path.dirname(p.signingKey), p.host, path.dirname(p.tunnelToken)]) { fs.mkdirSync(d, { recursive: true, mode: 0o700 }); fs.chmodSync(d, 0o700); }
}
/** Whole-file replace: a crash leaves either the old or the new content, never half of it. */
export function writePrivate(file: string, data: string): void {
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  const fd = fs.openSync(tmp, 'wx', 0o600); try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
}
export function loadConfig(p: Paths): HostConfig {
  if (!fs.existsSync(p.config)) return structuredClone(DEFAULTS);
  let raw: unknown; try { raw = JSON.parse(fs.readFileSync(p.config, 'utf8')); } catch { bad(`${p.config} is not valid JSON`); }
  return parseConfig(raw);
}
export const isSetUp = (p: Paths): boolean => fs.existsSync(p.at('setup-complete'));
