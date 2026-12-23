/**
 * Connector host: the owner's connector file (JSON). It is reviewed configuration, never agent input. It says, per connector, which
 * address it may reach, which credential AIF adds, and for each tool the exact requests that may be sent.
 *
 *   { "connectors": [ { "name": "pay", "type": "http", "origin": "https://api.pay.example",
 *       "credential": { "file": "/home/me/.aif-host/secrets/pay.token", "header": "authorization", "prefix": "Bearer " },
 *       "tools": { "issue_refund": { "requests": { "send": { "method": "POST", "path": "/v1/customers/{customer_id}/refunds" } } } } } ] }
 *
 * type "http"   : AIF's own code sends the one request of the tool and returns the answer.
 * type "module" : a program of yours or of somebody else ("module": full path). It may ask for the listed requests, by name.
 * Strict: unknown settings, wrong types and unsafe file permissions stop the start.
 */
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { privateV4 } from '../dlp.ts';
import { modeTooOpen } from '../platform.ts';

export type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export interface RequestRule {
  method: Method;
  /** "{name}" is replaced by the approved argument of that name. */
  path: string;
  /** Approved arguments sent in the address, by name. */
  query?: string[];
  /** 'args' (default except GET and DELETE): the approved arguments, written by AIF. 'none': no body. 'free': whatever the module gives; AIF cannot vouch for it. */
  body?: 'args' | 'none' | 'free';
  /** How often one approved operation may send it. Default 1. */
  times?: number;
}
export interface ConnectorSpec {
  name: string; type: 'http' | 'module'; module?: string; origin?: string; allowPrivateNetwork: boolean; timeoutMs: number;
  credential?: { file: string; header: string; prefix: string };
  tools: Record<string, { requests: Record<string, RequestRule> }>;
}
export class ConnectorConfigError extends Error {}
const bad = (m: string): never => { throw new ConnectorConfigError(m); };
const obj = (v: unknown, at: string): Record<string, any> => (v && typeof v === 'object' && !Array.isArray(v) ? (v as any) : bad(`${at} must be an object`));
const only = (o: Record<string, unknown>, keys: string[], at: string) => { for (const k of Object.keys(o)) if (!keys.includes(k)) bad(`${at}: unknown setting '${k.slice(0, 40)}'`); };
const NAME = /^[a-z][a-z0-9_-]{0,39}$/, TOOL = /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/, ARG = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const PATH = /^\/(?:[A-Za-z0-9._~:@+,=/-]|\{[A-Za-z_][A-Za-z0-9_]{0,63}\})*$/;
const METHODS: Method[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
/** Headers that belong to the connection or to AIF itself. */
const RESERVED = new Set(['host', 'content-length', 'content-type', 'transfer-encoding', 'connection', 'idempotency-key', 'accept', 'upgrade', 'te', 'trailer', 'expect']);

function rule(raw: unknown, at: string): RequestRule {
  const r = obj(raw, at); only(r, ['method', 'path', 'query', 'body', 'times'], at);
  if (!METHODS.includes(r.method)) bad(`${at}.method must be one of ${METHODS.join(', ')}`);
  if (typeof r.path !== 'string' || !PATH.test(r.path) || r.path.startsWith('//') || r.path.split('/').some((s: string) => s === '.' || s === '..')) bad(`${at}.path must be a plain path such as /v1/items/{id}`);
  if (r.query !== undefined && (!Array.isArray(r.query) || !r.query.every((q: unknown) => typeof q === 'string' && ARG.test(q)))) bad(`${at}.query must be a list of argument names`);
  const noBody = r.method === 'GET'; const body = r.body ?? (noBody || r.method === 'DELETE' ? 'none' : 'args');
  if (!['args', 'none', 'free'].includes(body) || (noBody && body !== 'none')) bad(`${at}.body must be 'args', 'none' or 'free' (and 'none' for GET)`);
  if (r.times !== undefined && (!Number.isInteger(r.times) || r.times < 1 || r.times > 100)) bad(`${at}.times must be a whole number from 1 to 100`);
  return { method: r.method, path: r.path, query: r.query ?? [], body, times: r.times ?? 1 };
}

/** The address: https, or http only to this computer; a private address only when the owner says so. Link-local (cloud metadata) never. */
function origin(raw: unknown, priv: boolean, at: string): string {
  let u: URL | undefined; try { u = new URL(String(raw)); } catch { /* below */ }
  if (!u || u.username || u.password || u.pathname !== '/' || u.search || u.hash || !['https:', 'http:'].includes(u.protocol)) return bad(`${at}.origin must be an address without a path, such as https://api.example.com`);
  const host = u.hostname.replace(/^\[|\]$/g, ''); const loop = host === '127.0.0.1' || host === '::1' || host === 'localhost';
  if (u.protocol === 'http:' && !(loop && priv)) bad(`${at}.origin must use https (http is possible only for this computer, with allowPrivateNetwork)`);
  if (net.isIPv4(host) && privateV4(host) && !priv) bad(`${at}.origin is a private address; set allowPrivateNetwork if that is intended`);
  return u.origin;
}

export function parseConnectors(raw: unknown): ConnectorSpec[] {
  const top = obj(raw, 'connector file'); only(top, ['connectors'], 'connector file'); if (!Array.isArray(top.connectors) || top.connectors.length > 100) bad('connectors must be a list (up to 100)');
  const seen = new Set<string>();
  return top.connectors.map((x: unknown, i: number) => {
    const c = obj(x, `connectors[${i}]`); if (typeof c.name !== 'string' || !NAME.test(c.name)) bad(`connectors[${i}].name must be lower-case letters, digits, - and _`);
    const at = `connector '${c.name}'`; if (seen.has(c.name)) bad(`${at} appears twice`); seen.add(c.name);
    only(c, ['name', 'type', 'module', 'origin', 'allowPrivateNetwork', 'timeoutMs', 'credential', 'tools'], at);
    if (c.type !== 'http' && c.type !== 'module') bad(`${at}.type must be 'http' or 'module'`);
    if ((c.type === 'module') !== (typeof c.module === 'string' && path.isAbsolute(c.module))) bad(`${at}: a module connector needs "module" with a full path, an http connector has none`);
    if (c.allowPrivateNetwork !== undefined && typeof c.allowPrivateNetwork !== 'boolean') bad(`${at}.allowPrivateNetwork must be true or false`);
    if (c.timeoutMs !== undefined && (!Number.isInteger(c.timeoutMs) || c.timeoutMs < 100 || c.timeoutMs > 9_500)) bad(`${at}.timeoutMs must be 100 to 9500 (AIF itself gives up after 10 seconds)`);
    const tools = obj(c.tools, `${at}.tools`); if (!Object.keys(tools).length) bad(`${at} has no tools`);
    const parsed = Object.fromEntries(Object.entries(tools).map(([t, v]) => {
      if (!TOOL.test(t)) bad(`${at}: tool name '${t.slice(0, 40)}' is not valid`);
      const o = obj(v, `${at}.tools.${t}`); only(o, ['requests'], `${at}.tools.${t}`); const rs = Object.entries(obj(o.requests ?? {}, `${at}.tools.${t}.requests`)).map(([n, r]) => { if (!ARG.test(n)) bad(`${at}.tools.${t}: request name '${n.slice(0, 40)}' is not valid`); return [n, rule(r, `${at}.tools.${t}.requests.${n}`)] as const; });
      if (c.type === 'http' && (rs.length !== 1 || rs[0][1].body === 'free' || rs[0][1].times !== 1)) bad(`${at}.tools.${t}: an http connector sends exactly one request, once, built from the approved arguments`);
      return [t, { requests: Object.fromEntries(rs) }];
    }));
    const sends = Object.values(parsed).some((t: any) => Object.keys(t.requests).length); if (sends && c.origin === undefined) bad(`${at} sends requests but has no origin`);
    const o = c.origin === undefined ? undefined : origin(c.origin, c.allowPrivateNetwork === true, at);
    let credential: ConnectorSpec['credential'];
    if (c.credential !== undefined) {
      const k = obj(c.credential, `${at}.credential`); only(k, ['file', 'header', 'prefix'], `${at}.credential`); if (!o) bad(`${at} has a credential but no origin`);
      if (typeof k.file !== 'string' || !path.isAbsolute(k.file)) bad(`${at}.credential.file must be a full path (the credential itself does not belong in this file)`);
      const header = k.header ?? 'authorization'; if (typeof header !== 'string' || !/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(header) || RESERVED.has(header.toLowerCase())) bad(`${at}.credential.header is not allowed`);
      const prefix = k.prefix ?? (header.toLowerCase() === 'authorization' ? 'Bearer ' : ''); if (typeof prefix !== 'string' || !/^[\x20-\x7e]{0,40}$/.test(prefix)) bad(`${at}.credential.prefix is not valid`);
      credential = { file: path.resolve(k.file), header: header.toLowerCase(), prefix };
    }
    return { name: c.name, type: c.type, module: c.type === 'module' ? path.resolve(c.module) : undefined, origin: o, allowPrivateNetwork: c.allowPrivateNetwork === true, timeoutMs: c.timeoutMs ?? 8_000, credential, tools: parsed } as ConnectorSpec;
  });
}

const inside = (dir: string, file: string) => { const r = path.relative(dir, file); return r === '' || (!r.startsWith('..' + path.sep) && r !== '..' && !path.isAbsolute(r)); };
/** `secret`: files and folders of AIF itself. No connector folder may contain one of them, or lie inside one. */
export function loadConnectors(file: string, secret: string[] = []): ConnectorSpec[] {
  const st = fs.statSync(file); if (modeTooOpen(st.mode, 0o022)) bad(`${file} can be changed by other accounts; chmod 600 it`);
  let raw: unknown; try { raw = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { bad(`${file} is not valid JSON`); }
  const list = parseConnectors(raw); const real = (p: string) => { try { return fs.realpathSync(p); } catch { return path.resolve(p); } };
  const keep = [file, ...secret, ...list.flatMap((c) => (c.credential ? [c.credential.file] : []))].map(real);
  for (const c of list) if (c.module) {
    if (!fs.existsSync(c.module)) bad(`connector '${c.name}': ${c.module} does not exist`);
    c.module = real(c.module); const dir = path.dirname(c.module);
    for (const s of keep) if (inside(dir, s) || (fs.existsSync(s) && fs.statSync(s).isDirectory() && inside(s, dir))) bad(`connector '${c.name}': its folder ${dir} would give it access to files of AIF; put the module in a folder of its own`);
  }
  return list;
}
/** Reads the credential of one connector. Its value appears in no error, log or audit entry. */
export function readCredential(c: ConnectorSpec): string | undefined {
  if (!c.credential) return undefined;
  const st = fs.statSync(c.credential.file); if (modeTooOpen(st.mode, 0o077)) bad(`${c.credential.file} is accessible by other accounts; chmod 600 it`);
  const v = fs.readFileSync(c.credential.file, 'utf8').trim(); if (!/^[\x21-\x7e]{8,8192}$/.test(v)) bad(`the credential file of connector '${c.name}' must hold one value of 8 or more characters`);
  return v;
}

/** Address and body of one request, written by AIF from the approved arguments only. */
export function buildRequest(c: ConnectorSpec, r: RequestRule, args: Record<string, unknown>, free?: unknown): { url: string; method: Method; body?: string } {
  const scalar = (k: string): string => { const v = args[k]; if (!['string', 'number', 'boolean'].includes(typeof v) || v === '') throw new ConnectorConfigError(`argument '${k}' is needed in the address`); return String(v); };
  const p = r.path.replace(/\{([^}]+)\}/g, (_m, k: string) => { const v = scalar(k); if (/^\.{1,2}$/.test(v)) throw new ConnectorConfigError(`argument '${k}' is not allowed in the address`); return encodeURIComponent(v); });
  const u = new URL(c.origin + p); if (u.origin !== c.origin || u.pathname !== p) throw new ConnectorConfigError('the address does not match the configured one');
  for (const q of r.query ?? []) if (args[q] !== undefined) u.searchParams.set(q, scalar(q));
  return { url: u.href, method: r.method, body: r.body === 'args' ? JSON.stringify(args) : r.body === 'free' ? JSON.stringify(free ?? null) : undefined };
}
