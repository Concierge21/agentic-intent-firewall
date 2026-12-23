/**
 * Test harness for the Batch 3 HTTP API: the standard test world (test/helpers.ts world(): orgs orgA/orgB, users, tools,
 * policy, agent) on a memory or SQLite backend, every administrator with a password, and a real listening server.
 * Argon2id runs with WEAK parameters here (allowWeakForTests) unless a test asks for production parameters.
 */
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { SimulatedAdapter } from '../../src/index.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';
import type { ApiOptions, HasherOptions } from '../../src/http/index.ts';
import { ANYWHERE, SECRET, world } from '../helpers.ts';

export const WEAK = { params: { m: 256, t: 1, p: 1 }, allowWeakForTests: true };
export const PW: Record<string, string> = {};
export const USERS_A = { superA: 'SUPER_ADMIN', adminA: 'ORG_ADMIN', engineerA: 'SECURITY_ENGINEER', analystA: 'SECURITY_ANALYST', approverA: 'APPROVER', approver2A: 'APPROVER', auditorA: 'AUDITOR' } as const;
export const tmpDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'aif-http-'));

export interface ApiWorldOpts {
  backend?: 'memory' | 'sqlite'; dbPath?: string; anchorDir?: string;
  hasher?: HasherOptions; api?: Partial<ApiOptions>; auth?: Record<string, unknown>; fw?: Record<string, unknown>; limits?: Record<string, number>;
  /** do not set passwords / create extra users (e.g. when reusing a populated database) */
  bare?: boolean;
}
/** Actions that widen authority need the caller's own password (finding SU-1). The harness supplies it for a signed-in test user, unless the test sends it or asks for `unconfirmed`. */
export const CONFIRMED = /^POST \/v1\/(admin\/users(\/[^/]+\/(password|second-factor\/reset))?|auth\/second-factor\/(start|remove)|tools|agents|agents\/[^/]+\/(reinstate|rotate-key)|approvals\/[^/]+\/resume|policies|executions\/[^/]+\/resolve)$|^PUT \/v1\/(dlp-policy|killswitch)$/;
export const confirmed = (method: string, p: string, user: string | undefined, body: unknown): unknown =>
  user && PW[user] && CONFIRMED.test(`${method} ${p}`) && (body === undefined || (typeof body === 'object' && body !== null && !Array.isArray(body) && !('confirmPassword' in body))) ? { ...(body as object), confirmPassword: PW[user] } : body;

export async function apiWorld(o: ApiWorldOpts = {}) {
  const kind = o.backend ?? 'memory';
  const dir = tmpDir(); const dbPath = o.dbPath ?? path.join(dir, 'aif.db'); const anchorDir = o.anchorDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'aif-anchor-'));
  const backend = kind === 'sqlite' ? openSqliteBackend({ path: dbPath, key: SECRET, anchorDir }) : undefined;
  const w = world({ limits: o.limits as any, fw: { agentIsolation: ANYWHERE /* the default has its own tests: test/agent-room */, ...(backend ? { backend } : {}), ...o.fw } });
  w.fw.registry.addUser('orgA', 'superA', 'SUPER_ADMIN'); w.fw.registry.addUser('orgA', 'engineerA', 'SECURITY_ENGINEER');
  const hasher = new PasswordHasher(o.hasher ?? WEAK);
  // generous default limits so tests do not throttle each other; the throttling tests configure their own
  const auth = new AdminAuth(w.fw, SECRET, { hasher, requireSecondFactor: false /* the default (true) has its own tests: second-factor.test.ts */, ...(o.auth as any), throttle: { perAccount: 5, perSource: 100_000, windowMs: 15 * 60_000, ...(o.auth as any)?.throttle } });
  if (!o.bare) {
    let i = 0;
    for (const [u, org] of [...Object.keys(USERS_A).map((u) => [u, 'orgA']), ['adminB', 'orgB'], ['approverB', 'orgB']]) {
      PW[u] = `long-test-pass-${++i}-${Math.random().toString(36).slice(2, 8)}`;           // fresh per world (tests change passwords)
      await auth.setPasswordCli(org, u, PW[u]);
    }
  }
  const logs: Array<Record<string, unknown>> = [];
  const api = createApi({ fw: w.fw, auth, log: (e) => logs.push(e), ...o.api, rate: { perIpPerMinute: 1e6, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6, ...o.api?.rate } });
  const addr = await api.listen(0, '127.0.0.1');
  await hasher.warm();                                                   // listen() warms the dummy hash in the background; finish it so work counters are stable
  const base = `http://127.0.0.1:${addr.port}`;
  const tokens: Record<string, string> = {};
  const req = (method: string, p: string, opt: { token?: string; body?: unknown; headers?: Record<string, string>; rawBody?: string; unconfirmed?: boolean } = {}) =>
    call(base, method, p, opt.unconfirmed || opt.rawBody !== undefined ? opt : { ...opt, body: confirmed(method, p, Object.keys(tokens).find((u) => tokens[u] === opt.token), opt.body) });
  const login = async (userId: string, orgId = userId.endsWith('B') ? 'orgB' : 'orgA', password = PW[userId]) => {
    const r = await req('POST', '/v1/auth/login', { body: { orgId, userId, password } });
    if (r.status !== 200) throw new Error(`login ${userId}: ${r.status} ${JSON.stringify(r.json)}`);
    return (tokens[userId] = r.json.data.token as string);
  };
  const as = (userId: string) => ({
    get: (p: string) => req('GET', p, { token: tokens[userId] }),
    post: (p: string, body?: unknown) => req('POST', p, { token: tokens[userId], body }),
    put: (p: string, body?: unknown) => req('PUT', p, { token: tokens[userId], body }),
  });
  const agent = (key = w.apiKey) => ({
    post: (p: string, body?: unknown) => req('POST', p, { token: key, body }),
    get: (p: string) => req('GET', p, { token: key }),
  });
  /** Opens a session for the agent as `userId` (default adminA, so APPROVERS may approve its requests). */
  const openSession = async (userId = 'adminA', scopeTools?: string[]) => {
    const r = await as(userId).post('/v1/sessions', { agentId: w.agentId, instruction: 'Help customers with orders and refunds', intentContract: { objective: 'Help customers with orders and refunds (test fixture contract)', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] }, ...(scopeTools ? { scopeTools } : {}) });
    if (r.status !== 201) throw new Error('session ' + JSON.stringify(r.json)); return r.json.data.sessionId as string;
  };
  const close = async () => { await api.close({ drainMs: 2000 }); };
  return { ...w, kind, api, auth, hasher, base, addr, req, login, as, agent, tokens, logs, openSession, close, dbPath, anchorDir, backend };
}
export type AW = Awaited<ReturnType<typeof apiWorld>>;

export interface Res { status: number; json: any; text: string; headers: http.IncomingHttpHeaders }
/** Plain node:http client (no fetch: full control over headers and bodies, keep-alive off). */
export function call(base: string, method: string, p: string, o: { token?: string; body?: unknown; headers?: Record<string, string>; rawBody?: string; signal?: AbortSignal } = {}): Promise<Res> {
  const u = new URL(base);
  const body = o.rawBody !== undefined ? o.rawBody : o.body !== undefined ? JSON.stringify(o.body) : undefined;
  const headers: Record<string, string> = { connection: 'close', ...(body !== undefined ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : {}), ...(o.token ? { authorization: `Bearer ${o.token}` } : {}), ...o.headers };
  return new Promise((resolve, reject) => {
    const r = http.request({ host: u.hostname, port: u.port, method, path: p, headers, signal: o.signal }, (res) => {
      const chunks: Buffer[] = []; res.on('data', (d) => chunks.push(d));
      res.on('end', () => { const text = Buffer.concat(chunks).toString('utf8'); let json: any; try { json = JSON.parse(text); } catch { json = undefined; } resolve({ status: res.statusCode ?? 0, json, text, headers: res.headers }); });
    });
    r.on('error', reject);
    if (body !== undefined) r.write(body);
    r.end();
  });
}
export const codesOf = (r: Res) => (r.json?.data?.findings ?? []).map((f: any) => f.code);
/** A pay adapter that waits for `release()` before answering (to hold an execution in flight). */
export function gatedPay() {
  let release!: () => void; const gate = new Promise<void>((r) => (release = r));
  const calls: unknown[] = [];
  const a = { name: 'pay', mode: 'live' as const, providerClass: 'P2' as const, validateResult: () => true, execute: async (_t: string, args: any) => { calls.push(args); await gate; return { refunded: args.amount }; } };
  return { adapter: a, release: () => release(), calls };
}
export { SimulatedAdapter };
