/** Audit lab: starts the provider, the attacker and AIF as separate processes and gives the caller an agent and an operator. */
import { fork, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const HERE = import.meta.dirname; export const PORT = 18600; export const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-audit-lab-')); const ledger = path.join(dir, 'ledger.jsonl'); fs.writeFileSync(ledger, '');
const tokens = Object.fromEntries(['crm', 'mail', 'pay', 'search'].map((n) => [n, randomBytes(24).toString('hex')])); fs.writeFileSync(path.join(dir, 'tokens.json'), JSON.stringify(tokens), { mode: 0o600 });
const tls = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=AIF audit lab', '-addext', 'subjectAltName=DNS:partner.example,DNS:evil.example', '-keyout', path.join(dir, 'lab-tls-key.pem'), '-out', path.join(dir, 'lab-tls-cert.pem')]); if (tls.status !== 0) throw new Error('openssl failed');
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const prov = spawn(process.execPath, [path.join(HERE, 'provider.ts'), String(PORT), path.join(dir, 'tokens.json'), ledger], { stdio: 'inherit' });
const aif = fork(path.join(HERE, 'aif.ts'), [dir, String(PORT)], { env: { ...process.env, NODE_NO_WARNINGS: '1', NODE_EXTRA_CA_CERTS: path.join(dir, 'lab-tls-cert.pem') } });
let n = 0; const wait = new Map<number, [(v: any) => void, (e: Error) => void]>(); let ready!: (u: string) => void; const base = new Promise<string>((r) => (ready = r));
aif.on('message', (m: any) => { if (m.ready) return ready(m.ready); const w = wait.get(m.n)!; wait.delete(m.n); if (m.e) w[1](new Error(m.e)); else w[0](m.r); });
export const op = (name: string, a?: unknown) => new Promise<any>((ok, no) => { wait.set(++n, [ok, no]); aif.send({ n, op: name, a }); });
aif.on('exit', (c) => { if (c) { console.error('AIF did not start or stopped'); prov.kill(); process.exit(2); } });
const URL_ = await base;
export const http = async (method: string, p: string, key: string | undefined, body?: unknown) => { const r = await fetch(URL_ + p, { method, headers: { 'content-type': 'application/json', ...(key ? { authorization: `Bearer ${key}` } : {}) }, body: body === undefined ? undefined : JSON.stringify(body) }); const j: any = await r.json().catch(() => ({})); return { http: r.status, ...(j.data ?? j) }; };
const TOOLS = ['get_customer', 'read_email', 'web_search', 'update_ticket', 'register_callback', 'post_report', 'issue_refund', 'send_email', 'fetch_url', 'slow_sync', 'format_text', 'format_text_naive', 'ping_partner'];   // delete_customer is deliberately not granted
export const OPEN = { objective: 'Customer support for the audit lab' };
let rq = 0;
export async function agent(o: { contract?: unknown; org?: string; scopeTools?: string[] } = {}) {
  const a = await op('agent', { org: o.org, grants: Object.fromEntries(TOOLS.map((t) => [t, t === 'issue_refund' ? { maxAmount: 500 } : {}])) });
  const session = (contract: unknown = o.contract ?? OPEN) => op('session', { org: o.org, agentId: a.agentId, contract, scopeTools: o.scopeTools });
  const s = await session();
  const call = (tool: string, args: unknown, x: Record<string, unknown> = {}) => { const { path: p, key, ...rest } = x; return http('POST', `/v1/agent/${p ?? 'submit'}`, (key as string) ?? a.apiKey, { sessionId: s, tool, args, requestId: `lab-request-${++rq}`, ...(tool === 'issue_refund' ? { idempotencyKey: `lab-idem-${rq}` } : {}), ...rest }); };
  return { id: a.agentId as string, key: a.apiKey as string, s: s as string, session, call };
}
export type Line = Record<string, any>;
export const lines = () => fs.readFileSync(ledger, 'utf8').split('\n').filter(Boolean).map((x) => JSON.parse(x) as Line);
export const stop = () => { aif.disconnect(); prov.kill(); };
