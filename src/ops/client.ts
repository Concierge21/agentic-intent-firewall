/** Platform v1: the two ways to reach the broker: in-process (tests) and over its Unix socket (agents in their own process). */
import net from 'node:net';
import { randomId } from '../crypto.ts';
import { signEnvelope } from './journal.ts';
import type { OpsClient, Reply } from './agents.ts';

type Cred = { apiKey: string; sessionId: string; privatePem: string };
type Send = (m: Record<string, unknown>) => Promise<any>;
function make(cred: Cred, send: Send): OpsClient {
  return { async call(tool, args = {}, approvalId) {
    const env = { tool, args, requestId: randomId('ops') }; const o = await send({ apiKey: cred.apiKey, sessionId: cred.sessionId, env, sig: signEnvelope(env, cred.privatePem), approvalId });
    return { status: o.status, result: o.result, codes: (o.findings ?? []).map((f: any) => f.code), approvalId: o.approvalId } satisfies Reply;
  } };
}
export const localClient = (b: { call(m: any): Promise<any> }, cred: Cred): OpsClient => make(cred, (m) => b.call(m));
export async function socketClient(path: string, cred: Cred): Promise<OpsClient & { close(): void }> {
  const s = net.createConnection(path); await new Promise<void>((r, j) => { s.once('connect', r); s.once('error', j); }); s.setEncoding('utf8');
  const wait = new Map<number, (o: any) => void>(); let n = 0, buf = ''; s.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); wait.get(m.n)?.(m.o); wait.delete(m.n); } });
  let gone = false; const lost = { status: 'DENIED', findings: [{ code: 'OPS_DISCONNECTED' }] }; s.on('error', () => { /* 'close' follows */ });
  s.on('close', () => { gone = true; for (const f of wait.values()) f(lost); wait.clear(); });
  return { ...make(cred, (m) => new Promise((r) => { if (gone) return r(lost); const k = ++n; wait.set(k, r); s.write(JSON.stringify({ ...m, n: k }) + '\n'); })), close: () => s.end() };
}
