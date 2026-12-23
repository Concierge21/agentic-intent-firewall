/** Platform v1: the two ways to reach the broker: in-process (tests) and over its Unix socket (agents in their own process). */
import net from 'node:net';
import { CredentialHolder, CredentialedEngine } from '../agent-proof.ts';
import type { IssuedCredential } from '../agent-proof.ts';
import { randomId } from '../crypto.ts';
import { AifError } from '../types.ts';
import { signEnvelope } from './journal.ts';
import type { OpsClient, Reply } from './agents.ts';

type Cred = { ticket: string; sessionId: string; privatePem: string };
type Send = (m: Record<string, unknown>) => Promise<any>;
/** The agent enrolls with its ticket and signs every call with a key that exists only in its own memory. */
function make(cred: Cred, send: Send, now?: () => number): OpsClient & { close(): void; holder: CredentialHolder } {
  const ask = async (credential: 'enroll' | 'renew', from: string, p: object): Promise<IssuedCredential> => { const r = await send({ credential, from, p }); if (!r.c) throw new AifError(String(r.e?.code ?? 'ENGINE_UNAVAILABLE'), String(r.e?.message ?? 'no answer')); return r.c; };
  const holder = new CredentialHolder({ enrollAgent: (t, p) => ask('enroll', t, p), renewAgent: (t, p) => ask('renew', t, p) }, { ticket: cred.ticket, now });
  const engine = new CredentialedEngine({ submit: ({ apiKey, sessionId, requestId: _r, approvalId, tool: _t, args: _a, ...x }) => { const { env, sig } = (x as unknown as { signed: { env: unknown; sig: string } }).signed; return send({ apiKey, sessionId, env, sig, approvalId }); }, agentToolCatalog: () => [] }, holder);
  return { holder, close: () => holder.close(), async call(tool, args = {}, approvalId) {
    const env = { tool, args, requestId: randomId('ops') }; const o = await engine.submit({ apiKey: '', sessionId: cred.sessionId, tool, args, requestId: env.requestId, approvalId, signed: { env, sig: signEnvelope(env, cred.privatePem) } } as any);
    return { status: o.status, result: o.result, codes: (o.findings ?? []).map((f: any) => f.code), approvalId: o.approvalId } satisfies Reply;
  } };
}
export const localClient = (b: { call(m: any): Promise<any>; credential(m: any): IssuedCredential; now(): number }, cred: Cred): OpsClient => make(cred, async (m) => { if (!m.credential) return b.call(m); try { return { c: b.credential(m) }; } catch (e) { return { e }; } }, () => b.now());
export async function socketClient(path: string, cred: Cred): Promise<OpsClient & { close(): void }> {
  const s = net.createConnection(path); await new Promise<void>((r, j) => { s.once('connect', r); s.once('error', j); }); s.setEncoding('utf8');
  const wait = new Map<number, (o: any) => void>(); let n = 0, buf = ''; s.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); wait.get(m.n)?.(m.o); wait.delete(m.n); } });
  let gone = false; const lost = { status: 'DENIED', findings: [{ code: 'OPS_DISCONNECTED' }] }; s.on('error', () => { /* 'close' follows */ });
  s.on('close', () => { gone = true; for (const f of wait.values()) f(lost); wait.clear(); });
  const client = make(cred, (m) => new Promise((r) => { if (gone) return r(lost); const k = ++n; wait.set(k, r); s.write(JSON.stringify({ ...m, n: k }) + '\n'); })); return { ...client, close: () => { client.close(); s.end(); } };
}
