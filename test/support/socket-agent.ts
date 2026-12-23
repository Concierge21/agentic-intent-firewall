/** Tests only: an agent on the engine socket, named by its old key. It enrolls over that socket and signs every call (see agent-client.ts). */
import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts';
import { sha256 } from '../../src/crypto.ts';
import { EngineClient } from '../../src/owner/client.ts';
import type { Outcome } from '../../src/types.ts';
import type { ProtectedRequest } from '../../src/gateway.ts';
import type { Held } from './agent-client.ts';
const held = new Map<string, Promise<Held>>(); const WORN = /^(CREDENTIAL_(EXPIRED|REVOKED|SUPERSEDED|CONTEXT_CHANGED)|UNAUTHENTICATED|PROOF_STALE)$/;
export class SocketAgent extends EngineClient {
  private async sign<T>(key: string, sessionId: string, op: string, h: string, f: (proof: string) => Promise<T>, worn: (r: T) => boolean): Promise<T> {
    if (!key.startsWith('aifk.')) return f(key); const k = `${key}|${sessionId}`;
    const go = async (again: boolean) => {
      const was = held.get(k); if (!was || again) { await was?.catch(() => {}); if (held.get(k) === was) { const n = new HeldKey(); const p = super.enrollAgent(key, { sessionId, publicKey: n.publicKey, possession: n.possession(sha256(key)) }).then((c) => ({ key: n, c, skew: c.issuedAt - Date.now() })); p.catch(() => { if (held.get(k) === p) held.delete(k); }); held.set(k, p); } }
      const x = await held.get(k)!; return f(x.key.proof(x.c.credentialId, op, h, Date.now() + x.skew!));
    };
    try { const r = await go(false); return worn(r) ? await go(true) : r; } catch (e) { if (!WORN.test((e as any)?.code)) throw e; return go(true); }
  }
  override async submit(req: ProtectedRequest): Promise<Outcome> {
    try { return await this.sign(String(req.apiKey), req.sessionId, 'submit', PAYLOAD.submit(req), (p) => super.submit({ ...req, apiKey: p }), (r) => r.status === 'DENIED' && WORN.test(r.findings[0]?.code)); }
    catch (e) { const code = String((e as any)?.code ?? e); if (code === 'ENGINE_UNAVAILABLE' || code === 'ENGINE_CONNECTION_LOST') return super.submit({ ...req, apiKey: 'none' }); return { decision: 'BLOCK', status: 'DENIED', correlationId: '', risk: 'HIGH', reasons: [], explanation: code, findings: [{ code, severity: 'high', detail: '' }] }; }
  }
  override agentToolCatalog(key: string, sessionId: string) { return this.sign(key, sessionId, 'catalog', PAYLOAD.of({ sessionId }), (p) => super.agentToolCatalog(p, sessionId), () => false); }
  override agentOutboundPermit(key: string, sessionId: string) { return this.sign(key, sessionId, 'outbound', PAYLOAD.of({ sessionId }), (p) => super.agentOutboundPermit(p, sessionId), () => false); }
  override agentOutboundRecord(key: string, sessionId: string, what: unknown) { return this.sign(key, sessionId, 'outbound-record', PAYLOAD.of({ sessionId, what }), (p) => super.agentOutboundRecord(p, sessionId, what), () => false); }
}
