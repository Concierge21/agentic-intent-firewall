/**
 * For tests only. The older tests name an agent by its long-lived key. AIF no longer accepts such a key for an action, so this client does what a
 * real agent does: it enrolls (with the old key, inside the migration period), keeps the credential, renews it, and signs every call. Nothing in
 * AIF is switched off: each call below goes through the same checks as one of a real agent. Tests of the credentials use tickets, not this file.
 */
import { createPrivateKey } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Firewall as Real } from '../../src/index.ts';
import type { FirewallOptions } from '../../src/index.ts';
import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts';
import type { IssuedCredential } from '../../src/agent-proof.ts';
import { CredentialRefused } from '../../src/credentials.ts';
import { sha256 } from '../../src/crypto.ts';
import { AifError } from '../../src/types.ts';
import type { Outcome } from '../../src/types.ts';

export interface Held { key: HeldKey; c: IssuedCredential; skew?: number }
const WORN = new Set(['CREDENTIAL_EXPIRED', 'CREDENTIAL_REVOKED', 'CREDENTIAL_SUPERSEDED', 'CREDENTIAL_CONTEXT_CHANGED', 'UNAUTHENTICATED']);
const oldKey = (x: unknown): x is string => typeof x === 'string' && x.startsWith('aifk.');
export function shared(dir: string, k: string, mine: Held | undefined, now: () => number, enroll: () => Held): Held {
  fs.mkdirSync(dir, { recursive: true }); const f = path.join(dir, sha256(k).slice(0, 20)), lock = f + '.lock'; const until = Date.now() + 20_000;
  for (;;) try { fs.mkdirSync(lock); break; } catch { if (Date.now() > until) throw new Error('test agent: lock'); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); }
  try {
    if (fs.existsSync(f)) { const j = JSON.parse(fs.readFileSync(f, 'utf8')); if (j.c.credentialId !== mine?.c.credentialId && now() < j.c.expiresAt) return { c: j.c, key: Object.assign(Object.create(HeldKey.prototype), { key: createPrivateKey({ key: j.jwk, format: 'jwk' }), publicKey: j.jwk.x }) }; }
    const x = enroll(); fs.writeFileSync(f + '.new', JSON.stringify({ c: x.c, jwk: (x.key as any).key.export({ format: 'jwk' }) })); fs.renameSync(f + '.new', f); return x;
  } finally { fs.rmdirSync(lock); }
}
export class Firewall extends Real {
  private held = new Map<string, Held>(); private clock: () => number;
  constructor(o: FirewallOptions) { const now = o.now ?? Date.now; super({ legacyAgentKeys: { until: now() + 29 * 86_400_000 }, ...o }); this.clock = now; }
  private take(key: string, sessionId: string, again: boolean): Held {
    const k = `${key}|${sessionId}`; const h = this.held.get(k); if (h && !again && this.clock() < h.c.expiresAt) return h;
    const enroll = (): Held => { const n = new HeldKey(); const c = super.enrollAgent(key, { sessionId, publicKey: n.publicKey, possession: n.possession(sha256(key)) }); return { key: n, c }; };
    const x = this.shared ? shared(this.shared, k, h, () => this.clock(), enroll) : enroll(); this.held.set(k, x); return x;
  }
  /** Several test processes on one database play ONE agent, so they must hold one credential: it lies in a file next to the test database. */
  private get shared(): string | undefined { const p = this.backend.kind === 'sqlite' ? String((this.backend as any).db.path ?? '') : ''; return p && !p.startsWith(':') ? p + '.test-agent' : undefined; }
  /** Signs for `op`; when the credential has worn out in the meantime, enrolls once more, exactly as a restarted agent would. */
  private with<T>(key: string, sessionId: string, op: string, h: () => string, f: (proof: string) => T): T {
    const go = (again: boolean) => { const x = this.take(key, sessionId, again); return f(x.key.proof(x.c.credentialId, op, h(), this.clock())); };
    try { return go(false); } catch (e) { if (!WORN.has((e as AifError)?.code)) throw e; return go(true); }
  }
  private async asked<T extends Outcome>(key: string, sessionId: string, op: string, h: () => string, f: (proof: string) => Promise<T>): Promise<T> {
    const go = async (again: boolean) => { const x = this.take(key, sessionId, again); return f(x.key.proof(x.c.credentialId, op, h(), this.clock())); };
    try { const o = await go(false); return WORN.has(o.findings[0]?.code) && o.status === 'DENIED' ? await go(true) : o; }
    catch (e) { if (e instanceof CredentialRefused) return this.refusal(e) as T; if (e instanceof AifError && e.code === 'CLOCK_UNTRUSTED') throw e; return f('unusable'); /* no credential to be had (a database that is locked, closed or read-only): the call goes out all the same, and AIF must refuse it by itself */ }
  }
  override authorize(req: any, from?: string) { return oldKey(req?.apiKey) && from === undefined ? this.asked(req.apiKey, req.sessionId, 'submit', () => PAYLOAD.submit(req), (p) => super.authorize({ ...req, apiKey: p }, from)) : super.authorize(req, from); }
  override executeAs(key: unknown, token: string, args: Record<string, unknown>) {
    if (!oldKey(key)) return super.executeAs(key, token, args); let s: string | undefined; try { s = JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString()).session; } catch { /* not one of AIF's */ } s ??= this.sessionsOf(key)[0]; if (!s) return super.executeAs(key, token, args);
    return this.asked(key, s, 'execute', () => PAYLOAD.of({ executionToken: token, args }), (p) => super.executeAs(p, token, args));
  }
  private sessionsOf(key: string): string[] { return [...this.held.keys()].filter((k) => k.startsWith(key + '|')).map((k) => k.split('|')[1]); }
  /** Asks with each session the key has used, because a credential answers for its own session only. */
  private anywhere<T>(key: string, op: string, payload: unknown, f: (proof: string) => T): T {
    let last: unknown = new AifError('UNAUTHENTICATED', 'no session'); for (const s of this.sessionsOf(key)) try { return this.with(key, s, op, () => PAYLOAD.of(payload), f); } catch (e) { last = e; } throw last;
  }
  override agentExecutionStatus(key: unknown, q: any) { return oldKey(key) ? this.anywhere(key, 'execution', q, (p) => super.agentExecutionStatus(p, q)) : super.agentExecutionStatus(key, q); }
  override agentApprovalStatus(key: unknown, approvalId: string) { return oldKey(key) ? this.anywhere(key, 'approval', { approvalId }, (p) => super.agentApprovalStatus(p, approvalId)) : super.agentApprovalStatus(key, approvalId); }
  override agentRequestStatus(key: unknown, requestId: string) { return oldKey(key) ? this.anywhere(key, 'request', { requestId }, (p) => super.agentRequestStatus(p, requestId)) : super.agentRequestStatus(key, requestId); }
  override agentToolCatalog(key: unknown, sessionId: string, from?: string) { return oldKey(key) && from === undefined ? this.with(key, sessionId, 'catalog', () => PAYLOAD.of({ sessionId }), (p) => super.agentToolCatalog(p, sessionId, from)) : super.agentToolCatalog(key, sessionId, from); }
  override agentOutboundPermit(key: unknown, sessionId: string, from?: string) { return oldKey(key) && from === undefined ? this.with(key, sessionId, 'outbound', () => PAYLOAD.of({ sessionId }), (p) => super.agentOutboundPermit(p, sessionId, from)) : super.agentOutboundPermit(key, sessionId, from); }
  override agentOutboundRecord(key: unknown, sessionId: string, what: any, from?: string) { return oldKey(key) && from === undefined ? this.with(key, sessionId, 'outbound-record', () => PAYLOAD.of({ sessionId, what }), (p) => super.agentOutboundRecord(p, sessionId, what, from)) : super.agentOutboundRecord(key, sessionId, what, from); }
  override agentIngest(key: unknown, sessionId: string, c: { source: string; text: string }) { return oldKey(key) ? this.with(key, sessionId, 'content', () => PAYLOAD.of({ sessionId, source: c.source, text: c.text }), (p) => super.agentIngest(p, sessionId, c)) : super.agentIngest(key, sessionId, c); }
}
