/**
 * Short-lived agent credentials, the holder's side and the wire format. No storage, no decisions.
 *
 * A credential is a key pair the holder makes in its own memory plus a record in AIF's database. What crosses the wire is never the
 * private key, but one PROOF per call: `aifc.<body>.<signature>`. The body names the credential, a number used once, the time, the
 * operation and the hash of exactly this request. A copied proof is useless: its number is used, and it fits no other request.
 */
import { createPublicKey, generateKeyPairSync, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { canonical, hashOf, sha256 } from './crypto.ts';
import { AifError } from './types.ts';
import type { Outcome, ToolSpec } from './types.ts';
import type { ProtectedRequest } from './gateway.ts';
import type { AgentEngine } from './owner/protocol.ts';

export const PROOF_PREFIX = 'aifc.', TICKET_PREFIX = 'aife.', KEY_PREFIX = 'aifk.';
export interface ProofBody { c: string; n: string; t: number; op: string; h: string }
const PROOF_RE = /^aifc\.([A-Za-z0-9_-]{40,900})\.([A-Za-z0-9_-]{86})$/;
const said = (body: string) => Buffer.from('aif-agent-proof-1\n' + body);

export function parseProof(raw: unknown): { body: ProofBody; text: string; sig: Buffer } | null {
  const m = typeof raw === 'string' ? PROOF_RE.exec(raw) : null; if (!m) return null;
  try {
    const b = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')) as ProofBody;
    if (typeof b.c !== 'string' || !/^crd_[0-9a-f]{24}$/.test(b.c) || typeof b.n !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(b.n) || !Number.isSafeInteger(b.t) || typeof b.op !== 'string' || typeof b.h !== 'string' || !/^[0-9a-f]{64}$/.test(b.h)) return null;
    return { body: b, text: m[1], sig: Buffer.from(m[2], 'base64url') };
  } catch { return null; }
}
/** A raw Ed25519 public key, 32 bytes in base64url. */
export const PUBLIC_KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const publicKeyOf = (raw: string): KeyObject => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw }, format: 'jwk' });
export function proofHolds(p: { text: string; sig: Buffer }, publicKey: string): boolean { try { return edVerify(null, said(p.text), publicKeyOf(publicKey), p.sig); } catch { return false; } }
/** The same check on another thread: it is the one costly calculation of a call, and several calls can do it at the same time. */
export function proofHoldsAsync(p: { text: string; sig: Buffer }, publicKey: string): Promise<boolean> { return new Promise((ok) => { try { edVerify(null, said(p.text), publicKeyOf(publicKey), p.sig, (e, good) => ok(!e && good === true)); } catch { ok(false); } }); }
/** Said by a new key at enrollment and renewal: "I am held by the one who asks". `to` = hash of the ticket, or the id of the credential that is renewed. */
const possession = (to: string, publicKey: string) => Buffer.from(`aif-agent-key-1\n${to}\n${publicKey}`);
export function possessionHolds(to: string, publicKey: string, sig: unknown): boolean { try { return typeof sig === 'string' && PUBLIC_KEY_RE.test(publicKey) && edVerify(null, possession(to, publicKey), publicKeyOf(publicKey), Buffer.from(sig, 'base64url')); } catch { return false; } }

/** What each operation signs. Both sides use this one list. */
export const PAYLOAD = {
  submit: (r: ProtectedRequest) => hashOf({ sessionId: r.sessionId, tool: r.tool, args: r.args, idempotencyKey: r.idempotencyKey, approvalId: r.approvalId, requestId: r.requestId }),
  of: (v: unknown) => hashOf(v),
  /** HTTP: the body exactly as sent */
  body: (text: string) => sha256(text),
};
export class HeldKey {
  readonly publicKey: string; private key: KeyObject;
  constructor() { const k = generateKeyPairSync('ed25519'); this.key = k.privateKey; this.publicKey = (k.publicKey.export({ format: 'jwk' }) as { x: string }).x; }
  possession(to: string): string { return edSign(null, possession(to, this.publicKey), this.key).toString('base64url'); }
  proof(credentialId: string, op: string, h: string, t: number): string {
    const text = Buffer.from(canonical({ c: credentialId, n: randomBytes(16).toString('base64url'), t, op, h })).toString('base64url');
    return `${PROOF_PREFIX}${text}.${edSign(null, said(text), this.key).toString('base64url')}`;
  }
}

export interface IssuedCredential { credentialId: string; sessionId: string; agentId: string; tools: string[]; issuedAt: number; expiresAt: number }
/** Where a holder gets and renews its credential: the engine itself, the engine owner's socket, or the HTTP API. */
export interface CredentialSource {
  enrollAgent(ticket: string, p: { sessionId?: string; publicKey: string; possession: string }): IssuedCredential | Promise<IssuedCredential>;
  renewAgent(proof: string, p: { publicKey: string; possession: string }): IssuedCredential | Promise<IssuedCredential>;
}
/** `renewOp`/`renewHash`: what a renewal signs on this way to AIF. */
export interface HolderOptions { ticket: string; /** only with an old agent key during a migration */ sessionId?: string; now?: () => number; renewOp?: string; renewHash?: (p: object) => string; onLost?: (why: string) => void }
/**
 * Keeps one credential alive in memory: enrolls once with the ticket, renews at two thirds of its life with a NEW key each time, and signs calls.
 * It decides nothing. Once AIF refuses a renewal, or it could not renew in time, it is over: a person opens a new ticket.
 */
export class CredentialHolder {
  private src: CredentialSource; private o: HolderOptions; private now: () => number; private key?: HeldKey; private cur?: IssuedCredential; private skew = 0;
  private busy?: Promise<void>; private next?: HeldKey; private timer?: NodeJS.Timeout; private over?: string;
  constructor(src: CredentialSource, o: HolderOptions) { this.src = src; this.o = o; this.now = o.now ?? Date.now; }
  get credential(): IssuedCredential | undefined { return this.cur; }
  private took(c: IssuedCredential, k: HeldKey): void {
    this.cur = c; this.key = k; this.next = undefined; this.skew = c.issuedAt - this.now(); clearTimeout(this.timer);
    if (!this.o.now) { this.timer = setTimeout(() => { void this.renew().catch(() => {}); }, Math.max(200, (c.expiresAt - c.issuedAt) * 2 / 3)); this.timer.unref(); }
  }
  private one(f: () => Promise<void>): Promise<void> { return (this.busy ??= f().finally(() => { this.busy = undefined; })); }
  enroll(): Promise<void> {
    return this.one(async () => { if (this.cur) return; const k = (this.next ??= new HeldKey()); this.took(await this.src.enrollAgent(this.o.ticket, { ...(this.o.sessionId ? { sessionId: this.o.sessionId } : {}), publicKey: k.publicKey, possession: k.possession(sha256(this.o.ticket)) }), k); });
  }
  /** A renewal whose answer was lost is repeated with the SAME new key; AIF then gives the same answer. Any other second renewal counts as theft. */
  renew(): Promise<void> {
    return this.one(async () => {
      if (this.over) throw new AifError('CREDENTIAL_LOST', this.over); const c = this.cur!, k = (this.next ??= new HeldKey()); const p = { publicKey: k.publicKey, possession: k.possession(c.credentialId) };
      for (let i = 0; ; i++) try { this.took(await this.src.renewAgent(this.key!.proof(c.credentialId, this.o.renewOp ?? 'renew', (this.o.renewHash ?? PAYLOAD.of)(p), this.now() + this.skew), p), k); return; }
      catch (e) {
        const code = String((e as AifError)?.code ?? ''); const unsure = /^ENGINE_|^E[A-Z]+$|^UNAVAILABLE$|^$/.test(code);
        if (unsure && i < 2) { await new Promise((r) => setTimeout(r, 50 * (i + 1))); continue; }
        if (!unsure) { this.over = `AIF did not renew this credential (${code}). A person must open a new ticket for the session`; this.o.onLost?.(this.over); } throw e;
      }
    });
  }
  async proof(op: string, h: string): Promise<string> {
    if (!this.cur) await this.enroll(); const c = this.cur!;
    if (!this.over && this.now() + this.skew >= c.issuedAt + (c.expiresAt - c.issuedAt) * 2 / 3) await this.renew().catch(() => { /* the call then gets AIF's own answer */ });
    return this.key!.proof(this.cur!.credentialId, op, h, this.now() + this.skew);
  }
  close(): void { clearTimeout(this.timer); this.over ??= 'closed'; }
}
/** The policy or the contract changed since the credential was issued: nothing was started, a renewal fits it to the new rules, and the call is asked once more. */
const REFIT = 'CREDENTIAL_CONTEXT_CHANGED';
/** An engine as one agent sees it. The key and session a caller passes are ignored; the holder's credential counts. */
export class CredentialedEngine implements AgentEngine {
  private e: AgentEngine; readonly holder: CredentialHolder;
  constructor(e: AgentEngine, holder: CredentialHolder) { this.e = e; this.holder = holder; }
  private async ask<T>(op: string, h: string, f: (proof: string) => T | Promise<T>): Promise<T> {
    try { return await f(await this.holder.proof(op, h)); } catch (e) { if ((e as AifError)?.code !== REFIT) throw e; await this.holder.renew(); return f(await this.holder.proof(op, h)); }
  }
  async submit(req: ProtectedRequest): Promise<Outcome> {
    const once = async () => this.e.submit({ ...req, apiKey: await this.holder.proof('submit', PAYLOAD.submit(req)) });
    try { const r = await once(); if (r.findings[0]?.code !== REFIT) return r; await this.holder.renew(); return await once(); }
    catch (e) { const code = String((e as AifError)?.code ?? 'CREDENTIAL_LOST'), detail = `No valid credential for this call: ${(e as Error).message}`; return { decision: 'BLOCK', status: 'DENIED', correlationId: 'not-assigned', risk: 'HIGH', reasons: [detail], findings: [{ code, severity: 'high', detail }], explanation: detail }; }
  }
  agentToolCatalog(_key: string, sessionId: string): Promise<ToolSpec[]> { return this.ask('catalog', PAYLOAD.of({ sessionId }), (p) => this.e.agentToolCatalog(p, sessionId)); }
  outboundPermit(sessionId: string) { return this.ask('outbound', PAYLOAD.of({ sessionId }), (p) => this.e.agentOutboundPermit!(p, sessionId)); }
  outboundRecord(sessionId: string, what: unknown) { return this.ask('outbound-record', PAYLOAD.of({ sessionId, what }), (p) => this.e.agentOutboundRecord!(p, sessionId, what)); }
}
