/**
 * For an agent's own launcher that reaches AIF over HTTP: enrolls with a one-time ticket, keeps and renews the credential, signs each request exactly
 * as it is sent. Keep it OUTSIDE the agent's own program: whoever holds this object can ask in the agent's name, for as long as AIF renews it.
 */
import { CredentialHolder, PAYLOAD } from '../agent-proof.ts';
import type { IssuedCredential } from '../agent-proof.ts';
import { AifError } from '../types.ts';

export interface HttpAnswer { status: number; body: any }
const RENEW = '/v1/agent/credential/renew';
export class HttpAgent {
  readonly holder: CredentialHolder; private url: string;
  constructor(url: string, ticket: string, o: { onLost?: (why: string) => void } = {}) {
    const u = new URL(url); if (u.protocol !== 'https:' && !['127.0.0.1', '[::1]', 'localhost'].includes(u.hostname)) throw new AifError('CONFIG', 'AIF on another computer must be reached with https');
    this.url = u.origin; const issued = async (p: string, token: string, body: object): Promise<IssuedCredential> => { const r = await this.send('POST', p, token, JSON.stringify(body)); if (r.status === 201) return r.body.data; const e = r.body?.error ?? r.body?.data?.findings?.[0]; throw new AifError(r.status >= 500 ? 'UNAVAILABLE' : String(e?.code ?? 'UNAUTHENTICATED'), String(e?.message ?? e?.detail ?? `AIF answered ${r.status}`)); };
    this.holder = new CredentialHolder({ enrollAgent: (t, p) => issued('/v1/agent/credential', t, p), renewAgent: (proof, p) => issued(RENEW, proof, p) }, { ticket, renewOp: `POST ${RENEW}`, renewHash: (p) => PAYLOAD.body(JSON.stringify(p)), onLost: o.onLost });
  }
  private async send(method: string, path: string, token: string, text?: string): Promise<HttpAnswer> {
    const r = await fetch(this.url + path, { method, redirect: 'error', headers: { authorization: `Bearer ${token}`, ...(text === undefined ? {} : { 'content-type': 'application/json' }) }, body: text }); return { status: r.status, body: await r.json().catch(() => undefined) };
  }
  /** One request. When the rules changed since the credential was issued, it is renewed and the request is asked once more (nothing was started before). */
  async call(method: 'GET' | 'POST', path: string, body?: object): Promise<HttpAnswer> {
    const text = body === undefined ? undefined : JSON.stringify(body); const once = async () => this.send(method, path, await this.holder.proof(`${method} ${path}`, PAYLOAD.body(text ?? '')), text);
    const r = await once(); if ((r.body?.error?.code ?? r.body?.data?.findings?.[0]?.code) !== 'CREDENTIAL_CONTEXT_CHANGED') return r; await this.holder.renew(); return once();
  }
  async sessionId(): Promise<string> { await this.holder.enroll(); return this.holder.credential!.sessionId; }
  close(): void { this.holder.close(); }
}
