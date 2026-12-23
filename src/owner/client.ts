import net from 'node:net';
import type { ProtectedRequest } from '../gateway.ts';
import { AifError } from '../types.ts';
import type { Outcome, ToolSpec } from '../types.ts';
import { MAX_REPLY_FRAME, MAX_REQUEST_FRAME, lineReader } from './protocol.ts';
import type { AgentEngine, OutboundPermit } from './protocol.ts';
import type { CredentialSource, IssuedCredential } from '../agent-proof.ts';

/** Raised inside the client only. `sent` is the whole point: false = the engine cannot have seen it, true = it may have acted. */
class Lost extends Error { sent: boolean; code: string; constructor(code: string, sent: boolean) { super(code); this.code = code; this.sent = sent; } }

/**
 * Talks to an engine owner. It NEVER retries and never decides anything. When the owner is unreachable the request fails closed; when
 * the connection is lost after a request was handed over, the outcome is reported as UNKNOWN: a caller that repeats
 * the request with the SAME requestId gets the stored outcome or a refusal from the journal, never a second execution.
 */
export class EngineClient implements AgentEngine, CredentialSource {
  private path: string; private timeoutMs: number; private conn?: Promise<net.Socket>;
  private waiting = new Map<number, { ok: (v: any) => void; err: (e: Error) => void }>(); private n = 0; private closed = false; private room?: unknown; private given?: net.Socket; private used = false;
  /** timeoutMs must be longer than the engine's own adapter timeout, or slow successes are reported as UNKNOWN. */
  constructor(socketPath: string, o: { timeoutMs?: number; /** an open connection handed over by whoever may open one. There is no second */ socket?: net.Socket } = {}) { this.path = socketPath; this.given = o.socket; this.timeoutMs = o.timeoutMs ?? 60_000; }

  private connect(): Promise<net.Socket> {
    if (this.closed) return Promise.reject(new Lost('ENGINE_CLIENT_CLOSED', false));
    return (this.conn ??= new Promise<net.Socket>((ok, err) => {
      if (this.used) { err(new Lost('ENGINE_UNAVAILABLE', false)); return; } const s = this.given ?? net.connect(this.path); this.used = !!this.given; let up = false;
      const gone = () => { this.conn = undefined; const w = [...this.waiting.values()]; this.waiting.clear(); for (const x of w) x.err(new Lost('ENGINE_CONNECTION_LOST', true)); if (!up) err(new Lost('ENGINE_UNAVAILABLE', false)); };
      s.on('error', () => { /* the close event follows */ }); s.on('close', gone);
      s.on('data', lineReader(MAX_REPLY_FRAME, (line) => {
        let f: any; try { f = JSON.parse(line); } catch { s.destroy(); return; }
        const w = this.waiting.get(f?.i); if (!w) return; this.waiting.delete(f.i);
        if (f.e) w.err(new AifError(String(f.e.code), String(f.e.message))); else w.ok(f.r);
      }, () => s.destroy()));
      const open = () => { up = true; if (this.room) s.write(JSON.stringify({ i: ++this.n, m: 'room', p: this.room }) + '\n'); ok(s); }; if (this.given) { if (s.destroyed) gone(); else open(); } else s.on('connect', open);       // said again on every new connection, before any call
    }));
  }
  private async call(m: string, p: unknown): Promise<any> {
    const s = await this.connect(); const i = ++this.n; const line = JSON.stringify({ i, m, p }) + '\n';
    if (Buffer.byteLength(line) > MAX_REQUEST_FRAME) throw new Lost('REQUEST_TOO_LARGE', false);
    if (s.destroyed) throw new Lost('ENGINE_UNAVAILABLE', false);
    return new Promise((ok, err) => {
      const t = setTimeout(() => { if (this.waiting.delete(i)) err(new Lost('ENGINE_TIMEOUT', true)); }, this.timeoutMs);
      this.waiting.set(i, { ok: (v) => { clearTimeout(t); ok(v); }, err: (e) => { clearTimeout(t); err(e); } });
      s.write(line);
    });
  }
  async submit(req: ProtectedRequest): Promise<Outcome> {
    try { return await this.call('submit', req); }
    catch (e: any) {
      const sent = e instanceof Lost && e.sent; const code = String(e?.code ?? 'ENGINE_UNAVAILABLE');
      const detail = sent ? 'The connection to the AIF engine was lost after the request was handed over: the operation may or may not have happened. Ask again with the same requestId; it is never executed twice' : `The AIF engine did not accept the request (${code}); nothing was executed`;
      return { decision: 'BLOCK', status: 'FAILED_CLOSED', correlationId: 'not-assigned', risk: 'HIGH', reasons: [detail], findings: [{ code, severity: 'high', detail }], explanation: detail, ...(sent ? { executionState: 'UNKNOWN' as const } : {}) };
    }
  }
  enrollAgent(ticket: string, p: { sessionId?: string; publicKey: string; possession: string }): Promise<IssuedCredential> { return this.call('enroll', { apiKey: ticket, ...p }); }
  renewAgent(proof: string, p: { publicKey: string; possession: string }): Promise<IssuedCredential> { return this.call('renew', { apiKey: proof, ...p }); }
  agentToolCatalog(apiKey: string, sessionId: string): Promise<ToolSpec[]> { return this.call('catalog', { apiKey, sessionId }); }
  /** For the launcher of an agent room: files and folders of AIF the agent must not see, and which of them hold keys. */
  places(): Promise<{ secret: string[]; keys: string[] }> { return this.call('places', undefined); }
  /** For the launcher of an agent room: the engine examines the process and, if it is isolated, accepts this connection for its agent. */
  async enterRoom(pid: number, workspace: string, ticket?: string): Promise<void> { const p = { pid, workspace, apiKey: ticket }; await this.call('room', p); this.room = p; }
  agentOutboundPermit(apiKey: string, sessionId: string): Promise<OutboundPermit> { return this.call('outbound', { apiKey, sessionId }); }
  agentOutboundRecord(apiKey: string, sessionId: string, what: unknown): Promise<void> { return this.call('outbound-record', { apiKey, sessionId, what }); }
  async close(): Promise<void> { this.closed = true; const c = await this.conn?.catch(() => undefined); c?.destroy(); }
}
