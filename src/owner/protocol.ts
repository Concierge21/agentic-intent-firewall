/**
 * Engine owner (criterion 13). ONE process owns the database, the keys and the adapters; other processes on the same host hand
 * it complete agent requests over a Unix socket. Nothing about the decision, the journal, the durable commit or the rollback
 * guard changes: the owner runs the ordinary Firewall. What changes is that all callers share one group commit and one page cache
 * instead of competing for SQLite's single write lock.
 *
 * Only agent-level operations cross the socket (submit, tool catalog, lease). There is no administrative operation, no raw authorize/execute (an
 * execution token never leaves the owner) and no storage access. Safety does NOT depend on the ownership lock: a second engine on
 * the same database is still correct, only slower.
 *
 * Wire format: one JSON object per line. Request {i, m, p}; reply {i, r} or {i, e:{code, message}}.
 */
import type { ProtectedRequest } from '../gateway.ts';
import type { Outcome, ToolSpec } from '../types.ts';

/** What an agent-facing front end needs from an engine. Firewall satisfies it directly; EngineClient satisfies it remotely. */
export interface AgentEngine {
  submit(req: ProtectedRequest): Promise<Outcome>;
  agentToolCatalog(apiKey: string, sessionId: string): ToolSpec[] | Promise<ToolSpec[]>;
  /** C6: exchanges the agent key for a short-lived lease of this session. */
  issueAgentLease?(apiKey: string, sessionId: string): AgentLease | Promise<AgentLease>;
  /** AUD-2: told where the caller of a connection is; may throw. */
  agentCalledFrom?(credential: unknown, place: 'room' | 'same-account' | 'room-ended'): void;
  agentRoomVerified?(credential: unknown, ok: boolean, detail: string): void;
  agentOutboundPermit?(credential: unknown, sessionId: string): { terms: string[]; patterns?: string[] };
  agentOutboundRecord?(credential: unknown, sessionId: string, what: unknown): void;
}
export interface AgentLease { lease: string; leaseId: string; sessionId: string; expiresAt: number }
/**
 * C6: the long-lived key goes out only to obtain a lease; every other call carries the lease. Renewed when a third of its time is left.
 * When no lease can be had, the call is made with the key and the engine gives its own answer (suspended, expired,
 * AGENT_LEASE_REQUIRED ...): this wrapper never decides anything and never repeats a call.
 */
export class LeasingEngine implements AgentEngine {
  private e: AgentEngine; private held = new Map<string, { lease: string; renewAt: number }>(); private pending = new Map<string, Promise<string>>(); private now: () => number;
  constructor(e: AgentEngine, now: () => number = Date.now) { this.e = e; this.now = now; }
  private async credential(apiKey: string, sessionId: string): Promise<string> {
    const k = sessionId + '|' + apiKey; const h = this.held.get(k); if (h && this.now() < h.renewAt) return h.lease;
    let p = this.pending.get(k);
    if (!p) { p = (async () => { try { const l = await this.e.issueAgentLease!(apiKey, sessionId); const t = this.now(); this.held.set(k, { lease: l.lease, renewAt: t + (l.expiresAt - t) * 2 / 3 }); return l.lease; } catch { this.held.delete(k); return apiKey; } finally { this.pending.delete(k); } })(); this.pending.set(k, p); }
    return p;
  }
  /** A lease refused as no longer valid (rotation, suspension) is dropped, so the NEXT call asks for a new one. */
  private drop(apiKey: string, sessionId: string): void { this.held.delete(sessionId + '|' + apiKey); }
  async submit(req: ProtectedRequest): Promise<Outcome> { const r = await this.e.submit({ ...req, apiKey: await this.credential(req.apiKey, req.sessionId) }); if (r.findings[0]?.code === 'UNAUTHENTICATED') this.drop(req.apiKey, req.sessionId); return r; }
  async agentToolCatalog(apiKey: string, sessionId: string): Promise<ToolSpec[]> { try { return await this.e.agentToolCatalog(await this.credential(apiKey, sessionId), sessionId); } catch (e) { this.drop(apiKey, sessionId); throw e; } }
}
/** A request may carry 64 KB of arguments; as UTF-8 JSON that is at most about 3 times larger, plus the envelope. */
export const MAX_REQUEST_FRAME = 256 * 1024;
export const MAX_REPLY_FRAME = 16 * 1024 * 1024;

/** Splits a byte stream into lines without ever buffering more than `max` bytes of an unfinished line. */
export function lineReader(max: number, onLine: (line: string) => void, onOverflow: () => void): (chunk: Buffer) => void {
  let parts: Buffer[] = [], size = 0, dead = false;
  return (chunk) => {
    let from = 0;
    while (!dead) {
      const nl = chunk.indexOf(10, from); const end = nl < 0 ? chunk.length : nl;
      size += end - from; if (size > max) { dead = true; parts = []; onOverflow(); return; }
      if (end > from) parts.push(chunk.subarray(from, end));
      if (nl < 0) return;
      const line = Buffer.concat(parts).toString('utf8'); parts = []; size = 0; from = nl + 1;
      onLine(line);
    }
  };
}
