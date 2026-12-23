/**
 * Engine owner (criterion 13). ONE process owns the database, the keys and the adapters; other processes on the same host hand
 * it complete agent requests over a Unix socket. Nothing about the decision, the journal, the durable commit or the rollback
 * guard changes: the owner runs the ordinary Firewall. What changes is that all callers share one group commit and one page cache
 * instead of competing for SQLite's single write lock.
 *
 * Only agent-level operations cross the socket (enroll, renew, submit, tool catalog, outbound). There is no administrative operation, no raw authorize/execute (an
 * execution token never leaves the owner) and no storage access. Safety does NOT depend on the ownership lock: a second engine on
 * the same database is still correct, only slower.
 *
 * Wire format: one JSON object per line. Request {i, m, p}; reply {i, r} or {i, e:{code, message}}.
 */
import { CredentialHolder, CredentialedEngine } from '../agent-proof.ts';
import type { CredentialSource, IssuedCredential } from '../agent-proof.ts';
import type { ProtectedRequest } from '../gateway.ts';
import type { Outcome, ToolSpec } from '../types.ts';

/**
 * What an agent-facing front end needs from an engine. Firewall satisfies it directly; EngineClient satisfies it remotely. The first argument is
 * always a one-time proof (src/agent-proof.ts). `from` is the caller's workspace: only a front end that established it itself passes it.
 */
export interface AgentEngine {
  submit(req: ProtectedRequest, from?: string): Promise<Outcome>;
  agentToolCatalog(proof: string, sessionId: string, from?: string): ToolSpec[] | Promise<ToolSpec[]>;
  enrollAgent?(ticket: string, p: { sessionId?: string; publicKey: string; possession: string }, from?: string): IssuedCredential | Promise<IssuedCredential>;
  renewAgent?(proof: string, p: { publicKey: string; possession: string }, from?: string): IssuedCredential | Promise<IssuedCredential>;
  /** AUD-2: told where the caller of a connection is; answers the workspace, or throws. */
  agentCalledFrom?(credential: unknown, place: 'room' | 'same-account' | 'room-ended', address?: string): string;
  agentRoomVerified?(credential: unknown, ok: boolean, detail: string): void;
  agentOfRoom?(credential: unknown): { agentId: string; sessionId?: string } | undefined;
  agentMayRun?(who: { agentId: string; sessionId?: string }): boolean;
  agentOutboundPermit?(proof: string, sessionId: string, from?: string): OutboundPermit | Promise<OutboundPermit>;
  agentOutboundRecord?(proof: string, sessionId: string, what: unknown, from?: string): void | Promise<void>;
}
export interface OutboundPermit { terms: string[]; patterns?: string[] }
/** An engine in this process, used from one workspace (a program that embeds AIF, or a front end with exactly one agent). */
export function engineAt(e: Required<Pick<AgentEngine, 'submit' | 'agentToolCatalog' | 'enrollAgent' | 'renewAgent'>> & AgentEngine, from?: string): AgentEngine & CredentialSource {
  return { submit: (r) => e.submit(r, from), agentToolCatalog: (p, s) => e.agentToolCatalog(p, s, from), enrollAgent: (t, p) => e.enrollAgent(t, p, from), renewAgent: (x, p) => e.renewAgent(x, p, from),
    agentOutboundPermit: (p, s) => e.agentOutboundPermit!(p, s, from), agentOutboundRecord: (p, s, w) => e.agentOutboundRecord!(p, s, w, from) };
}
/** For a program that embeds AIF and runs the agent in the same process: enrolls with a ticket and signs every call. */
export function agentIn(e: Parameters<typeof engineAt>[0], o: { ticket: string; sessionId?: string; now?: () => number; from?: string }): CredentialedEngine { const at = engineAt(e, o.from); return new CredentialedEngine(at, new CredentialHolder(at, o)); }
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
