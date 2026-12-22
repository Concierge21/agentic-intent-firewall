/**
 * Engine owner (criterion 13). ONE process owns the database, the keys and the adapters; other processes on the same host hand
 * it complete agent requests over a Unix socket. Nothing about the decision, the journal, the durable commit or the rollback
 * guard changes: the owner runs the ordinary Firewall. What changes is that all callers share one group commit and one page cache
 * instead of competing for SQLite's single write lock.
 *
 * Only two agent-level operations cross the socket. There is no administrative operation, no raw authorize/execute (an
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
