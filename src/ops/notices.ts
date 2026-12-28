/**
 * R03: a channel for the notices of AIF's internal agents is the owner's own code. It may throw, answer late, never, or fail after
 * the agent has gone on. None of that reaches the agent or the process: the notice is handed over, and how it ended is written into
 * the journal, in AIF's own words.
 *   notice.queued     accepted; the agent goes on
 *   notice.delivered  the channel says that it arrived
 *   notice.failed     it did not arrive, for certain
 *   notice.unknown    nobody knows (no answer in time, an error, an answer that says nothing, or AIF stopped)
 * Nothing is tried again here. At most MAX_WAITING are under way; more are not given to the channel, and the journal says so.
 */
import { said } from '../notification-boundary.ts';
export const MAX_WAITING = 32;
type Log = (kind: 'notice.delivered' | 'notice.failed' | 'notice.unknown', body: Record<string, unknown>) => void;
export class OpsNotices {
  private log: Log; private waitMs: number; private open = new Map<string, () => void>(); private closed = false;
  constructor(log: Log, waitMs = 20_000) { this.log = log; this.waitMs = waitMs; }
  get waiting(): number { return this.open.size; }
  /** Never throws and does not wait. `call` gives the finished notice to the channel. */
  hand(id: string, call: () => unknown): void {
    if (this.closed || this.open.size >= MAX_WAITING) return this.write('notice.failed', id, this.closed ? 'SHUTDOWN' : 'BUSY');
    let timer: ReturnType<typeof setTimeout>;
    const end = (kind: 'notice.delivered' | 'notice.failed' | 'notice.unknown', code: string) => { if (!this.open.delete(id)) return; clearTimeout(timer); this.write(kind, id, code); };
    this.open.set(id, () => end('notice.unknown', 'SHUTDOWN')); timer = setTimeout(() => end('notice.unknown', 'TIMEOUT'), this.waitMs);
    const answer = (r: unknown) => { if (r === undefined) return end('notice.unknown', 'NO_ANSWER'); const s = said(r); end(s.state === 'DELIVERED' ? 'notice.delivered' : s.state === 'FAILED' ? 'notice.failed' : 'notice.unknown', s.code); };
    let r: unknown; try { r = call(); } catch { return end('notice.unknown', 'CHANNEL_ERROR'); }
    Promise.resolve(r).then(answer, () => end('notice.unknown', 'CHANNEL_ERROR'));       // also an error that comes after the time is over is caught here
  }
  private write(kind: Parameters<Log>[0], notice: string, code: string): void { try { this.log(kind, { notice, code }); } catch { /* the journal is not there any more; the notice was never called delivered */ } }
  /** What is under way is written down as unknown; a later answer changes nothing. */
  close(): void { this.closed = true; for (const end of [...this.open.values()]) end(); }
}
