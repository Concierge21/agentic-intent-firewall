/**
 * Notices that survive a crash (R05 of the NTF-1 review). What is sent is still decided by src/notification-boundary.ts alone; this
 * file only remembers how far a notice has come.
 *
 *   PENDING -> DELIVERING -> DELIVERED | FAILED | UNKNOWN          (what each one means: NoticeState)
 *
 * A notice is written down in the same transaction as its approval, so there is no approval whose notice was forgotten. Kept are the
 * checked bytes, never the approval they were made from, with a keyed hash over the organization, the receiver and the bytes.
 * Before an attempt the notice is claimed for a limited time. A program that stops leaves it PENDING or DELIVERING, never DELIVERED;
 * when the claim is over, any process that has the channel goes on with it, at most MAX_ROUNDS times in all.
 *
 * A receiver can get a notice twice: AIF cannot know whether an interrupted attempt arrived. Every attempt has the same id, so a
 * receiver can drop the repeat. This is no "exactly once". With the backend in memory nothing survives the process.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { NOTICE_VERSION, NotificationRefused, reopenNotice } from './notification-boundary.ts';
import type { ApprovalEvent, NoticeOutcome, NotificationBoundary, ReleasedNotice, SettledState } from './notification-boundary.ts';
import { runClosed } from './netguard.ts';
import type { Backend, StoredNotice } from './ports.ts';

export const MAX_ROUNDS = 3, NOTICE_KEEP_MS = 30 * 86_400_000;
const HELD_MS = 60_000, AT_ONCE = 200;
/** Why a notice ended without an answer of the receiver. AIF's own words only. */
export type SettleReason = 'APPROVAL_CLOSED' | 'TOO_MANY_ROUNDS' | 'NOTICE_CHANGED' | 'RECEIVER_UNKNOWN';
interface Pass { sent: number; ended: number; /** passes that broke off; what they had not finished stays unfinished */ failed?: number }
export interface Accepted { outcome: NoticeOutcome; orgId: string; approvalId: string; notice?: ReleasedNotice }
export class NoticeDesk {
  private b: Backend; private to: NotificationBoundary; private key: Buffer | string; private now: () => number; private closed = false; private passes = new Map<string, Promise<Pass>>(); private timer?: ReturnType<typeof setTimeout>;
  constructor(o: { backend: Backend; boundary: NotificationBoundary; key: Buffer | string; now: () => number }) { this.b = o.backend; this.to = o.boundary; this.key = o.key; this.now = o.now; }
  private get lease(): number { return this.to.waitMs + 10_000; }
  private mac(n: Pick<StoredNotice, 'id' | 'orgId' | 'approvalId' | 'channel' | 'destination' | 'body'>): string { return createHmac('sha256', this.key).update(JSON.stringify(['aif-notice', n.id, n.orgId, n.approvalId, n.channel, n.destination, n.body])).digest('hex'); }

  /** Inside the transaction that creates the approval. Sends nothing. */
  accept(orgId: string, approvalId: string, ev: ApprovalEvent, correlationId: string): Accepted {
    const now = this.now(), p = this.to.prepare(ev, now); if (!p.notice) return { outcome: p.outcome, orgId, approvalId };
    const n = { id: p.notice.id, orgId, approvalId, channel: p.outcome.notifier, destination: this.to.destination(orgId, this.key) ?? '', body: p.notice.body };
    this.b.notices.add({ ...n, mac: this.mac(n), correlationId, state: 'PENDING', rounds: 0, leaseUntil: now + this.lease, createdAt: now, updatedAt: now });
    this.b.audit.append(orgId, 'notification.accepted', correlationId, { approvalId, event: 'approval.requested', notifier: n.channel, notice: { id: n.id, schema: NOTICE_VERSION }, state: 'PENDING' }, now);
    return { outcome: p.outcome, orgId, approvalId, notice: p.notice };
  }
  /** The first round. `record` runs in the transaction that writes down how it ended, so the two never say different things. */
  async send(a: Accepted, record: (o: NoticeOutcome) => void): Promise<void> {
    const { notice, orgId } = a; if (!notice) return this.b.txDurable(() => record(a.outcome));
    if (this.closed || !this.to.take(orgId)) { await this.b.txDurable(() => { this.b.notices.postpone(notice.id, this.now()); record(a.outcome); }); return this.later(1000); }
    try {
      const owner = await this.claim(notice.id); if (!owner) return await this.b.txDurable(() => record(a.outcome));
      await this.round(orgId, notice, owner, (o) => record({ ...a.outcome, delivered: o.delivered, state: o.state, detail: o.detail }));
    } finally { this.to.give(orgId); }
  }
  private claim(id: string): Promise<string | undefined> { const owner = randomBytes(8).toString('hex'); return this.b.txDurable(() => { const now = this.now(); return this.b.notices.claim(id, owner, now, now + this.lease, MAX_ROUNDS) ? owner : undefined; }); }
  private async round(orgId: string, notice: ReleasedNotice, owner: string, then: (o: { delivered: boolean; state: SettledState; detail: string; code: string; rounds: number }) => void): Promise<void> {
    const said = await runClosed('aif', [], () => this.to.deliver(orgId, notice));
    await this.b.txDurable(() => {
      const now = this.now(), rounds = this.b.notices.get(orgId, notice.id)?.rounds ?? 0;
      const state: SettledState = said.state === 'FAILED' && rounds > 1 ? 'UNKNOWN' : said.state;       // an earlier round was interrupted: that one may have arrived
      const mine = this.b.notices.settle(notice.id, owner, state, said.code, now);
      then(mine ? { ...said, state, detail: state === said.state ? said.detail : `delivery NOT confirmed: an earlier round was interrupted; the last one said ${said.code}`, rounds } : { ...said, delivered: false, state: 'UNKNOWN', detail: 'delivery NOT confirmed: another process took over', rounds });
    });
  }
  /** Once the program has started: what an earlier run left is looked at. */
  start(): void { setImmediate(() => void this.recover()).unref(); }
  /** Goes on with what an earlier run, or another process, left unfinished. Never throws. A pass that is under way for an organization is waited for, not doubled. */
  async recover(): Promise<Pass> {
    const r: Pass = { sent: 0, ended: 0 }; if (!this.usable()) return r; clearTimeout(this.timer); this.timer = undefined;
    try {
      const byOrg = new Map<string, StoredNotice[]>(), left = this.b.notices.lapsed(this.now(), AT_ONCE); if (left.length && this.restored()) return r;       // an older copy of the database stands here: nothing is sent from it
      for (const n of left) byOrg.set(n.orgId, [...(byOrg.get(n.orgId) ?? []), n]);
      for (const [org, list] of byOrg) if (!this.passes.has(org)) this.passes.set(org, this.pass(org, list).finally(() => this.passes.delete(org)));      // each on its own: a receiver that hangs holds up its own organization only
      for (const x of await Promise.all(this.passes.values())) { r.sent += x.sent; r.ended += x.ended; if (x.failed) r.failed = (r.failed ?? 0) + x.failed; }
      if (this.usable()) { const next = this.b.notices.nextLease(); if (next !== undefined) this.later(next - this.now()); }
    } catch { r.failed = (r.failed ?? 0) + 1; this.later(HELD_MS); }
    return r;
  }
  private async pass(org: string, list: StoredNotice[]): Promise<Pass> {
    const r: Pass = { sent: 0, ended: 0 };
    try { for (const n of list) { if (!this.usable() || this.restored()) break; const x = await this.goOn(n); if (x) r[x]++; } }
    catch { if (this.closed) return r; r.failed = 1; try { this.b.audit.append(org, 'notification.recovery_failed', 'notices', { note: 'going on with unfinished notices broke off; they stay unfinished and are looked at again' }, this.now()); } catch { /* the database itself: every other request says so too */ } }
    return r;
  }
  private usable(): boolean { return !this.closed && !this.b.readOnly; }
  /** Asked only when there is something to go on with: the answer is kept for a moment, and a request after it should get a fresh one. */
  private restored(): boolean { return this.b.restoreState?.().blocked === true; }
  private async goOn(n: StoredNotice): Promise<'sent' | 'ended' | undefined> {
    const step = await this.b.txDurable((): { why: SettleReason } | { wait: true } | { notice: ReleasedNotice } => {
      const now = this.now(), a = this.b.approvals.get(n.orgId, n.approvalId); let why: SettleReason | undefined, notice: ReleasedNotice | undefined;
      if (!a || a.status !== 'PENDING' || a.expiresAt <= now) why = 'APPROVAL_CLOSED'; else if (n.rounds >= MAX_ROUNDS) why = 'TOO_MANY_ROUNDS'; else if (!n.destination) why = 'RECEIVER_UNKNOWN';
      else if (this.mac(n) !== n.mac) why = 'NOTICE_CHANGED'; else try { notice = reopenNotice(n.orgId, n.id, n.body); } catch (e) { if (!(e instanceof NotificationRefused)) throw e; why = 'NOTICE_CHANGED'; }
      if (why) {
        const state = n.rounds ? 'UNKNOWN' as const : 'FAILED' as const; if (!this.b.notices.end(n.id, n.leaseUntil, state, why, now)) return { wait: true };
        this.settled(n, { state, code: why, rounds: n.rounds }, now); return { why };
      }
      // Another receiver than the one it was made for, or no channel in this process: not sent from here. Perhaps another process has the right one; if not, it ends with the approval.
      if (this.b.registry.orgs.get(n.orgId)?.suspended || this.to.destination(n.orgId, this.key) !== n.destination) { this.b.notices.postpone(n.id, now + HELD_MS); return { wait: true }; }
      return { notice: notice! };
    });
    if ('why' in step) return 'ended'; if ('wait' in step || !this.to.take(n.orgId)) return undefined;
    try {
      const owner = await this.claim(n.id); if (!owner) return undefined;
      await this.round(n.orgId, step.notice, owner, (o) => this.settled(n, o, this.now())); return 'sent';
    } finally { this.to.give(n.orgId); }
  }
  private settled(n: StoredNotice, o: { state: SettledState; code: string; rounds: number }, now: number): void {
    this.b.audit.append(n.orgId, 'notification.settled', n.correlationId, { approvalId: n.approvalId, event: 'approval.requested', notifier: n.channel, notice: { id: n.id, schema: NOTICE_VERSION }, state: o.state, code: o.code, rounds: o.rounds, note: 'finished after an interruption or a full channel' }, now);
  }
  private later(ms: number): void { if (this.closed || this.timer) return; this.timer = setTimeout(() => { this.timer = undefined; void this.recover(); }, Math.min(Math.max(ms, 1000), HELD_MS)); this.timer.unref?.(); }
  /** Nothing new is started. A round that is under way ends within its time, and stays DELIVERING: the next run finds it. */
  close(): void { this.closed = true; clearTimeout(this.timer); this.timer = undefined; }
}
