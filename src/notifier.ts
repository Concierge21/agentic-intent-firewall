/**
 * Session 3 (criterion 11, P-25), rebuilt for NTF-1: a webhook for approvers with HONEST delivery status. It sends the finished notice
 * of src/notification-boundary.ts and nothing else; it never sees the approval. The body is signed (HMAC), retries wait longer each
 * time and end after a fixed time, and the result says exactly what happened. Delivery is never assumed, and a notice never causes execution: that still needs
 * a decision inside AIF and an agent that asks again.
 */
import { MAX_ATTEMPT_MS, addressProblem, attempt } from './notification-delivery.ts';
import type { Destination } from './notification-delivery.ts';
import { meaning, openNotice } from './notification-boundary.ts';
import type { Notifier, NotifyResult, ReleasedNotice } from './notification-boundary.ts';

export interface WebhookNotifierOptions extends Destination { /** the one organization whose notices go there */ orgId: string; attempts?: number; backoffMs?: number; timeoutMs?: number }
/** All attempts together, pauses included. Shorter than the time the boundary waits, so nothing is sent after AIF wrote down how it ended. */
const ALL_MS = 15_000;
const within = (name: string, v: number | undefined, usual: number, max: number): number => { const x = v ?? usual; if (!Number.isInteger(x) || x < 1 || x > max) throw new Error(`webhook notifier: ${name} must be a whole number from 1 to ${max}`); return x; };
export class WebhookNotifier implements Notifier {
  name = 'webhook'; mode = 'live' as const; readonly orgId: string; readonly destination: string; /** its only way out is notification-delivery.ts */ readonly network = { destinations: [] }; last?: NotifyResult;
  private to: Destination; private attempts: number; private backoffMs: number; private timeoutMs: number;
  constructor(o: WebhookNotifierOptions) {
    if (!o.secret || o.secret.length < 16) throw new Error('webhook notifier needs a secret of at least 16 characters');
    if (typeof o.orgId !== 'string' || !o.orgId) throw new Error('webhook notifier needs the organization it belongs to (orgId)');
    const bad = addressProblem(o.url); if (bad) throw new Error('webhook notifier ' + bad);
    this.attempts = within('attempts', o.attempts, 4, 10); this.backoffMs = within('backoffMs', o.backoffMs, 200, 10_000); this.timeoutMs = within('timeoutMs', o.timeoutMs, 3000, Math.min(ALL_MS, MAX_ATTEMPT_MS));
    this.orgId = o.orgId; this.destination = new URL(o.url).href; this.to = { url: o.url, secret: o.secret, allowPrivateNetwork: o.allowPrivateNetwork, ca: o.ca, fetchImpl: o.fetchImpl, lookup: o.lookup };
  }
  async notify(n: ReleasedNotice): Promise<NotifyResult> {
    let body: string; try { body = openNotice(n, this.orgId); } catch { return (this.last = { delivered: false, code: 'REFUSED' }); }      // not one of the boundary's: nothing is sent
    const end = performance.now() + ALL_MS; let r: NotifyResult = { delivered: false, code: 'NOT_SENT' }, unsure = false;
    for (let i = 1; i <= this.attempts; i++) {
      const left = Math.floor(end - performance.now()); if (left < 1) break;
      const { reached: _reached, ...a } = await attempt(body, this.to, { timeoutMs: Math.min(this.timeoutMs, left), attempt: i }); r = { ...a, attempts: i };
      if (r.delivered || r.code === 'REDIRECT' || r.code === 'DESTINATION' || r.code === 'REFUSED' || (r.code === 'HTTP_STATUS' && r.httpStatus! >= 400 && r.httpStatus! < 500 && r.httpStatus !== 429)) break;   // yes, or a permanent refusal: retrying will not help
      const pause = this.backoffMs * 2 ** (i - 1); if (i === this.attempts || performance.now() + pause >= end) break;
      unsure ||= meaning(r) === 'UNKNOWN'; await new Promise((ok) => setTimeout(ok, pause));
    }
    if (unsure && !r.delivered && meaning(r) !== 'UNKNOWN') r.unsure = true;
    return (this.last = r);
  }
}
