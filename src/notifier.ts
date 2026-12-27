/**
 * Session 3 (criterion 11, P-25), rebuilt for NTF-1: a webhook for approvers with HONEST delivery status. It sends the finished notice
 * of src/notification-boundary.ts and nothing else; it never sees the approval. The body is signed (HMAC), retries wait longer each
 * time, and the result says exactly what happened. Delivery is never assumed, and a notice never causes execution: that still needs
 * a decision inside AIF and an agent that asks again.
 */
import { createHmac } from 'node:crypto';
import { openNotice } from './notification-boundary.ts';
import type { Notifier, NotifyResult, ReleasedNotice } from './notification-boundary.ts';

export interface WebhookNotifierOptions { url: string; secret: string; /** the one organization whose notices go there */ orgId: string; attempts?: number; backoffMs?: number; timeoutMs?: number; fetchImpl?: typeof fetch }
const LOCAL = new Set(['127.0.0.1', '[::1]', 'localhost']);
export class WebhookNotifier implements Notifier {
  name = 'webhook'; mode = 'live' as const; readonly orgId: string; last?: NotifyResult;
  private o: Required<Omit<WebhookNotifierOptions, 'fetchImpl'>> & { fetchImpl: typeof fetch };
  constructor(o: WebhookNotifierOptions) {
    if (!o.secret || o.secret.length < 16) throw new Error('webhook notifier needs a secret of at least 16 characters');
    if (typeof o.orgId !== 'string' || !o.orgId) throw new Error('webhook notifier needs the organization it belongs to (orgId)');
    let u: URL | undefined; try { u = new URL(o.url); } catch { /* below; the address is not repeated */ }
    if (!u || u.username || u.password || (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOCAL.has(u.hostname)))) throw new Error('webhook notifier needs an https address without a password in it (http only on this computer)');
    this.orgId = o.orgId; this.o = { attempts: 4, backoffMs: 200, timeoutMs: 3000, fetchImpl: fetch, ...o };
  }
  async notify(n: ReleasedNotice): Promise<NotifyResult> {
    let body: string; try { body = openNotice(n, this.orgId); } catch { return (this.last = { delivered: false, code: 'REFUSED' }); }      // not one of the boundary's: nothing is sent
    const sig = createHmac('sha256', this.o.secret).update(body).digest('hex'); let r: NotifyResult = { delivered: false, code: 'NETWORK' };
    for (let i = 1; i <= this.o.attempts; i++) {
      try {
        const a = await this.o.fetchImpl(this.o.url, { method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json', 'x-aif-signature': `sha256=${sig}`, 'x-aif-delivery-attempt': String(i) }, body, signal: AbortSignal.timeout(this.o.timeoutMs) });
        if (a.ok) return (this.last = { delivered: true, code: 'DELIVERED', httpStatus: a.status, attempts: i });
        r = { delivered: false, code: 'HTTP_STATUS', httpStatus: a.status, attempts: i };
        if (a.status >= 400 && a.status < 500 && a.status !== 429) break;   // a permanent refusal: retrying will not help
      } catch (e) { r = { delivered: false, code: (e as Error)?.name === 'TimeoutError' ? 'TIMEOUT' : 'NETWORK', attempts: i }; }          // the message of the error may contain the address: it is not kept
      if (i < this.o.attempts) await new Promise((ok) => setTimeout(ok, this.o.backoffMs * 2 ** (i - 1)));
    }
    return (this.last = r);
  }
}
