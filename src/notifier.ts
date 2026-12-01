/**
 * Session 3 (criterion 11, P-25): a webhook notifier for approvers with HONEST delivery status. It POSTs a minimal, non-sensitive
 * notice (approval id, org, tool, risk, reason codes; never the arguments) to a configured endpoint with an HMAC signature
 * header, retries with bounded exponential backoff, and reports exactly what happened (delivered or not, attempts, last
 * status). Delivery is never assumed, and a notification never causes execution: execution still needs a decided approval and
 * an agent resubmission.
 */
import { createHmac } from 'node:crypto';
import type { Approval, Notifier } from './approvals.ts';

export interface WebhookNotifierOptions { url: string; secret: string; attempts?: number; backoffMs?: number; timeoutMs?: number; fetchImpl?: typeof fetch }
export class WebhookNotifier implements Notifier {
  name = 'webhook'; mode = 'live' as const; private o: Required<Omit<WebhookNotifierOptions, 'fetchImpl'>> & { fetchImpl: typeof fetch };
  last?: { delivered: boolean; attempts: number; lastStatus?: number; detail: string };
  constructor(o: WebhookNotifierOptions) {
    if (!o.secret || o.secret.length < 16) throw new Error('webhook notifier needs a secret of at least 16 characters');
    this.o = { attempts: 4, backoffMs: 200, timeoutMs: 3000, fetchImpl: fetch, ...o };
  }
  async notify(a: Approval): Promise<{ delivered: boolean; detail: string }> {
    const notice = { type: 'aif.approval.requested', approvalId: a.id, orgId: a.orgId, agentId: a.agentId, tool: a.tool, risk: (a as any).summary?.risk, expiresAt: a.expiresAt,
      reasons: ((a as any).summary?.reasons ?? []).map((r: string) => String(r).slice(0, 120)).slice(0, 6) };
    const body = JSON.stringify(notice); const sig = createHmac('sha256', this.o.secret).update(body).digest('hex');
    let lastStatus: number | undefined; let detail = '';
    for (let i = 1; i <= this.o.attempts; i++) {
      try {
        const r = await this.o.fetchImpl(this.o.url, { method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json', 'x-aif-signature': `sha256=${sig}`, 'x-aif-delivery-attempt': String(i) }, body, signal: AbortSignal.timeout(this.o.timeoutMs) });
        lastStatus = r.status;
        if (r.ok) { this.last = { delivered: true, attempts: i, lastStatus, detail: `delivered (HTTP ${r.status}) after ${i} attempt(s)` }; return { delivered: true, detail: this.last.detail }; }
        detail = `HTTP ${r.status}`;
        if (r.status >= 400 && r.status < 500 && r.status !== 429) break;   // a permanent refusal: retrying will not help
      } catch (e) { detail = (e as Error).name === 'TimeoutError' ? 'timeout' : (e as Error).message.slice(0, 120); }
      if (i < this.o.attempts) await new Promise((ok) => setTimeout(ok, this.o.backoffMs * 2 ** (i - 1)));
    }
    this.last = { delivered: false, attempts: Math.min(this.o.attempts, this.last?.attempts ?? this.o.attempts), lastStatus, detail: `NOT delivered: ${detail}` };
    return { delivered: false, detail: `NOT delivered after retries: ${detail}` };
  }
}
