/**
 * Session 3 (criterion 14 sandbox): a minimal LIVE adapter that calls a downstream HTTP provider with a credential that only
 * AIF holds. It forwards the stable idempotency key (Idempotency-Key header). Undeclared provider class: P4 unless verified.
 * A 4xx answer is a proven rejection (AdapterRejected: nothing happened); anything else that fails is outcome-unknown.
 */
import { AdapterRejected } from './adapters.ts';
import { originOf } from './netguard.ts';
import type { Adapter, AdapterContext } from './adapters.ts';

export class HttpProviderAdapter implements Adapter {
  name: string; mode = 'live' as const; private base: string; private token: string;
  readonly network: { destinations: string[] };
  constructor(name: string, baseUrl: string, token: string) { this.name = name; this.network = { destinations: [originOf(baseUrl)] }; this.base = baseUrl.replace(/\/$/, ''); this.token = token; }
  async execute(tool: string, args: Record<string, unknown>, ctx: AdapterContext): Promise<unknown> {
    const res = await fetch(`${this.base}/v1/${encodeURIComponent(tool)}`, {
      method: 'POST', signal: ctx.signal, redirect: 'error',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${this.token}`, ...(ctx.stableIdempotencyKey ? { 'idempotency-key': ctx.stableIdempotencyKey } : {}) },
      body: JSON.stringify(args),
    });
    if (res.status >= 400 && res.status < 500) throw new AdapterRejected(`provider refused (${res.status})`);
    if (!res.ok) throw new Error(`provider error ${res.status}`);
    return res.json();
  }
  validateResult(r: unknown): boolean { return r !== null && typeof r === 'object'; }
}
