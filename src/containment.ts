import type { SpendIdemPort } from './ports.ts';

const MINUTE = 60_000, DAY = 86_400_000;
function prune(a: number[], now: number, w: number): void { while (a.length && a[0] <= now - w) a.shift(); }

/** In-memory spend reservations and idempotency keys. The SQLite backend provides durable equivalents. */
export class MemorySpendIdem implements SpendIdemPort {
  private spend = new Map<string, number>();
  private idem = new Map<string, string>();
  spentToday(agentId: string, now: number): number { return this.spend.get(agentId + '|' + Math.floor(now / DAY)) ?? 0; }
  /** Reserves `amount`; when `limit` is given the limit check and the increment are one step. Returns false (and changes nothing) if it would exceed. */
  reserve(agentId: string, amount: number, now: number, limit?: number): boolean {
    const k = agentId + '|' + Math.floor(now / DAY); const cur = this.spend.get(k) ?? 0;
    if (limit !== undefined && cur + amount > limit) return false;
    this.spend.set(k, cur + amount); return true;
  }
  release(agentId: string, amount: number, now: number): void {
    const k = agentId + '|' + Math.floor(now / DAY); this.spend.set(k, Math.max(0, (this.spend.get(k) ?? 0) - amount));
  }
  idemLookup(orgId: string, agentId: string, key: string): string | undefined { return this.idem.get(`${orgId}|${agentId}|${key}`); }
  idemRecord(orgId: string, agentId: string, key: string, argsHash: string): void { this.idem.set(`${orgId}|${agentId}|${key}`, argsHash); }
}

/**
 * Rate limits, loop detection, violation counting (circuit-breaker input) - always in memory, per process -
 * plus spend reservation and idempotency, which delegate to a (possibly durable) SpendIdemPort.
 */
export class Containment {
  private calls = new Map<string, number[]>();
  private sigs = new Map<string, number[]>();
  private viol = new Map<string, number[]>();
  private loopThreshold: number;
  private breakerWindowMs: number;
  #store: SpendIdemPort;                       // #private: not enumerable, never serialized
  constructor(loopThreshold: number, breakerWindowMs: number, store: SpendIdemPort = new MemorySpendIdem()) {
    this.loopThreshold = loopThreshold; this.breakerWindowMs = breakerWindowMs; this.#store = store;
  }

  rateExceeded(agentId: string, now: number, limit: number): boolean {
    const a = this.calls.get(agentId); if (!a) return false;
    prune(a, now, MINUTE); return a.length >= limit;
  }
  loopDetected(agentId: string, sig: string, now: number): boolean {
    const a = this.sigs.get(agentId + '|' + sig); if (!a) return false;
    prune(a, now, MINUTE); return a.length >= this.loopThreshold;
  }
  recordCall(agentId: string, sig: string, now: number): void {
    const push = (m: Map<string, number[]>, k: string) => { const a = m.get(k) ?? []; a.push(now); m.set(k, a); };
    push(this.calls, agentId); push(this.sigs, agentId + '|' + sig);
  }
  recordViolation(agentId: string, now: number): number {
    const a = this.viol.get(agentId) ?? []; a.push(now); this.viol.set(agentId, a);
    prune(a, now, this.breakerWindowMs); return a.length;
  }
  spentToday(agentId: string, now: number): number { return this.#store.spentToday(agentId, now); }
  reserve(agentId: string, amount: number, now: number, limit?: number): boolean { return this.#store.reserve(agentId, amount, now, limit); }
  release(agentId: string, amount: number, now: number): void { this.#store.release(agentId, amount, now); }
  idemLookup(orgId: string, agentId: string, key: string): string | undefined { return this.#store.idemLookup(orgId, agentId, key); }
  idemRecord(orgId: string, agentId: string, key: string, argsHash: string): void { this.#store.idemRecord(orgId, agentId, key, argsHash); }
}
