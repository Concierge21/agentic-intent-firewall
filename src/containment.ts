import type { CounterPort, SpendIdemPort } from './ports.ts';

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

/** In-memory counters (one process). The SQLite backend provides a durable, cross-process equivalent (migration 7). */
export class MemoryCounters implements CounterPort {
  private m = new Map<string, number[]>();
  count(agentId: string, kind: string, key: string, since: number): number { const a = this.m.get(`${agentId}|${kind}|${key}`); if (!a) return 0; prune(a, since, 0); return a.length; }
  record(agentId: string, kind: string, key: string, at: number): void { const k = `${agentId}|${kind}|${key}`; const a = this.m.get(k) ?? []; a.push(at); this.m.set(k, a); }
  prune(before: number): void { for (const [k, a] of this.m) { prune(a, before, 0); if (!a.length) this.m.delete(k); } }
}

/**
 * Session 2 (P-26): rate limits, loop detection and violation counting delegate to a CounterPort, which is DURABLE and
 * shared by every process using the same SQLite database (memory backend: per process, as in 7.4) -
 * plus spend reservation and idempotency, which delegate to a (possibly durable) SpendIdemPort.
 */
export class Containment {
  private loopThreshold: number;
  private breakerWindowMs: number;
  #store: SpendIdemPort;                       // #private: not enumerable, never serialized
  #counters: CounterPort;
  constructor(loopThreshold: number, breakerWindowMs: number, store: SpendIdemPort = new MemorySpendIdem(), counters: CounterPort = new MemoryCounters()) {
    this.loopThreshold = loopThreshold; this.breakerWindowMs = breakerWindowMs; this.#store = store; this.#counters = counters;
  }

  rateExceeded(agentId: string, now: number, limit: number): boolean { return this.#counters.count(agentId, 'call', '', now - MINUTE) >= limit; }
  loopDetected(agentId: string, sig: string, now: number): boolean { return this.#counters.count(agentId, 'sig', sig, now - MINUTE) >= this.loopThreshold; }
  recordCall(agentId: string, sig: string, now: number): void { this.#counters.record(agentId, 'call', '', now); this.#counters.record(agentId, 'sig', sig, now); }
  recordViolation(agentId: string, now: number): number {
    this.#counters.record(agentId, 'violation', '', now);
    return this.#counters.count(agentId, 'violation', '', now - this.breakerWindowMs);
  }
  pruneCounters(now: number): void { this.#counters.prune(now - Math.max(MINUTE, this.breakerWindowMs)); }
  spentToday(agentId: string, now: number): number { return this.#store.spentToday(agentId, now); }
  reserve(agentId: string, amount: number, now: number, limit?: number): boolean { return this.#store.reserve(agentId, amount, now, limit); }
  release(agentId: string, amount: number, now: number): void { this.#store.release(agentId, amount, now); }
  idemLookup(orgId: string, agentId: string, key: string): string | undefined { return this.#store.idemLookup(orgId, agentId, key); }
  idemRecord(orgId: string, agentId: string, key: string, argsHash: string): void { this.#store.idemRecord(orgId, agentId, key, argsHash); }
}
