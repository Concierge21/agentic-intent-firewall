import type { LedgerPort } from './ports.ts';
import type { ExecState } from './types.ts';
import { OPERATION_MOVES, operationStateAfter } from './operations.ts';
import type { OperationRecord, OperationState } from './operations.ts';

export interface ExecutionRecord {
  /** Equals the execution token's jti: one token <-> one record <-> at most one adapter call. */
  id: string; orgId: string; agentId: string; sessionId: string; tool: string; argsHash: string;
  /** false only for `read` tools: those can be retried safely after any failure. */
  sideEffecting: boolean;
  amount?: number; idemKey?: string; approvalId?: string; correlationId: string;
  state: ExecState; authorizedAt: number; expiresAt: number; startedAt?: number; finishedAt?: number; detail?: string;
  history: Array<{ state: ExecState; at: number; detail?: string }>;
}

/** The only legal moves. Terminal states (SUCCEEDED, FAILED) never change again. */
export const TRANSITIONS: Readonly<Record<ExecState, readonly ExecState[]>> = {
  PENDING: ['EXECUTING', 'FAILED'],                 // FAILED here = never started (expired unused / integration unavailable / cancelled)
  EXECUTING: ['SUCCEEDED', 'FAILED', 'UNKNOWN'],
  UNKNOWN: ['SUCCEEDED', 'FAILED'],                 // only late positive evidence or an administrator's reconciliation can resolve it
  SUCCEEDED: [], FAILED: [],
};
export type BeginResult = 'ok' | 'replayed' | 'expired' | 'unknown_token';

/**
 * In-memory execution ledger and replay guard.
 *
 * Every method is synchronous. The guarantees below come from each operation being a single
 * compare-and-set on the record's state (not from the order in which async code happens to run):
 *   begin()       PENDING -> EXECUTING succeeds for exactly one caller per token
 *   transition()  moves only along TRANSITIONS and only from the expected state
 * A shared store (Batch 2) must provide the same compare-and-set semantics to extend this across processes.
 */
const opKey = (o: string, a: string, t: string, h: string) => `${o}\u0000${a}\u0000${t}\u0000${h}`;
export class ExecutionLedger implements LedgerPort {
  private recs = new Map<string, ExecutionRecord>();
  /** ids in PENDING | EXECUTING | UNKNOWN (used only by recoverStale). */
  private active = new Set<string>();
  /** PENDING ids in creation order. With a constant token TTL that is also expiry order, so expiry is O(expired), not O(pending). */
  private pending = new Map<string, true>();
  /** active side-effecting ids by operation (org|agent|tool|argsHash): duplicate lookup is O(1), not a scan. */
  private byOp = new Map<string, Set<string>>();

  private ops = new Map<string, OperationRecord>();
  private opsByKey = new Map<string, OperationRecord[]>();
  private opRules = new Map<string, Set<string>>();

  open(r: Omit<ExecutionRecord, 'state' | 'history' | 'startedAt' | 'finishedAt' | 'detail'>, operation?: Parameters<LedgerPort['open']>[1]): void {
    if (this.recs.has(r.id)) throw new Error('execution id already exists');
    if (operation) {
      const k = opKey(r.orgId, '', r.tool, operation.opKey); const l = this.opsByKey.get(k) ?? [];
      if (l.some((x) => x.scopeId === operation.scopeId && (x.state === 'OPEN' || x.state === 'UNKNOWN'))) throw new Error('the same operation is already open');
      const o: OperationRecord = { ...operation, executionId: r.id, orgId: r.orgId, tool: r.tool, agentId: r.agentId, sessionId: r.sessionId, amount: r.amount, approvalId: r.approvalId, state: 'OPEN', openedAt: r.authorizedAt, updatedAt: r.authorizedAt };
      l.push(o); this.opsByKey.set(k, l); this.ops.set(r.id, o); const t = opKey(r.orgId, '', r.tool, ''); this.opRules.set(t, (this.opRules.get(t) ?? new Set()).add(o.rule));
    }
    this.recs.set(r.id, { ...r, state: 'PENDING', history: [{ state: 'PENDING', at: r.authorizedAt }] });
    this.active.add(r.id); this.pending.set(r.id, true);
    if (r.sideEffecting) { const k = opKey(r.orgId, r.agentId, r.tool, r.argsHash); let set = this.byOp.get(k); if (!set) { set = new Set(); this.byOp.set(k, set); } set.add(r.id); }
  }
  operations(orgId: string, tool: string, opKeys: readonly string[], agentId?: string): OperationRecord[] {
    return opKeys.flatMap((k) => this.opsByKey.get(opKey(orgId, '', tool, k)) ?? []).filter((o) => o.state !== 'NOT_SENT' && (agentId === undefined || o.agentId === agentId)).map((o) => ({ ...o })).sort((a, b) => a.openedAt - b.openedAt);
  }
  operationRules(orgId: string, tool: string): string[] { return [...(this.opRules.get(opKey(orgId, '', tool, '')) ?? [])]; }
  operationOf(executionId: string): OperationRecord | undefined { const o = this.ops.get(executionId); return o && { ...o }; }
  operationHappened(executionId: string, now: number): boolean { const o = this.ops.get(executionId); if (o?.state !== 'NOT_DONE') return false; o.state = 'DONE'; o.updatedAt = now; return true; }
  private settle(id: string, to: OperationState, now: number): void { const o = this.ops.get(id); if (!o || o.state === to) return; if (!OPERATION_MOVES[o.state].includes(to)) throw new Error(`illegal operation move ${o.state} -> ${to}`); o.state = to; o.updatedAt = now; }
  has(id: string): boolean { return this.recs.has(id); }
  get(id: string): ExecutionRecord | undefined { const r = this.recs.get(id); return r ? { ...r, history: r.history.map((h) => ({ ...h })) } : undefined; }
  list(orgId: string, state?: ExecState): ExecutionRecord[] {
    const out: ExecutionRecord[] = [];
    for (const r of this.recs.values()) if (r.orgId === orgId && (!state || r.state === state)) out.push(this.get(r.id)!);
    return out;
  }

  /** THE authority to call an adapter. Atomic: of any number of concurrent callers exactly one gets 'ok'. */
  begin(id: string, now: number): BeginResult {
    const r = this.recs.get(id);
    if (!r) return 'unknown_token';                 // e.g. issued by another instance or before a restart: fail closed
    if (r.state !== 'PENDING') return 'replayed';
    if (r.expiresAt <= now) return 'expired';       // expiry is enforced inside the same atomic step
    this.move(r, 'EXECUTING', now); r.startedAt = now;
    return 'ok';
  }
  /** Compare-and-set: moves only if the current state is in `from`. Illegal target states are a programming error. */
  transition(id: string, to: ExecState, from: ExecState[], now: number, detail?: string, nothingSent?: boolean): boolean {
    const r = this.recs.get(id);
    if (!r || !from.includes(r.state)) return false;
    if (!TRANSITIONS[r.state].includes(to)) throw new Error(`illegal execution transition ${r.state} -> ${to}`);
    this.move(r, to, now, detail, nothingSent);
    return true;
  }
  private move(r: ExecutionRecord, to: ExecState, now: number, detail?: string, nothingSent?: boolean): void {
    this.settle(r.id, operationStateAfter(r.state, to, nothingSent), now);
    r.state = to; r.history.push({ state: to, at: now, ...(detail ? { detail } : {}) });
    if (to === 'EXECUTING') r.startedAt = now;            // however it was entered, an EXECUTING record has a start time (so it can be recovered if its runner dies)
    if (detail !== undefined) r.detail = detail;
    if (to !== 'PENDING') this.pending.delete(r.id);
    if (to === 'SUCCEEDED' || to === 'FAILED') {
      r.finishedAt = now; this.active.delete(r.id);
      if (r.sideEffecting) { const k = opKey(r.orgId, r.agentId, r.tool, r.argsHash); const set = this.byOp.get(k); if (set) { set.delete(r.id); if (!set.size) this.byOp.delete(k); } }
    } else this.active.add(r.id);
  }

  /** An identical side-effecting operation that is pending, executing or unresolved blocks another identical one. O(1). */
  blocking(orgId: string, agentId: string, tool: string, argsHash: string): ExecutionRecord | undefined {
    const set = this.byOp.get(opKey(orgId, agentId, tool, argsHash)); if (!set) return undefined;
    let first: ExecutionRecord | undefined;
    for (const id of set) { const r = this.recs.get(id)!; if (r.state === 'UNKNOWN') return r; first ??= r; }   // prefer reporting UNKNOWN (needs a human)
    return first;
  }
  /** Cheap probe: is there at least one expired PENDING authorization to reap? (O(1)) */
  hasExpiredPending(now: number): boolean {
    for (const id of this.pending.keys()) return this.recs.get(id)!.expiresAt <= now;
    return false;
  }
  /** PENDING authorizations whose token has expired can never run: FAILED (definitive). Returns them so the caller can release reservations. */
  expirePending(now: number): ExecutionRecord[] {
    const out: ExecutionRecord[] = [];
    for (const id of this.pending.keys()) {
      const r = this.recs.get(id)!;
      if (r.expiresAt > now) break;                // creation order == expiry order: nothing later can have expired
      this.move(r, 'FAILED', now, 'authorization expired unused'); out.push(this.get(id)!);
    }
    return out;
  }
  /** EXECUTING for too long means whoever was running it is gone: the outcome is UNKNOWN, not "not run". */
  recoverStale(olderThan: number, now: number): ExecutionRecord[] {
    const out: ExecutionRecord[] = [];
    for (const id of [...this.active]) {
      const r = this.recs.get(id)!;
      if (r.state === 'EXECUTING' && (r.startedAt ?? 0) < olderThan) { this.move(r, 'UNKNOWN', now, 'recovered: execution was interrupted before its outcome was recorded'); out.push(this.get(id)!); }
    }
    return out;
  }
  /** Drops finished records past retention. A pruned token is simply "unknown" => refused (fail closed). */
  prune(now: number, retentionMs: number): number {
    let n = 0;
    for (const [id, r] of this.recs) if (r.finishedAt !== undefined && r.finishedAt < now - retentionMs) { this.recs.delete(id); n++; }
    return n;
  }
}
