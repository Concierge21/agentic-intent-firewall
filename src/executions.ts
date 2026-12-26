import type { LedgerPort, NewOperation } from './ports.ts';
import type { ExecState } from './types.ts';
import { OPERATION_MOVES, operationStateAfter } from './operations.ts';
import type { Evidence, HistoryGap, OperationRecord, OperationState, Reconciliation } from './operations.ts';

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
  /** org + key -> execution ids */
  private opKeys = new Map<string, Set<string>>();
  private opEvidence = new Map<string, Reconciliation[]>(); private opFiled = new Map<string, string>(); private opGaps: HistoryGap[] = [];
  private opSeq = new Map<string, number>();
  private put(o: OperationRecord, keys: readonly string[]): void { this.ops.set(o.executionId, o); if (!this.opSeq.has(o.executionId)) this.opSeq.set(o.executionId, this.opSeq.size); for (const k of keys) { const x = opKey(o.orgId, '', '', k); let l = this.opKeys.get(x); if (!l) this.opKeys.set(x, (l = new Set())); l.add(o.executionId); } }
  private copy(o: OperationRecord): OperationRecord { const e = this.opEvidence.get(o.executionId)?.at(-1); return structuredClone({ ...o, ...(e ? { evidence: e } : {}) }); }

  open(r: Omit<ExecutionRecord, 'state' | 'history' | 'startedAt' | 'finishedAt' | 'detail'>, operation?: NewOperation): void {
    if (this.recs.has(r.id)) throw new Error('execution id already exists');
    if (operation) {
      const { keys, ...o } = operation;
      if (this.operationsUnder(r.orgId, [o.opKey]).some(({ record: x }) => x.opKey === o.opKey && x.tool === r.tool && x.origin === 'aif' && (x.state === 'OPEN' || x.state === 'UNKNOWN'))) throw new Error('the same operation is already open');
      this.put({ ...structuredClone(o), executionId: r.id, orgId: r.orgId, tool: r.tool, agentId: r.agentId, sessionId: r.sessionId, amount: r.amount, approvalId: r.approvalId, origin: 'aif', state: 'OPEN', openedAt: r.authorizedAt, updatedAt: r.authorizedAt }, keys);
    }
    this.recs.set(r.id, { ...r, state: 'PENDING', history: [{ state: 'PENDING', at: r.authorizedAt }] });
    this.active.add(r.id); this.pending.set(r.id, true);
    if (r.sideEffecting) { const k = opKey(r.orgId, r.agentId, r.tool, r.argsHash); let set = this.byOp.get(k); if (!set) { set = new Set(); this.byOp.set(k, set); } set.add(r.id); }
  }
  operationsUnder(orgId: string, keys: readonly string[]): Array<{ key: string; record: OperationRecord }> {
    return keys.flatMap((key) => [...(this.opKeys.get(opKey(orgId, '', '', key)) ?? [])].map((id) => ({ key, record: this.ops.get(id)! }))).filter((x) => x.record.state !== 'NOT_SENT').map((x) => ({ key: x.key, record: this.copy(x.record) })).sort((a, b) => a.record.openedAt - b.record.openedAt || this.opSeq.get(a.record.executionId)! - this.opSeq.get(b.record.executionId)!);
  }
  operationOf(executionId: string): OperationRecord | undefined { const o = this.ops.get(executionId); return o && this.copy(o); }
  listOperations(orgId: string, f: { tool?: string; state?: OperationState; limit: number }): OperationRecord[] { return [...this.ops.values()].filter((o) => o.orgId === orgId && (!f.tool || o.tool === f.tool) && (!f.state || o.state === f.state)).sort((a, b) => b.updatedAt - a.updatedAt).slice(0, f.limit).map((o) => this.copy(o)); }
  addOperation(r: OperationRecord, keys: readonly string[]): boolean { if (this.ops.has(r.executionId)) return false; const { evidence: _e, ...o } = structuredClone(r); this.put(o, keys); return true; }
  moveOperation(executionId: string, to: OperationState, now: number): boolean { const o = this.ops.get(executionId); if (!o || !OPERATION_MOVES[o.state].includes(to)) return false; o.state = to; o.updatedAt = now; return true; }
  operationAnswered(executionId: string, answer: string): void { const o = this.ops.get(executionId); if (o) o.answer ??= answer; }
  addEvidence(executionId: string, e: Reconciliation): void { if (!this.ops.has(executionId)) throw new Error('no such operation'); this.opEvidence.set(executionId, [...(this.opEvidence.get(executionId) ?? []), structuredClone(e)]); }
  evidenceOf(executionId: string): Reconciliation[] { return structuredClone(this.opEvidence.get(executionId) ?? []); }
  filed(orgId: string, tool: string, contract: string): boolean { return this.opFiled.get(opKey(orgId, '', tool, '')) === contract; }
  file(orgId: string, tool: string, contract: string, keysFor: (r: OperationRecord) => readonly string[]): number {
    let n = 0; for (const o of [...this.ops.values()]) if (o.orgId === orgId && o.tool === tool) { this.put(o, keysFor(this.copy(o))); n++; }
    this.opFiled.set(opKey(orgId, '', tool, ''), contract); return n;
  }
  openGap(g: HistoryGap): void { this.opGaps.push(structuredClone(g)); }
  gaps(orgId: string): HistoryGap[] { return structuredClone(this.opGaps.filter((g) => g.orgId === orgId)); }
  closeGap(orgId: string, id: string, by: string, evidence: Evidence & { note: string }, now: number): boolean { const g = this.opGaps.find((x) => x.orgId === orgId && x.id === id && x.closedAt === undefined); if (!g) return false; Object.assign(g, { closedAt: now, closedBy: by, evidence: structuredClone(evidence) }); return true; }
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
