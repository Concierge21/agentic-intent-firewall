/**
 * Completion C4 (R17RD RD-1, RD-6): Execution Intent Journal and stable logical request identity.
 *
 * Identity of one logical operation: (orgId, requestId). The canonical operation hash binds what that request means.
 *   op_hash   = SHA-256(canonical({ v: OP_HASH_VERSION, tool, args }))   (canonical() sorts keys; undefined dropped)
 *   idem key  = SHA-256(orgId | requestId | op_hash | OP_HASH_VERSION)  handed to the adapter; NEVER derived from seq/jti
 *
 * States: DISPATCHED -> COMPLETED | FAILED | UNKNOWN;  UNKNOWN -> COMPLETED | FAILED (reconciliation only).
 * An entry is created ONLY by dispatch(): a compare-and-set that succeeds at most once per (orgId, requestId) and only if
 * the request has never been dispatched. There is no path from DISPATCHED/UNKNOWN back to "may dispatch again".
 *
 * Scope (honest): in this build the journal lives in the same database as the ledger (single node). It survives process
 * crashes and restarts and makes re-dispatch after an UNKNOWN impossible through AIF. It does NOT survive restoring that
 * database from an older backup: that needs the journal outside the database (REA / independent store, R17RD OD-RD-1/2),
 * which is a multi-host item (Q63) not built here. The restore guard (rollback anchor) refuses to run on a restored copy.
 */
import { canonical, sha256 } from './crypto.ts';

export const OP_HASH_VERSION = 1;
export type ProviderClass = 'P1' | 'P2' | 'P3' | 'P4';
export type IntentState = 'DISPATCHED' | 'COMPLETED' | 'FAILED' | 'UNKNOWN';
export interface IntentEntry {
  orgId: string; requestId: string; opHash: string; opHashVersion: number; state: IntentState; executionId: string;
  idemKey: string; providerClass: ProviderClass; createdAt: number; updatedAt: number; detail?: string;
  /** Session 2: the dispatching agent, and the stored (already redacted) outcome returned to an identical retry. */
  agentId?: string; outcome?: unknown;
}
export type DispatchResult = { ok: true; entry: IntentEntry } | { ok: false; code: 'REQUEST_CONFLICT' | 'ALREADY_DISPATCHED'; entry: IntentEntry };

export interface IntentJournalPort {
  get(orgId: string, requestId: string): IntentEntry | undefined;
  /** Atomic: create DISPATCHED if absent. If present: REQUEST_CONFLICT when opHash differs, else ALREADY_DISPATCHED. */
  dispatch(e: Omit<IntentEntry, 'state' | 'updatedAt' | 'detail' | 'outcome'>): DispatchResult;
  /** Compare-and-set state transition; false if the entry is not in one of `from`. */
  settle(orgId: string, requestId: string, to: IntentState, from: IntentState[], now: number, detail?: string, outcome?: unknown): boolean;
  list(orgId: string, state?: IntentState): IntentEntry[];
}

/** Stored outcomes are capped; a larger result is stored as a marker (the retry then learns it COMPLETED, without the body). */
export const MAX_STORED_OUTCOME = 64 * 1024;
export function storableOutcome(v: unknown): unknown {
  let s: string | undefined; try { s = JSON.stringify(v); } catch { s = undefined; }
  if (s === undefined) return { stored: false, reason: 'not serializable' };
  return s.length <= MAX_STORED_OUTCOME ? JSON.parse(s) : { stored: false, reason: 'outcome larger than the storage cap' };
}
export const REQUEST_ID_RE = /^[A-Za-z0-9._:-]{8,128}$/;
export function opHash(tool: string, args: Record<string, unknown>): string { return sha256(canonical({ v: OP_HASH_VERSION, tool, args })); }
export function idempotencyKeyFor(orgId: string, requestId: string, op: string): string { return sha256([orgId, requestId, op, String(OP_HASH_VERSION)].join('\u0000')); }

/** Ids that AIF makes itself (below). An agent cannot choose one. */
export const RESERVED_ID = 'ag.';
/**
 * A request id belongs to the agent that uses it. The journal has one row per (organization, id) and is never rewritten, so an id that another
 * agent used first gets a second name for this agent. Entries of older versions without an agent keep their meaning for everybody.
 */
export function journalId(j: Pick<IntentJournalPort, 'get'>, orgId: string, agentId: string, requestId: string): string {
  const e = j.get(orgId, requestId); return e?.agentId !== undefined && e.agentId !== agentId ? RESERVED_ID + sha256(agentId + '\u0000' + requestId).slice(0, 48) : requestId;
}

export class MemoryIntentJournal implements IntentJournalPort {
  private m = new Map<string, IntentEntry>();
  private k(o: string, r: string) { return o + '\u0000' + r; }
  get(orgId: string, requestId: string) { const e = this.m.get(this.k(orgId, requestId)); return e && { ...e, outcome: e.outcome === undefined ? undefined : structuredClone(e.outcome) }; }
  dispatch(e: Omit<IntentEntry, 'state' | 'updatedAt' | 'detail' | 'outcome'>): DispatchResult {
    const cur = this.m.get(this.k(e.orgId, e.requestId));
    if (cur) return { ok: false, code: cur.opHash === e.opHash ? 'ALREADY_DISPATCHED' : 'REQUEST_CONFLICT', entry: { ...cur } };
    const n: IntentEntry = { ...e, state: 'DISPATCHED', updatedAt: e.createdAt };
    this.m.set(this.k(e.orgId, e.requestId), n); return { ok: true, entry: { ...n } };
  }
  settle(orgId: string, requestId: string, to: IntentState, from: IntentState[], now: number, detail?: string, outcome?: unknown): boolean {
    const cur = this.m.get(this.k(orgId, requestId));
    if (!cur || !from.includes(cur.state)) return false;
    cur.state = to; cur.updatedAt = now; if (detail !== undefined) cur.detail = detail.slice(0, 300);
    if (outcome !== undefined && cur.outcome === undefined) cur.outcome = structuredClone(outcome); return true;
  }
  list(orgId: string, state?: IntentState) { return [...this.m.values()].filter((e) => e.orgId === orgId && (!state || e.state === state)).map((e) => ({ ...e })); }
}

/** Provider-capability policy (R17RD §2). What AIF may do with a side-effecting operation per class. */
export function providerPolicy(cls: ProviderClass, highImpact: boolean): { allowAutomatic: boolean; note: string } {
  if (!highImpact) return { allowAutomatic: true, note: `provider class ${cls}` };
  if (cls === 'P1' || cls === 'P2') return { allowAutomatic: true, note: `provider class ${cls}: duplicates are controlled by the provider` };
  return { allowAutomatic: false, note: `provider class ${cls}: no provider-side fencing or idempotency is verified, so a high-impact operation needs a human decision (duplicate or late effects cannot be controlled by AIF alone)` };
}
