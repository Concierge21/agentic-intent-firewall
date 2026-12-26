import type { Keyring } from './keyring.ts';
import { hashOf, hmacHex, randomId, safeEqual } from './crypto.ts';
import { AifError } from './types.ts';
import type { ImpactReport } from './impact.ts';
import type { Earlier } from './operations.ts';
import type { UserRecord } from './types.ts';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'REVOKED' | 'CONSUMED';
export interface Approval {
  id: string; orgId: string; agentId: string; sessionId: string; requestedBy: string;
  tool: string; args: Record<string, unknown>; policyVersion: number;
  dedupeKey: string; bindingHash: string; status: ApprovalStatus;
  createdAt: number; expiresAt: number; decidedBy?: string; decidedAt?: number; reason?: string; sig?: string;
  summary: { risk: string; reasons: string[]; impact?: ImpactReport; earlier?: Earlier[]; /** names every one of them, also those not shown */ after?: string };
}
export interface BindingInput { orgId: string; agentId: string; sessionId: string; tool: string; args: Record<string, unknown>; policyVersion: number;
  /** the earlier operations the approver was told about (src/operations.ts, Turn.after). Absent: there were none, and an approval given then does not cover a repeat. */ after?: string }
export const bindingOf = (b: BindingInput, expiresAt: number) => hashOf({ ...b, expiresAt });
const binding = bindingOf;
export const boundFields = (b: BindingInput): BindingInput => ({ orgId: b.orgId, agentId: b.agentId, sessionId: b.sessionId, tool: b.tool, args: b.args, policyVersion: b.policyVersion, after: b.after });
type Signed = Pick<Approval, 'id' | 'status' | 'decidedBy' | 'bindingHash'>;
/** Criterion 4: with a keyring that has an approval key, decisions are signed by it (rotatable, revocable); otherwise by the single key. */
export interface ApprovalKeys { root: Buffer | string; keyring?: Keyring }
const signedData = (a: Signed) => hashOf({ id: a.id, status: a.status, by: a.decidedBy, binding: a.bindingHash });
export const approvalSig = (k: ApprovalKeys, a: Signed): string => (k.keyring?.has('approval') ? k.keyring.signApproval(signedData(a)) : hmacHex(k.root, signedData(a)));
export const approvalSigOk = (k: ApprovalKeys, a: Signed, sig: string): boolean => (k.keyring?.has('approval') ? k.keyring.verifyApproval(signedData(a), sig) : safeEqual(sig, hmacHex(k.root, signedData(a))));

/** Pure decision rules shared by every backend (a SQL backend applies them to a private copy). Mutates `a` or throws. */
export function applyDecision(key: ApprovalKeys, a: Approval, approver: UserRecord, decision: 'APPROVED' | 'REJECTED', reason: string, now: number): void {
  if (a.orgId !== approver.orgId) throw new AifError('NOT_FOUND', 'approval');             // cross-tenant looks like "not found"
  if (a.status !== 'PENDING') throw new AifError('INVALID_STATE', `approval is ${a.status}`);
  if (a.expiresAt <= now) throw new AifError('INVALID_STATE', 'approval expired');
  if (approver.id === a.requestedBy) throw new AifError('SEPARATION_OF_DUTIES', 'requester cannot approve their own request');
  a.status = decision; a.decidedBy = approver.id; a.decidedAt = now; a.reason = reason;
  a.sig = approvalSig(key, a);
}
export type ApprovalCheck =
  | { ok: true; approval: Approval }
  | { ok: false; code: string; detail: string; severity: 'info' | 'low' | 'high'; expire?: boolean };
/** Pure validation of an approval against the CURRENT request. Never mutates. */
export function checkApproval(key: ApprovalKeys, a: Approval | undefined, cur: BindingInput, now: number): ApprovalCheck {
  if (!a) return { ok: false, code: 'APPROVAL_UNKNOWN', detail: 'approval not found', severity: 'high' };
  if (a.status === 'CONSUMED') return { ok: false, code: 'APPROVAL_REUSED', detail: 'approval was already used', severity: 'high' };
  if (a.status === 'PENDING') return { ok: false, code: 'APPROVAL_PENDING', detail: 'approval is still pending', severity: 'info' };
  if (a.status !== 'APPROVED') return { ok: false, code: `APPROVAL_${a.status}`, detail: `approval is ${a.status}`, severity: 'low' };
  if (a.expiresAt <= now) return { ok: false, code: 'APPROVAL_EXPIRED', detail: 'approval expired', severity: 'low', expire: true };
  if (!a.sig || !approvalSigOk(key, a, a.sig)) return { ok: false, code: 'APPROVAL_SIGNATURE', detail: 'approval signature invalid', severity: 'high' };
  if (bindingOf(cur, a.expiresAt) !== a.bindingHash)
    return { ok: false, code: 'APPROVAL_MISMATCH', detail: 'request differs from what was approved (parameters, session, agent or policy version changed)', severity: 'high' };
  return { ok: true, approval: a };
}

export interface Notifier { name: string; mode: 'live' | 'unconfigured'; notify(a: Approval): Promise<{ delivered: boolean; detail: string }> }
/** Honest default: never pretends a notification was sent. Slack/Teams/email adapters are NOT implemented yet. */
export class UnconfiguredNotifier implements Notifier {
  name = 'none'; mode = 'unconfigured' as const;
  async notify(): Promise<{ delivered: boolean; detail: string }> { return { delivered: false, detail: 'no notification channel configured' }; }
}

/**
 * An approval is bound to (org, agent, session, tool, exact args, policy version, expiry), signed,
 * single-use, and expires. Changing ANY bound field invalidates it.
 */
export class ApprovalStore {
  private items = new Map<string, Approval>();
  private key: ApprovalKeys;
  constructor(key: Buffer | string, keyring?: Keyring) { this.key = { root: key, keyring }; }

  create(b: BindingInput & { requestedBy: string; summary: Approval['summary'] }, now: number, ttlMs: number): Approval {
    const bound = boundFields(b);
    const dedupeKey = hashOf(bound);
    for (const a of this.items.values()) if (a.dedupeKey === dedupeKey && a.status === 'PENDING' && a.expiresAt > now) return a;
    const expiresAt = now + ttlMs;
    const a: Approval = {
      id: randomId('apr', 8), orgId: b.orgId, agentId: b.agentId, sessionId: b.sessionId, requestedBy: b.requestedBy,
      tool: b.tool, args: structuredClone(b.args), policyVersion: b.policyVersion, dedupeKey, bindingHash: binding(bound, expiresAt),
      status: 'PENDING', createdAt: now, expiresAt, summary: b.summary,
    };
    this.items.set(a.id, a);
    return a;
  }
  get(orgId: string, id: string): Approval | undefined { const a = this.items.get(id); return a && a.orgId === orgId ? a : undefined; }
  list(orgId: string, status?: ApprovalStatus): Approval[] { return [...this.items.values()].filter((a) => a.orgId === orgId && (!status || a.status === status)); }

  decide(approvalId: string, approver: UserRecord, decision: 'APPROVED' | 'REJECTED', reason: string, now: number): Approval {
    const a = this.items.get(approvalId);
    if (!a || a.orgId !== approver.orgId) throw new AifError('NOT_FOUND', 'approval');
    if (a.status === 'PENDING' && a.expiresAt <= now) { a.status = 'EXPIRED'; throw new AifError('INVALID_STATE', 'approval expired'); }
    applyDecision(this.key, a, approver, decision, reason, now);
    return a;
  }
  validate(orgId: string, id: string, cur: BindingInput, now: number): ApprovalCheck {
    const a = this.get(orgId, id);
    const r = checkApproval(this.key, a, cur, now);
    if (!r.ok && r.expire && a) a.status = 'EXPIRED';
    return r;
  }
  /**
   * Atomic compare-and-set APPROVED -> CONSUMED. Returns true for exactly ONE caller, ever.
   * (validate() only reads; this is the only step that confers the right to execute.)
   */
  consume(id: string, orgId?: string): boolean {
    const a = this.items.get(id);
    if (!a || a.status !== 'APPROVED' || (orgId !== undefined && a.orgId !== orgId)) return false;
    a.status = 'CONSUMED'; return true;
  }
  revoke(orgId: string, id: string): boolean {
    const a = this.get(orgId, id);
    if (!a || (a.status !== 'PENDING' && a.status !== 'APPROVED')) return false;
    a.status = 'REVOKED'; return true;
  }
  /** Used by containment: cancels everything pending/approved for an agent (or the whole org when agentId omitted). */
  revokeOpen(orgId: string, agentId?: string): number {
    let n = 0;
    for (const a of this.items.values())
      if (a.orgId === orgId && (!agentId || a.agentId === agentId) && (a.status === 'PENDING' || a.status === 'APPROVED')) { a.status = 'REVOKED'; n++; }
    return n;
  }
}
