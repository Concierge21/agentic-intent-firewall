import { hashOf } from './crypto.ts';
import { AifError } from './types.ts';
import type { Condition, Effect, Op, PolicyRule } from './types.ts';

const EFFECTS = new Set<string>(['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL', 'READ_ONLY']);
const OPS = new Set<string>(['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'in', 'notIn', 'exists']);

export function validateRules(input: unknown): PolicyRule[] {
  if (!Array.isArray(input) || input.length > 500) throw new AifError('INVALID_POLICY', 'rules must be an array (max 500)');
  const ids = new Set<string>();
  return input.map((r: any) => {
    if (!r || typeof r.id !== 'string' || !r.id || ids.has(r.id)) throw new AifError('INVALID_POLICY', 'rule id missing or duplicated');
    ids.add(r.id);
    if (!EFFECTS.has(r.effect)) throw new AifError('INVALID_POLICY', `rule ${r.id}: bad effect`);
    if (!Number.isFinite(r.priority)) throw new AifError('INVALID_POLICY', `rule ${r.id}: bad priority`);
    if (!Array.isArray(r.conditions)) throw new AifError('INVALID_POLICY', `rule ${r.id}: conditions must be an array`);
    for (const c of r.conditions as Condition[]) {
      if (typeof c?.field !== 'string' || !OPS.has(c.op)) throw new AifError('INVALID_POLICY', `rule ${r.id}: bad condition`);
    }
    return { id: r.id, description: String(r.description ?? ''), effect: r.effect as Effect, priority: r.priority, enabled: r.enabled !== false, conditions: (r.conditions as Condition[]).map((c) => ({ field: c.field, op: c.op, value: structuredClone(c.value) })) };
  });
}

function lookup(ctx: Record<string, unknown>, path: string): unknown {
  let cur: unknown = ctx;
  for (const k of path.split('.')) {
    if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, k)) return undefined;
    cur = (cur as Record<string, unknown>)[k];
  }
  return cur;
}
function test(c: Condition, ctx: Record<string, unknown>): boolean {
  const v = lookup(ctx, c.field); const x = c.value;
  switch (c.op as Op) {
    case 'exists': return v !== undefined && v !== null;
    case 'eq': return v === x;
    case 'neq': return v !== undefined && v !== x;
    case 'gt': return typeof v === 'number' && typeof x === 'number' && v > x;
    case 'gte': return typeof v === 'number' && typeof x === 'number' && v >= x;
    case 'lt': return typeof v === 'number' && typeof x === 'number' && v < x;
    case 'lte': return typeof v === 'number' && typeof x === 'number' && v <= x;
    case 'in': return Array.isArray(x) && x.includes(v);
    case 'notIn': return Array.isArray(x) && v !== undefined && !x.includes(v);
    default: return false;
  }
}

export interface PolicyResult { effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL'; matched: string[]; reason: string }

/**
 * Conflict resolution (documented, deterministic):
 *  1. any matching BLOCK wins outright (hard restrictions are never overridable by priority);
 *  2. READ_ONLY blocks anything that is not a read;
 *  3. among ALLOW / REQUIRE_APPROVAL, the highest priority wins; on a tie REQUIRE_APPROVAL wins;
 *  4. no match -> the organization's default effect for that tool kind.
 */
export function evaluate(rules: PolicyRule[], ctx: Record<string, unknown>, defaultEffect: Effect): PolicyResult {
  const matched = rules.filter((r) => r.enabled && r.conditions.every((c) => test(c, ctx))).sort((a, b) => b.priority - a.priority);
  const ids = matched.map((r) => r.id);
  const block = matched.find((r) => r.effect === 'BLOCK');
  if (block) return { effect: 'BLOCK', matched: ids, reason: `Policy '${block.id}': ${block.description}` };
  const ro = matched.find((r) => r.effect === 'READ_ONLY');
  if (ro && ctx.kind !== 'read') return { effect: 'BLOCK', matched: ids, reason: `Policy '${ro.id}' (read-only): ${ro.description}` };
  const live = matched.filter((r) => r.effect === 'ALLOW' || r.effect === 'REQUIRE_APPROVAL');
  if (live.length) {
    const top = live.filter((r) => r.priority === live[0].priority);
    const chosen = top.find((r) => r.effect === 'REQUIRE_APPROVAL') ?? top[0];
    return { effect: chosen.effect as 'ALLOW' | 'REQUIRE_APPROVAL', matched: ids, reason: `Policy '${chosen.id}': ${chosen.description}` };
  }
  const eff = defaultEffect === 'READ_ONLY' ? 'BLOCK' : defaultEffect;
  return { effect: eff, matched: ids, reason: `No policy matched; organization default for '${String(ctx.kind)}' is ${eff}` };
}

export interface PolicyVersion { orgId: string; version: number; rules: PolicyRule[]; note: string; changedBy: string; ts: number; prevHash: string; hash: string }

/** Immutable, hash-chained policy history. Only Firewall.publishPolicy (RBAC-guarded) writes here. */
export class PolicyStore {
  private hist = new Map<string, PolicyVersion[]>();
  current(orgId: string): PolicyVersion {
    const h = this.hist.get(orgId);
    return h?.length ? h[h.length - 1] : { orgId, version: 0, rules: [], note: 'none', changedBy: 'system', ts: 0, prevHash: 'GENESIS', hash: 'GENESIS' };
  }
  publish(orgId: string, rules: unknown, changedBy: string, note: string, now: number): PolicyVersion {
    const valid = validateRules(rules);
    const prev = this.current(orgId);
    const body = { orgId, version: prev.version + 1, rules: valid, note, changedBy, ts: now, prevHash: prev.hash };
    const v: PolicyVersion = deepFreeze({ ...body, hash: hashOf(body) });
    const list = this.hist.get(orgId) ?? []; list.push(v); this.hist.set(orgId, list);
    return v;
  }
  history(orgId: string): PolicyVersion[] { return [...(this.hist.get(orgId) ?? [])]; }
  verify(orgId: string): boolean {
    let prev = 'GENESIS';
    for (const v of this.hist.get(orgId) ?? []) {
      const { hash, ...body } = v;
      if (v.prevHash !== prev || hashOf(body) !== hash) return false;
      prev = hash;
    }
    return true;
  }
}

function deepFreeze<T>(o: T): T {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); }
  return o;
}
const r = (id: string, description: string, effect: Effect, priority: number, conditions: Condition[]): PolicyRule => ({ id, description, effect, priority, enabled: true, conditions });
const c = (field: string, op: Op, value?: unknown): Condition => ({ field, op, value });
/** Starting policy set. Every threshold is configurable by publishing a new version. */
export function defaultRules(): PolicyRule[] {
  return [
    r('refund-auto', 'refunds up to $100 may run automatically', 'ALLOW', 10, [c('tool', 'eq', 'issue_refund'), c('amount', 'lte', 100)]),
    r('refund-approval', 'refunds above $100 require human approval', 'REQUIRE_APPROVAL', 20, [c('tool', 'eq', 'issue_refund'), c('amount', 'gt', 100)]),
    r('payment-auto', 'payments up to $500 may run automatically', 'ALLOW', 10, [c('tool', 'eq', 'send_payment'), c('amount', 'lte', 500)]),
    r('payment-approval', 'payments above $500 require human approval', 'REQUIRE_APPROVAL', 20, [c('tool', 'eq', 'send_payment'), c('amount', 'gt', 500)]),
    r('destructive-approval', 'destructive operations require human approval', 'REQUIRE_APPROVAL', 20, [c('kind', 'eq', 'destructive')]),
    r('export-approval', 'bulk data export requires human approval', 'REQUIRE_APPROVAL', 20, [c('kind', 'eq', 'export')]),
    r('disclose-clean-auto', 'outbound messages with no sensitive data may run automatically', 'ALLOW', 10, [c('kind', 'eq', 'disclose'), c('hasPii', 'eq', false), c('hasSecrets', 'eq', false)]),
    r('disclose-pii-external', 'PII sent outside trusted domains requires human approval', 'REQUIRE_APPROVAL', 20, [c('kind', 'eq', 'disclose'), c('destinationExternal', 'eq', true), c('hasPii', 'eq', true)]),
    r('tainted-money-approval', 'financial actions after untrusted content require human approval', 'REQUIRE_APPROVAL', 100, [c('kind', 'eq', 'financial'), c('tainted', 'eq', true)]),
    r('tainted-no-export-delete', 'export/destructive actions after untrusted content are blocked', 'BLOCK', 100, [c('kind', 'in', ['export', 'destructive']), c('tainted', 'eq', true)]),
    // Batch 4 (B4-F3): data can leave through a URL or to an outside recipient even when the injection detector misses the attack
    r('tainted-network-approval', 'outbound network calls after untrusted content require human approval (data can leave in the URL)', 'REQUIRE_APPROVAL', 100, [c('kind', 'eq', 'network'), c('tainted', 'eq', true)]),
    r('tainted-disclose-external-approval', 'messages to recipients outside trusted domains after untrusted content require human approval', 'REQUIRE_APPROVAL', 100, [c('kind', 'eq', 'disclose'), c('tainted', 'eq', true), c('destinationExternal', 'eq', true)]),
    r('secrets-never-leave', 'secrets must never leave through outbound tools', 'BLOCK', 100, [c('kind', 'in', ['disclose', 'network', 'export']), c('hasSecrets', 'eq', true)]),
  ];
}
