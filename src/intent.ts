/**
 * Completion C3 (criterion 2): an explicit, owner-authorized intent contract per session, checked against every proposed
 * action and against the CUMULATIVE actions of the session. Deterministic: no model judges the action.
 *
 * Contract fields (all optional except objective; absence means "not constrained by the contract" for that dimension,
 * and every other control still applies):
 *   objective          free text, for humans and the audit; never interpreted
 *   allowedKinds       action kinds the objective needs (e.g. ['read'] for a lookup task)
 *   allowedTools       tool names
 *   resources          allowed resource values (exact, or prefix with a trailing '*')
 *   destinations       allowed destination domains (exact or subdomain)
 *   maxAmountPerAction, maxTotalAmount   financial ceilings for the session
 *   maxActions         ceiling on authorized state-changing actions in the session
 *   maxActionsPerTool  ceiling per tool
 *   onDeviation        'BLOCK' (default) or 'REQUIRE_APPROVAL'
 *
 * Amendments go through Firewall.amendIntentContract (RBAC 'session:open', audited, version increments).
 */
import { domainListed } from './destinations.ts';
import { AifError } from './types.ts';
import type { Decision, ToolKind } from './types.ts';

export interface IntentContract {
  objective: string;
  allowedKinds?: ToolKind[];
  allowedTools?: string[];
  resources?: string[];
  destinations?: string[];
  maxAmountPerAction?: number;
  maxTotalAmount?: number;
  maxActions?: number;
  maxActionsPerTool?: number;
  onDeviation?: 'BLOCK' | 'REQUIRE_APPROVAL';
  /** Session 2: absolute expiry (ms since epoch). An expired contract authorizes no state change. */
  expiresAt?: number;
  /** Why everything the agent can read WITHOUT AIF (files, pages, messages) is free of strangers' text. Without it the session counts as having read something untrusted. */
  outsideContentTrusted?: string;
}
export interface StoredContract { sessionId: string; orgId: string; version: number; contract: IntentContract; contractHash: string; updatedBy: string; updatedAt: number }
export interface SessionUsage { actions: number; amount: number; perTool: Record<string, number> }
export interface IntentDeviation { code: string; detail: string }

const KINDS: ToolKind[] = ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'];
const strList = (v: unknown, name: string, max = 200): string[] | undefined => {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.length > max || v.some((x) => typeof x !== 'string' || !x || x.length > 200)) throw new AifError('INVALID', `intent contract: '${name}' must be a list of non-empty strings`);
  return [...new Set(v as string[])];
};
const posNum = (v: unknown, name: string): number | undefined => {
  if (v === undefined) return undefined;
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) throw new AifError('INVALID', `intent contract: '${name}' must be a non-negative number`);
  return v;
};

/** Strict validation: unknown fields are refused (a typo must not silently widen the contract). */
export function validateContract(raw: unknown): IntentContract {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new AifError('INVALID', 'intent contract must be an object');
  const r = raw as Record<string, unknown>;
  const allowed = new Set(['objective', 'allowedKinds', 'allowedTools', 'resources', 'destinations', 'maxAmountPerAction', 'maxTotalAmount', 'maxActions', 'maxActionsPerTool', 'onDeviation', 'expiresAt', 'outsideContentTrusted']);
  for (const k of Object.keys(r)) if (!allowed.has(k)) throw new AifError('INVALID', `intent contract: unknown field '${k}'`);
  if (typeof r.objective !== 'string' || !r.objective.trim() || r.objective.length > 2000) throw new AifError('INVALID', 'intent contract: objective is required');
  const kinds = strList(r.allowedKinds, 'allowedKinds');
  if (kinds?.some((k) => !KINDS.includes(k as ToolKind))) throw new AifError('INVALID', 'intent contract: unknown action kind');
  if (r.onDeviation !== undefined && r.onDeviation !== 'BLOCK' && r.onDeviation !== 'REQUIRE_APPROVAL') throw new AifError('INVALID', "intent contract: onDeviation must be 'BLOCK' or 'REQUIRE_APPROVAL'");
  if (r.outsideContentTrusted !== undefined && (typeof r.outsideContentTrusted !== 'string' || r.outsideContentTrusted.trim().length < 10 || r.outsideContentTrusted.length > 300)) throw new AifError('INVALID', 'intent contract: outsideContentTrusted must be the reason, 10 to 300 characters: why nothing the agent can read without AIF was written by a stranger');
  const c: IntentContract = {
    objective: r.objective.trim(), allowedKinds: kinds as ToolKind[] | undefined, allowedTools: strList(r.allowedTools, 'allowedTools'),
    resources: strList(r.resources, 'resources', 1000), destinations: strList(r.destinations, 'destinations')?.map((d) => d.toLowerCase()),
    maxAmountPerAction: posNum(r.maxAmountPerAction, 'maxAmountPerAction'), maxTotalAmount: posNum(r.maxTotalAmount, 'maxTotalAmount'),
    maxActions: posNum(r.maxActions, 'maxActions'), maxActionsPerTool: posNum(r.maxActionsPerTool, 'maxActionsPerTool'),
    onDeviation: (r.onDeviation as IntentContract['onDeviation']) ?? 'BLOCK', expiresAt: posNum(r.expiresAt, 'expiresAt'), outsideContentTrusted: r.outsideContentTrusted as string | undefined,
  };
  for (const k of Object.keys(c) as Array<keyof IntentContract>) if (c[k] === undefined) delete c[k];
  return c;
}

/** Does the contract say, in a form that is checked, which actions are allowed? */
export const hasActionLimit = (c: IntentContract): boolean => !!(c.allowedTools || c.allowedKinds);

const resOk = (pat: string[], v: string) => pat.some((p) => (p.endsWith('*') ? v.startsWith(p.slice(0, -1)) : v === p));
const domOk = (pat: string[], d: string) => domainListed(d, pat);

/**
 * Compares one proposed action with the contract and with what the session has already done. Returns every deviation
 * (not only the first) so the audit explains the whole decision.
 */
export function checkAction(c: IntentContract, u: SessionUsage, a: { tool: string; kind: ToolKind; resource?: string; destinationDomains: string[]; amount?: number }): { deviations: IntentDeviation[]; effect: Decision } {
  const dev: IntentDeviation[] = [];
  if (c.allowedKinds && !c.allowedKinds.includes(a.kind)) dev.push({ code: 'INTENT_KIND', detail: `action kind '${a.kind}' is outside the session's intent contract (allowed: ${c.allowedKinds.join(', ')})` });
  if (c.allowedTools && !c.allowedTools.includes(a.tool)) dev.push({ code: 'INTENT_TOOL', detail: `tool '${a.tool}' is outside the session's intent contract` });
  if (c.resources) {
    if (a.resource === undefined) { if (a.kind !== 'read' || c.allowedKinds?.length) dev.push({ code: 'INTENT_RESOURCE', detail: 'the contract restricts resources but this action names none' }); }
    else if (!resOk(c.resources, a.resource)) dev.push({ code: 'INTENT_RESOURCE', detail: `resource '${a.resource.slice(0, 80)}' is outside the session's intent contract` });
  }
  if (c.destinations && a.destinationDomains.length) {
    const bad = a.destinationDomains.filter((d) => !domOk(c.destinations!, d));
    if (bad.length) dev.push({ code: 'INTENT_DESTINATION', detail: `destination ${bad.map((d) => `'${d || '(unparseable)'}'`).join(', ')} is outside the session's intent contract` });
  }
  if (a.amount !== undefined) {
    if (c.maxAmountPerAction !== undefined && a.amount > c.maxAmountPerAction) dev.push({ code: 'INTENT_AMOUNT', detail: `amount ${a.amount} exceeds the contract's per-action ceiling ${c.maxAmountPerAction}` });
    if (c.maxTotalAmount !== undefined && u.amount + a.amount > c.maxTotalAmount) dev.push({ code: 'INTENT_CUMULATIVE_AMOUNT', detail: `session total would reach ${u.amount + a.amount}, above the contract's ceiling ${c.maxTotalAmount}` });
  }
  if (a.kind !== 'read') {
    if (c.maxActions !== undefined && u.actions + 1 > c.maxActions) dev.push({ code: 'INTENT_CUMULATIVE_ACTIONS', detail: `session would perform ${u.actions + 1} state-changing actions, above the contract's ceiling ${c.maxActions}` });
    if (c.maxActionsPerTool !== undefined && (u.perTool[a.tool] ?? 0) + 1 > c.maxActionsPerTool) dev.push({ code: 'INTENT_CUMULATIVE_TOOL', detail: `'${a.tool}' would run ${(u.perTool[a.tool] ?? 0) + 1} times, above the contract's per-tool ceiling ${c.maxActionsPerTool}` });
  }
  return { deviations: dev, effect: dev.length ? (c.onDeviation ?? 'BLOCK') : 'ALLOW' };
}
