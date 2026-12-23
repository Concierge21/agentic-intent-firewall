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
import { hashOf } from './crypto.ts';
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
  /** Calls a person has written down word for word. Only these may run without asking again although the agent reads things AIF does not see. */
  vouched?: VouchedCall[];
}
/**
 * One exact call. Everything in it was chosen by a person, so nothing the agent has read can have shaped it. It is not trust in the agent, the session or a source:
 * a call with any other value, one more argument, once more than `uses`, or later than `until` waits for a person as before. Every other rule stays in force.
 */
export interface VouchedCall { tool: string; /** every argument the call has, each with the values it may have */ args: Record<string, Array<string | number | boolean>>; uses: number; until: number; reason: string }
export const MAX_VOUCH_MS = 60 * 60_000;
/** Never possible to vouch for: a person looks at each of these. */
export const NEVER_VOUCHED: ReadonlySet<ToolKind> = new Set<ToolKind>(['financial', 'destructive', 'export']);
const plainValue = (v: unknown): v is string | number | boolean => typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)) || (typeof v === 'string' && v.length <= 4000 && !v.includes('*'));
function vouches(raw: unknown): VouchedCall[] | undefined {
  if (raw === undefined) return undefined; const bad = (m: string): never => { throw new AifError('INVALID', `intent contract: vouched ${m}`); };
  if (!Array.isArray(raw) || !raw.length || raw.length > 20) return bad('must be a list of 1 to 20 exact calls');
  return raw.map((v: any) => {
    if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).some((k) => !['tool', 'args', 'uses', 'until', 'reason'].includes(k))) bad('calls have tool, args, uses, until and reason, and nothing else');
    if (typeof v.tool !== 'string' || !/^[A-Za-z0-9_.:-]{1,100}$/.test(v.tool)) bad('needs the name of one tool');
    if (!v.args || typeof v.args !== 'object' || Array.isArray(v.args) || Object.keys(v.args).length > 40 || !Object.values(v.args).every((l) => Array.isArray(l) && l.length >= 1 && l.length <= 50 && l.every(plainValue))) bad(`'${v.tool}': args must name every argument with a list of its exact values (no '*')`);
    if (!Number.isInteger(v.uses) || v.uses < 1 || v.uses > 50) bad(`'${v.tool}': uses must be 1 to 50`); if (!Number.isInteger(v.until) || v.until <= 0) bad(`'${v.tool}': until must be a time (milliseconds)`);
    if (typeof v.reason !== 'string' || v.reason.trim().length < 10 || v.reason.length > 300) bad(`'${v.tool}': reason must be a sentence (10 to 300 characters)`);
    return { tool: v.tool, args: Object.fromEntries(Object.entries(v.args).map(([k, l]) => [k, [...new Set(l as string[])]])), uses: v.uses, until: v.until, reason: v.reason.trim() } as VouchedCall;
  });
}
/** Checked when the contract is made, against the tools as they are then; used and checked again at every call. */
export function checkVouches(c: IntentContract, now: number, kindOf: (tool: string) => ToolKind | undefined): void {
  for (const v of c.vouched ?? []) {
    const kind = kindOf(v.tool); if (!kind) throw new AifError('INVALID', `intent contract: vouched '${v.tool}' is not a registered tool`);
    if (NEVER_VOUCHED.has(kind)) throw new AifError('INVALID', `intent contract: '${v.tool}' is ${kind}; nobody can vouch for that in advance. Approve each call`);
    if (v.until <= now || v.until > now + MAX_VOUCH_MS) throw new AifError('INVALID', `intent contract: vouched '${v.tool}': until must be within the next hour`);
  }
}
/** The key its uses are counted under. '#' cannot be part of a tool name. Without the reason and the time, so writing the same call down again does not start a new count. */
export const vouchKey = (v: VouchedCall): string => '#vouched|' + hashOf({ tool: v.tool, args: v.args });
export function vouchFor(c: IntentContract | undefined, u: SessionUsage, call: { tool: string; kind: ToolKind; args: Record<string, unknown> }, now: number): VouchedCall | undefined {
  if (!c?.vouched || NEVER_VOUCHED.has(call.kind)) return undefined; const names = Object.keys(call.args).filter((k) => call.args[k] !== undefined);
  return c.vouched.find((v) => v.tool === call.tool && now < v.until && (u.vouched?.[vouchKey(v)] ?? 0) < v.uses && names.length === Object.keys(v.args).length
    && names.every((k) => Object.hasOwn(v.args, k) && v.args[k].some((x) => x === call.args[k])));
}
export interface StoredContract { sessionId: string; orgId: string; version: number; contract: IntentContract; contractHash: string; updatedBy: string; updatedAt: number }
export interface SessionUsage { actions: number; amount: number; perTool: Record<string, number>; /** uses of vouched calls */ vouched?: Record<string, number> }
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
  const allowed = new Set(['objective', 'allowedKinds', 'allowedTools', 'resources', 'destinations', 'maxAmountPerAction', 'maxTotalAmount', 'maxActions', 'maxActionsPerTool', 'onDeviation', 'expiresAt', 'vouched']);
  if (r.outsideContentTrusted !== undefined) throw new AifError('INVALID', "intent contract: outsideContentTrusted no longer exists: one sentence cannot free a whole session from review. Write down the exact calls under 'vouched' (docs/platform/CREDENTIALS.md)");
  for (const k of Object.keys(r)) if (!allowed.has(k)) throw new AifError('INVALID', `intent contract: unknown field '${k}'`);
  if (typeof r.objective !== 'string' || !r.objective.trim() || r.objective.length > 2000) throw new AifError('INVALID', 'intent contract: objective is required');
  const kinds = strList(r.allowedKinds, 'allowedKinds');
  if (kinds?.some((k) => !KINDS.includes(k as ToolKind))) throw new AifError('INVALID', 'intent contract: unknown action kind');
  if (r.onDeviation !== undefined && r.onDeviation !== 'BLOCK' && r.onDeviation !== 'REQUIRE_APPROVAL') throw new AifError('INVALID', "intent contract: onDeviation must be 'BLOCK' or 'REQUIRE_APPROVAL'");
  const c: IntentContract = {
    objective: r.objective.trim(), allowedKinds: kinds as ToolKind[] | undefined, allowedTools: strList(r.allowedTools, 'allowedTools'),
    resources: strList(r.resources, 'resources', 1000), destinations: strList(r.destinations, 'destinations')?.map((d) => d.toLowerCase()),
    maxAmountPerAction: posNum(r.maxAmountPerAction, 'maxAmountPerAction'), maxTotalAmount: posNum(r.maxTotalAmount, 'maxTotalAmount'),
    maxActions: posNum(r.maxActions, 'maxActions'), maxActionsPerTool: posNum(r.maxActionsPerTool, 'maxActionsPerTool'),
    onDeviation: (r.onDeviation as IntentContract['onDeviation']) ?? 'BLOCK', expiresAt: posNum(r.expiresAt, 'expiresAt'), vouched: vouches(r.vouched),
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
