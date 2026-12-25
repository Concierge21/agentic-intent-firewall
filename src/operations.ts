/**
 * One intention, one effect (docs/platform/IDEMPOTENCY.md).
 *
 * A request id says "this is the same REQUEST". An operation says "this is the same BUSINESS EVENT", whoever asks and under whatever id:
 * the owner names the arguments that identify it. Rules:
 *   1. while one is authorized, running or UNKNOWN, nobody in its scope may start the same one. No approval overrides that.
 *   2. a finished one is repeated only when a person approves exactly this repeat, having been told about the earlier one.
 *   3. the key given to the provider follows the operation: after a lost answer that a person settled as "not done" it stays the same,
 *      so that a provider that did carry it out recognizes it.
 * Everything here is pure. The ledger stores the records and moves them together with the execution, in one transaction.
 *
 * AIF does not promise exactly-once. A provider without keys, or after its keys have expired, can still be made to act twice by a wrong decision.
 */
import { canonical, hashOf, sha256 } from './crypto.ts';
import type { ExecState, ToolSpec } from './types.ts';
import { AifError } from './types.ts';

/** OPEN: authorized or running. NOT_SENT: never left AIF. REFUSED: the provider certainly did nothing. NOT_DONE: a PERSON said so after a lost answer. */
export type OperationState = 'OPEN' | 'UNKNOWN' | 'DONE' | 'REFUSED' | 'NOT_DONE' | 'NOT_SENT';
export interface OperationRecord {
  executionId: string; orgId: string; tool: string; opKey: string; rule: string; scopeId: string; occurrence: number; attempt: number;
  /** absent only in records taken over from an older version that never sent a key */ providerKey?: string;
  detailsHash: string; amount?: number; agentId: string; sessionId: string; workspace?: string; requestId?: string; approvalId?: string; contractVersion?: number;
  state: OperationState; openedAt: number; updatedAt: number;
}
export const OPERATION_MOVES: Readonly<Record<OperationState, readonly OperationState[]>> = {
  OPEN: ['UNKNOWN', 'DONE', 'REFUSED', 'NOT_SENT'], UNKNOWN: ['DONE', 'NOT_DONE'], NOT_DONE: ['DONE'],     // NOT_DONE -> DONE: the provider's late answer proves the person wrong
  DONE: [], REFUSED: [], NOT_SENT: [],
};
/** What a move of the execution means for the operation. */
export function operationStateAfter(from: ExecState, to: ExecState, nothingSent = false): OperationState {
  if (to === 'SUCCEEDED') return 'DONE'; if (to === 'UNKNOWN') return 'UNKNOWN'; if (to !== 'FAILED') return 'OPEN';
  return nothingSent || from === 'PENDING' ? 'NOT_SENT' : from === 'UNKNOWN' ? 'NOT_DONE' : 'REFUSED';
}

export const DAY = 86_400_000;
export const DEFAULT_REMEMBER_DAYS = 7;
/** What AIF counts on when a connector does not say how long its provider keeps a key. The shortest published time found was 24 hours. */
export const DEFAULT_KEY_LIFETIME_MS = DAY;
const MARGIN = 300_000;
export const LEGACY_RULE = 'legacy';
const ALL = 'all';

export const isOperation = (s: ToolSpec): boolean => s.operation !== undefined || s.kind === 'financial' || s.kind === 'destructive';
export const rememberDays = (s: ToolSpec): number => (s.operation?.remember === 'always' ? Infinity : s.operation?.remember ?? DEFAULT_REMEMBER_DAYS);
export const ruleOf = (s: ToolSpec): string => (s.operation ? canonical([...new Set(s.operation.identity)].sort()) : ALL);

export function checkOperation(s: ToolSpec): void {
  const o = s.operation; if (o === undefined) return; const bad = (m: string): never => { throw new AifError('INVALID', `operation of '${s.name}': ${m}`); };
  if (s.kind === 'read') bad('a read changes nothing and needs none');
  if (!o || typeof o !== 'object' || Object.keys(o).some((k) => !['identity', 'scope', 'remember'].includes(k))) bad('must be { identity, scope?, remember? }');
  if (!Array.isArray(o.identity) || !o.identity.length || o.identity.length > 20 || o.identity.some((f) => typeof f !== 'string')) bad('identity must name 1 to 20 parameters');
  for (const f of o.identity) if (!Object.hasOwn(s.params, f) || (s.required && !s.required.includes(f))) bad(`'${f}' must be a required parameter: without it two different operations could look the same`);
  if (o.scope !== undefined && o.scope !== 'organization' && o.scope !== 'agent') bad("scope must be 'organization' or 'agent'");
  if (o.remember !== undefined && o.remember !== 'always' && !(typeof o.remember === 'number' && Number.isFinite(o.remember) && o.remember >= 1 && o.remember <= 3650)) bad("remember must be 'always' or 1 to 3650 days");
}
/** Ways in which `next` recognizes fewer repeats than `prev`. */
export function loosensOperation(prev: ToolSpec, next: ToolSpec): string[] {
  if (!isOperation(prev)) return []; const out: string[] = [];
  if (!isOperation(next)) return ['repeats are no longer recognized'];
  const had = prev.operation?.identity ?? Object.keys(prev.params), has = next.operation?.identity ?? Object.keys(next.params);
  if (has.some((f) => !had.includes(f))) out.push('more fields must be equal for a repeat to be recognized');
  if (next.operation?.scope === 'agent' && prev.operation?.scope !== 'agent') out.push('repeats by other agents are no longer recognized');
  if (rememberDays(next) < rememberDays(prev)) out.push('repeats are remembered for a shorter time');
  return out;
}
export const operationWarnings = (s: ToolSpec): string[] => (isOperation(s) && !s.operation
  ? [`'${s.name}' does not say what makes two operations the same (operation.identity). AIF compares every argument for ${DEFAULT_REMEMBER_DAYS} days: a changed note or amount hides a repeat`] : []);

/** Spelling that a person would read as the same. Wider on purpose: the worst result is that a person is asked. */
function plain(v: unknown): unknown {
  if (typeof v === 'string') return v.normalize('NFKC').replace(/[\p{DI}\p{Cf}]/gu, '').replace(/[\s\p{Cc}]+/gu, ' ').trim().toLowerCase();
  if (Array.isArray(v)) return v.map(plain);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
  return v;
}
export function operationKey(rule: string, args: Record<string, unknown>, argsHash: string): string {
  if (rule === LEGACY_RULE) return 'args:' + argsHash;
  return hashOf({ v: 1, id: plain(rule === ALL ? args : Object.fromEntries((JSON.parse(rule) as string[]).map((f) => [f, args[f] ?? null]))) });
}
/** Derived, not random: an older copy of the database that forgot a payment still gives the provider the same key for it. */
export const providerKeyFor = (r: Pick<OperationRecord, 'orgId' | 'tool' | 'opKey' | 'scopeId' | 'occurrence' | 'attempt'>): string =>
  sha256(['operation', '1', r.orgId, r.tool, r.opKey, r.scopeId, String(r.occurrence), String(r.attempt)].join('\u0000'));

export interface Earlier { code: 'REPEAT_OF_COMPLETED' | 'RETRY_CHANGED' | 'RETRY_UNPROTECTED'; executionId: string; at: number; agentId: string; amount?: number }
export interface Turn { open?: OperationRecord; occurrence: number; attempt: number; providerKey?: string; earlier: Earlier[] }
/** What the next one would be, given every record of the same operation (oldest first, without NOT_SENT). */
export function nextTurn(rows: readonly OperationRecord[], c: { detailsHash: string; now: number; rememberDays: number; keyLifetimeMs: number }): Turn {
  const open = rows.find((r) => r.state === 'UNKNOWN') ?? rows.find((r) => r.state === 'OPEN'); const since = c.now - c.rememberDays * DAY; const earlier: Earlier[] = [];
  const say = (code: Earlier['code'], r: OperationRecord) => { if (r.updatedAt > since) earlier.push({ code, executionId: r.executionId, at: r.updatedAt, agentId: r.agentId, amount: r.amount }); };
  let done: OperationRecord | undefined, occurrence = 1;
  for (const r of rows) if (r.state === 'DONE') { if (!done || r.updatedAt >= done.updatedAt) done = r; occurrence = Math.max(occurrence, r.occurrence + 1); }
  if (done) say('REPEAT_OF_COMPLETED', done);
  let last: OperationRecord | undefined; for (const r of rows) if (r.occurrence === occurrence && (r.state === 'REFUSED' || r.state === 'NOT_DONE')) last = r;
  if (!last) return { open, occurrence, attempt: 1, earlier };
  // the old key goes with the old details only; after a certain refusal some providers would repeat their refusal for it
  const again = last.state === 'NOT_DONE' && last.detailsHash === c.detailsHash;
  rows.forEach((u, i) => {      // a person said "not done", and no certain answer of the provider under the same key has confirmed it since
    if (u.state !== 'NOT_DONE' || u.occurrence !== occurrence || (u.providerKey && rows.some((r, j) => j > i && r.state === 'REFUSED' && r.providerKey === u.providerKey))) return;
    if (!again || u.providerKey !== last.providerKey) return say('RETRY_CHANGED', u);
    const first = Math.min(...rows.filter((r) => r.providerKey === u.providerKey).map((r) => r.openedAt));
    if (!u.providerKey || c.now - first >= c.keyLifetimeMs - MARGIN) say('RETRY_UNPROTECTED', u);
  });
  return again ? { open, occurrence, attempt: last.attempt, providerKey: last.providerKey, earlier } : { open, occurrence, attempt: last.attempt + 1, earlier };
}
/** Bound into an approval: it is good for exactly the situation the approver was shown. */
export const afterOf = (e: readonly Earlier[] | undefined): string | undefined => (e?.length ? e.map((x) => `${x.code}:${x.executionId}`).join(',') : undefined);
const SAY: Record<Earlier['code'], string> = {
  REPEAT_OF_COMPLETED: 'This operation was already carried out',
  RETRY_CHANGED: 'An earlier try of this operation, with other details, got no answer and was settled by a person as not done',
  RETRY_UNPROTECTED: 'An earlier try of this operation got no answer and was settled by a person as not done, and the provider is not known to recognize a second try',
};
/** For the agent: no word about whose it was. */
export const sayEarlier = (e: Earlier): string => `${SAY[e.code]} (${new Date(e.at).toISOString()}). ${e.code === 'REPEAT_OF_COMPLETED' ? 'Doing it once more' : 'Trying again'} needs a person who means it`;
/** For the approver. */
export const describeEarlier = (e: Earlier): string => `EARLIER ONE: execution ${e.executionId} by agent ${e.agentId}, ${new Date(e.at).toISOString()}${e.amount !== undefined ? `, amount ${e.amount}` : ''}. ${e.code === 'REPEAT_OF_COMPLETED' ? 'If you approve, it happens AGAIN' : 'If the first try did happen after all, approving makes it happen twice'}`;
