/**
 * Batch 7.4: the human approval workflow (detail -> explicit confirmation -> one bound decision -> the BACKEND's result).
 *
 * Safety rules implemented here:
 * - A decision is sent only from submit(), which requires an open confirmation with `reviewed` ticked. Nothing else
 *   (row clicks, keyboard, background polling) can reach it.
 * - submit() is single-flight: the in-flight flag is set synchronously before any await; repeated calls are ignored.
 * - Immediately before sending, the record is re-read; if it is no longer PENDING, has expired, or its binding hash
 *   differs from the one reviewed, nothing is sent ("not submitted").
 * - The request carries expectedBindingHash, so the backend refuses it if the id does not name the reviewed record.
 * - The result shown is the backend's: "recorded" ONLY for an HTTP 200 whose record confirms this user's decision.
 *   A definitive 4xx is "refused"; a timeout, network failure, 5xx or an unverifiable 200 is "unknown". After every
 *   attempt the record is re-read and shown as "the status the backend reports now", never relabelled as success.
 * - An approval also needs the user's password (AIF verifies it). It is kept only while the confirmation is open, is sent
 *   once, and is forgotten as soon as submit() starts; it is never rendered back into the page.
 * - Never retried automatically.
 */
import { ApiError, get, decide } from './api.ts';
import * as V from './validate.ts';

export type Decision = 'APPROVED' | 'REJECTED';
export type OutcomeKind = 'recorded' | 'refused' | 'not_submitted' | 'unknown' | 'session';
export interface Outcome { kind: OutcomeKind; title: string; detail: string; status?: number; code?: string; at: number }
export interface AuditRef { seq: number; ts: number; type: string; actor: string; correlationId: string; code?: string; decision?: string }
export interface FlowState {
  id: string | null;
  record?: V.ApprovalDetail; recordError?: string; recordAt?: number; loading: boolean;
  audit?: { items: AuditRef[]; total: number } | { unavailable: string } | { error: string };
  confirm?: { decision: Decision; reviewed: boolean; reason: string; reviewedHash: string; password: string; code: string };
  inFlight: boolean; outcome?: Outcome; outcomeDecision?: Decision;
}
export const state: FlowState = { id: null, loading: false, inFlight: false };
let onChange: () => void = () => {};
let onSessionEnded: (msg: string) => void = () => {};
let me: { userId: string; permissions: string[]; secondFactor: boolean } = { userId: '', permissions: [], secondFactor: false };
/** True when AIF will also ask this user for a code of their authenticator app. */
export const needsCode = () => me.secondFactor;
export const configure = (o: { onChange: () => void; onSessionEnded: (msg: string) => void }) => { onChange = o.onChange; onSessionEnded = o.onSessionEnded; };
export const setUser = (u: { userId: string; permissions: string[]; secondFactor?: boolean }) => { me = { userId: u.userId, permissions: [...u.permissions], secondFactor: u.secondFactor === true }; };
const emit = () => onChange();
/** True while the live screen must NOT be re-rendered by polling (an open confirmation or a request in flight). */
export const holding = () => !!state.confirm || state.inFlight;
export const isOpen = () => state.id !== null;

/** Why the current user may not decide this record (shown in the UI; the backend enforces the same rules regardless). */
export function blockedReason(r: V.ApprovalDetail | undefined, now = Date.now()): string | null {
  if (!r) return 'the approval record could not be loaded';
  if (!me.permissions.includes('approval:decide')) return 'your role does not have the approval:decide permission';
  if (r.effectiveStatus !== 'PENDING') return `this approval is ${r.effectiveStatus}; only PENDING approvals can be decided`;
  if (r.expiresAt <= now) return 'this approval has expired';
  if (r.requestedBy === me.userId) return 'separation of duties: you opened the agent session that requested this operation, so another administrator must decide it';
  return null;
}

/**
 * Classifies a decision attempt. Pure; exported for tests.
 * recorded: HTTP 200 and the returned record shows exactly this decision by this user. Everything else is NOT a success.
 */
export function classify(decision: Decision, userId: string, result: { data?: unknown; error?: unknown }, now: number): Outcome {
  if (result.error === undefined) {
    const d = result.data as Record<string, unknown> | undefined;
    if (d && typeof d === 'object' && d.status === decision && d.decidedBy === userId && typeof d.decidedAt === 'number')
      return { kind: 'recorded', title: `Recorded by the backend: ${decision}`, detail: `${decision} by ${userId} at ${new Date(d.decidedAt).toISOString()} (HTTP 200)`, status: 200, at: now };
    return { kind: 'unknown', title: 'OUTCOME UNKNOWN', detail: 'the backend answered, but its response does not confirm this decision. The decision may or may not have been applied; the status the backend reports now is shown below. Do not resubmit until you have checked it.', status: 200, at: now };
  }
  const e = result.error;
  if (e instanceof ApiError) {
    if (e.kind === 'unauthorized') return { kind: 'session', title: 'Session ended', detail: 'your session expired or was revoked; nothing was decided by this request', status: e.status, code: e.code, at: now };
    const definite = e.status !== undefined && e.status >= 400 && e.status < 500;
    if (definite) {
      const why: Record<string, string> = { SEPARATION_OF_DUTIES: 'separation of duties: the requester cannot decide their own request', FORBIDDEN: 'your role may not decide approvals',
        NOT_FOUND: 'no such approval in your organization', APPROVAL_MISMATCH: 'the approval does not match the record you reviewed', INVALID_STATE: 'the approval can no longer be decided',
        CROSS_ORIGIN_REFUSED: 'the request did not come from this dashboard', INVALID_DECISION_BODY: 'the request was malformed', THROTTLED: 'too many requests',
        STEP_UP_REQUIRED: 'your password (and your code, if you use a second factor) is needed to approve', STEP_UP_FAILED: 'your password or code was not accepted', SECOND_FACTOR_NOT_SET_UP: 'this AIF asks for a second factor: set yours up in the account menu' };
      return { kind: 'refused', title: 'NOT decided: the backend refused this decision', detail: `${(e.code && why[e.code]) || 'refused'}: ${e.message}`, status: e.status, code: e.code, at: now };
    }
    return { kind: 'unknown', title: 'OUTCOME UNKNOWN', detail: `${e.kind === 'timeout' ? 'no answer in time' : e.kind === 'network' ? 'the dashboard server or backend could not be reached' : `the backend reported a failure (${e.status ?? e.kind}${e.code ? ' ' + e.code : ''})`}. The decision may or may not have been applied; the status the backend reports now is shown below. Do not resubmit until you have checked it.`, status: e.status, code: e.code, at: now };
  }
  return { kind: 'unknown', title: 'OUTCOME UNKNOWN', detail: 'unexpected client error; the status the backend reports now is shown below', at: now };
}

async function readRecord(id: string): Promise<V.ApprovalDetail> { return V.approvalDetail(await get(`/v1/approvals/${encodeURIComponent(id)}`), Date.now()); }
async function loadAudit(id: string) {
  if (!me.permissions.includes('audit:read')) { state.audit = { unavailable: 'requires the audit:read permission' }; return; }
  try {
    const raw = await get(`/v1/monitor/audit?approvalId=${encodeURIComponent(id)}&limit=50`); const p = V.auditList(raw);
    // the decider / refusal code / decision of approval.* entries, read as bounded strings from the same response
    const extra = new Map<number, Record<string, unknown>>();
    for (const x of ((raw as { items?: unknown[] }).items ?? [])) if (x && typeof x === 'object' && typeof (x as { seq?: unknown }).seq === 'number') extra.set((x as { seq: number }).seq, ((x as { data?: unknown }).data ?? {}) as Record<string, unknown>);
    const s = (v: unknown, n: number) => (typeof v === 'string' ? v.slice(0, n) : undefined);
    state.audit = { total: p.total, items: p.items.map((e) => { const d = extra.get(e.seq) ?? {};
      return { seq: e.seq, ts: e.ts, type: e.type, actor: s(d.by, 64) ?? e.actor, correlationId: e.correlationId, code: s(d.code, 40), decision: s(d.decision, 20) ?? e.decision }; }) };
  } catch (err) { state.audit = err instanceof ApiError && err.kind === 'not_found' ? { unavailable: 'this AIF backend has no audit filter by approval' } : { error: err instanceof Error ? err.message : 'failed' }; }
}
async function refreshRecord() {
  const id = state.id; if (!id) return;
  try { const r = await readRecord(id); if (state.id === id) { state.record = r; state.recordError = undefined; state.recordAt = Date.now(); } }
  catch (err) {
    if (err instanceof ApiError && err.kind === 'unauthorized') { endSession(); return; }
    if (state.id === id) { state.record = undefined; state.recordError = err instanceof Error ? err.message : 'failed'; state.recordAt = Date.now(); }
  }
  if (state.id === id) await loadAudit(id);
}
function endSession() { reset(); onSessionEnded('Your session ended (expired, revoked or signed out elsewhere). Sign in again.'); }

export async function open(id: string) {
  if (state.inFlight) return;
  Object.assign(state, { id, record: undefined, recordError: undefined, audit: undefined, confirm: undefined, outcome: undefined, outcomeDecision: undefined, loading: true });
  emit(); await refreshRecord(); state.loading = false; emit();
}
export function close() { if (state.inFlight) return; reset(); emit(); }
export function reset() { Object.assign(state, { id: null, record: undefined, recordError: undefined, audit: undefined, confirm: undefined, outcome: undefined, outcomeDecision: undefined, loading: false, inFlight: false }); }
/** Background refresh of an open detail (never while confirming or in flight). */
export async function poll() { if (state.id && !holding() && !state.loading) { await refreshRecord(); if (!holding()) emit(); } }

export function startConfirm(decision: Decision) {
  if (state.inFlight || !state.record || blockedReason(state.record) !== null) return;
  state.confirm = { decision, reviewed: false, reason: '', password: '', code: '', reviewedHash: state.record.bindingHash }; state.outcome = undefined; emit();
}
export function cancelConfirm() { if (state.inFlight) return; state.confirm = undefined; emit(); }
export function setReviewed(v: boolean) { if (state.confirm && !state.inFlight) state.confirm.reviewed = v; }
export function setReason(v: string) { if (state.confirm && !state.inFlight) state.confirm.reason = v.slice(0, 1000); }
export function setPassword(v: string) { if (state.confirm && !state.inFlight) state.confirm.password = v.slice(0, 1024); }
export function setCode(v: string) { if (state.confirm && !state.inFlight) state.confirm.code = v.slice(0, 40); }
/** Everything the confirmation needs before it can be sent. */
export const ready = () => !!state.confirm && state.confirm.reviewed && (state.confirm.decision !== 'APPROVED' || (state.confirm.password !== '' && (!me.secondFactor || state.confirm.code.trim().length >= 6)));

/** The ONLY path that sends a decision. Single-flight; requires an open, ticked confirmation. */
export async function submit(): Promise<void> {
  const c = state.confirm; const id = state.id;
  if (state.inFlight || !c || !ready() || !id) return;
  const password = c.decision === 'APPROVED' ? c.password : undefined, code = c.decision === 'APPROVED' && c.code.trim() ? c.code.trim() : undefined; c.password = ''; c.code = '';
  state.inFlight = true; emit();                                                     // set before any await: a second click is ignored
  let outcome: Outcome;
  try {
    // 1. stale check: re-read the record and refuse locally if it changed since it was reviewed
    let cur: V.ApprovalDetail | undefined;
    try { cur = await readRecord(id); } catch (err) {
      if (err instanceof ApiError && err.kind === 'unauthorized') { state.inFlight = false; endSession(); return; }
      outcome = { kind: 'not_submitted', title: 'NOT submitted', detail: `the approval could not be re-checked before sending (${err instanceof Error ? err.message : 'error'}); nothing was sent`, at: Date.now() };
    }
    if (cur && !outcome!) {
      const why = cur.bindingHash !== c.reviewedHash ? 'the approval record changed since you reviewed it'
        : cur.effectiveStatus !== 'PENDING' ? `the approval is now ${cur.effectiveStatus}${cur.decidedBy ? ` (decided by ${cur.decidedBy})` : ''}`
        : cur.expiresAt <= Date.now() ? 'the approval has expired' : null;
      if (why) outcome = { kind: 'not_submitted', title: 'NOT submitted', detail: `${why}; nothing was sent`, at: Date.now() };
    }
    // 2. one bound request
    if (!outcome!) {
      let res: { data?: unknown; error?: unknown };
      try { res = { data: await decide(id, c.decision, c.reviewedHash, c.reason.trim(), password, code) }; } catch (error) { res = { error }; }
      outcome = classify(c.decision, me.userId, res, Date.now());
      if (outcome.kind === 'session') { state.inFlight = false; endSession(); return; }
    }
  } catch (err) {
    outcome = { kind: 'unknown', title: 'OUTCOME UNKNOWN', detail: `unexpected client error (${err instanceof Error ? err.message : 'error'}); the status the backend reports now is shown below`, at: Date.now() };
  }
  state.outcome = outcome!; state.outcomeDecision = c.decision; state.confirm = undefined;
  // 3. always re-read what the backend reports now
  await refreshRecord();
  state.inFlight = false; emit();
}
