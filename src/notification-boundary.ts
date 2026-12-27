/**
 * NTF-1: the one place where a notice for the outside is made. A notice says THAT somebody is needed, never what about.
 *
 * Nothing is cleaned here: cleaning has to recognize what is sensitive. A notice is built anew, and each of its fields can hold
 * only values from a closed set: a constant, a word from a fixed list, a number AIF drew itself, or a time. No field can hold a
 * text, so no argument, reason, name, amount or earlier payment has a place to stand. There is no setting that allows more.
 *
 * Two layers, each enough alone: `release...` builds and checks the notice; `checkWire` checks the finished bytes again directly
 * before they are sent. A channel gets the finished notice and nothing else, so it cannot write out the event: it never sees it.
 * Whatever is not clear stays here (`NotificationRefused`), and nothing about the approval changes by that.
 *
 * A notice is no permission. It carries nothing that signs in, approves or pays.
 */
import { randomBytes } from 'node:crypto';
import type { Approval } from './approvals.ts';
import type { Risk, ToolKind } from './types.ts';

export const NOTICE_VERSION = 1, MAX_NOTICE_BYTES = 1024;
/** Said to the audit, and never with the value or the name of a field: both may come from an attacker. */
export type RefusalCode = 'UNCLASSIFIED_FIELD' | 'NOT_PENDING' | 'SCHEMA' | 'TOO_LARGE' | 'NOT_RELEASED' | 'WRONG_ORGANIZATION' | 'BOUNDARY_FAILED';
export class NotificationRefused extends Error {
  readonly code: RefusalCode;
  constructor(code: RefusalCode) { super(`notice refused: ${code}`); this.name = 'NotificationRefused'; this.code = code; }
}
const refuse = (code: RefusalCode): never => { throw new NotificationRefused(code); };

/* ---------------------------------------------------------------- what an approval holds */
/** public: may be the source of a field of the notice. internal: decides, but is not sent. sensitive: never leaves AIF. A new field has to be put here first (the compiler asks for it); until then no notice is sent. */
type Class = 'public' | 'internal' | 'sensitive';
export const APPROVAL_FIELDS: Readonly<Record<keyof Approval, Class>> = Object.freeze({
  id: 'public', expiresAt: 'public', status: 'public', orgId: 'internal', createdAt: 'internal', policyVersion: 'internal', summary: 'internal',
  agentId: 'sensitive', sessionId: 'sensitive', requestedBy: 'sensitive', tool: 'sensitive', args: 'sensitive', dedupeKey: 'sensitive', bindingHash: 'sensitive', decidedBy: 'sensitive', decidedAt: 'sensitive', reason: 'sensitive', sig: 'sensitive',
});
export const SUMMARY_FIELDS: Readonly<Record<keyof Approval['summary'], Class>> = Object.freeze({ risk: 'public', reasons: 'sensitive', impact: 'sensitive', earlier: 'sensitive', after: 'sensitive' });
function classified(o: unknown, table: Readonly<Record<string, Class>>): void {
  if (!o || typeof o !== 'object' || Array.isArray(o)) refuse('SCHEMA');
  for (const k of Reflect.ownKeys(o as object)) if (typeof k !== 'string' || !Object.hasOwn(table, k)) refuse('UNCLASSIFIED_FIELD');
}

/* ---------------------------------------------------------------- the notice, version 1 */
const KINDS: Readonly<Record<ToolKind, true>> = Object.freeze({ read: true, write: true, financial: true, destructive: true, export: true, disclose: true, network: true });
const RISKS: Readonly<Record<Risk, true>> = Object.freeze({ LOW: true, MEDIUM: true, HIGH: true, CRITICAL: true });
export const WHERE = 'Sign in to AIF and open Approvals. This notice approves nothing';
export interface ApprovalNotice {
  v: 1; /** the same on every attempt: a receiver can drop repeats */ id: string; event: 'approval.requested'; /** where to look in AIF */ workflow: string; status: 'PENDING'; approvalRequired: true;
  at: number; expiresAt: number; category: ToolKind; risk: Risk; details: typeof WHERE;
}
type Check = (v: unknown) => boolean;
const is = (x: unknown): Check => (v) => v === x, form = (r: RegExp): Check => (v) => typeof v === 'string' && r.test(v), listed = (t: object): Check => (v) => typeof v === 'string' && Object.hasOwn(t, v);
/** A time of this century, in milliseconds. Another number is no time. */
const time: Check = (v) => Number.isSafeInteger(v) && (v as number) >= 1_500_000_000_000 && (v as number) < 4_102_444_800_000;
export const NOTICE_SCHEMA: Readonly<Record<keyof ApprovalNotice, Check>> = Object.freeze({
  v: is(NOTICE_VERSION), id: form(/^ntf_[0-9a-f]{32}$/), event: is('approval.requested'), workflow: form(/^apr_[0-9a-f]{16}$/), status: is('PENDING'), approvalRequired: is(true),
  at: time, expiresAt: time, category: listed(KINDS), risk: listed(RISKS), details: is(WHERE),
});
function conforms(o: unknown, schema: Readonly<Record<string, Check>>): boolean {
  if (!o || typeof o !== 'object' || Object.getPrototypeOf(o) !== Object.prototype) return false;
  const keys = Reflect.ownKeys(o), wanted = Object.keys(schema); return keys.length === wanted.length && wanted.every((k) => Object.hasOwn(o, k) && schema[k]((o as Record<string, unknown>)[k]));
}
/** Second layer, on the finished bytes: exactly the fields of the schema, and written exactly as AIF writes it (no field twice, nothing around it). */
function wire(body: unknown, schema: Readonly<Record<string, Check>>): void {
  if (typeof body !== 'string') return refuse('SCHEMA'); if (Buffer.byteLength(body) > MAX_NOTICE_BYTES) refuse('TOO_LARGE');
  let o: unknown; try { o = JSON.parse(body); } catch { refuse('SCHEMA'); }
  if (!conforms(o, schema) || JSON.stringify(o) !== body) refuse('SCHEMA');
}
export const checkWire = (body: unknown): void => wire(body, NOTICE_SCHEMA);

/** What a channel gets. `body` is what may be sent, as it is. */
export interface ReleasedNotice { readonly id: string; readonly body: string }
const released = new WeakMap<object, string>();       // which organization it was made for; nobody outside this file can add one
/** Channels call this directly before sending. A copy, a changed one or one of another organization is refused. */
export function openNotice(n: ReleasedNotice, orgId: string): string {
  const org = n && typeof n === 'object' ? released.get(n) : undefined; if (org === undefined) refuse('NOT_RELEASED'); if (org !== orgId) refuse('WRONG_ORGANIZATION');
  const body = n.body; checkWire(body); return body;
}
/** What the gateway knows. Without a kind (the tool is not described) nothing is sent, and the audit says so. */
export interface ApprovalEvent { approval: Approval; kind: ToolKind | undefined }
/** The internal event becomes a notice, or nothing. Every field is named here one by one; nothing is copied over. */
export function releaseApproval(ev: ApprovalEvent, now: number): ReleasedNotice {
  try {
    const a = ev.approval; classified(a, APPROVAL_FIELDS); classified(a.summary, SUMMARY_FIELDS); if (a.status !== 'PENDING') refuse('NOT_PENDING'); if (typeof a.orgId !== 'string' || !a.orgId) refuse('WRONG_ORGANIZATION');
    const notice: ApprovalNotice = { v: NOTICE_VERSION, id: 'ntf_' + randomBytes(16).toString('hex'), event: 'approval.requested', workflow: a.id, status: 'PENDING', approvalRequired: true, at: now, expiresAt: a.expiresAt, category: ev.kind as ToolKind, risk: a.summary.risk as Risk, details: WHERE };
    if (!conforms(notice, NOTICE_SCHEMA)) refuse('SCHEMA');
    const out: ReleasedNotice = Object.freeze({ id: notice.id, body: JSON.stringify(notice) }); checkWire(out.body); released.set(out, a.orgId); return out;
  } catch (e) { throw e instanceof NotificationRefused ? e : new NotificationRefused('BOUNDARY_FAILED'); }      // the first message may contain the value it failed on
}

/* ---------------------------------------------------------------- channels */
export const RESULT_CODES = ['DELIVERED', 'HTTP_STATUS', 'TIMEOUT', 'NETWORK', 'REFUSED', 'CHANNEL_ERROR'] as const;
export interface NotifyResult { delivered: boolean; code: (typeof RESULT_CODES)[number]; httpStatus?: number; attempts?: number }
/** A way out of AIF. It belongs to ONE organization and gets only finished notices of that organization. */
export interface Notifier { name: string; mode: 'live' | 'unconfigured'; orgId?: string; notify(n: ReleasedNotice): Promise<NotifyResult> }
/** Honest default: never pretends a notification was sent. Slack/Teams/email adapters are NOT implemented yet. */
export class UnconfiguredNotifier implements Notifier {
  name = 'none'; mode = 'unconfigured' as const;
  async notify(): Promise<NotifyResult> { return { delivered: false, code: 'CHANNEL_ERROR' }; }
}
export interface NoticeOutcome { notifier: string; notifierMode: string; delivered: boolean; detail: string; notice: { decision: 'RELEASED' | 'REFUSED' | 'NO_CHANNEL'; schema: number; id?: string; code?: RefusalCode } }
const whole = (v: unknown, min: number, max: number): v is number => Number.isInteger(v) && (v as number) >= min && (v as number) <= max;
/** The answer of a channel, in AIF's own words: a channel is foreign code, and an error text may repeat an address, a key or the notice. Each field is read once: a second look could show something else. */
function said(r: unknown): { delivered: boolean; detail: string } {
  let delivered = false, code: string = 'CHANNEL_ERROR', status = '', tries = '';
  try {
    const { delivered: d, code: c, httpStatus: h, attempts: t } = (r && typeof r === 'object' ? r : {}) as Partial<NotifyResult>;
    if (d === true && c === 'DELIVERED') delivered = true; else code = RESULT_CODES.find((x) => x === c && x !== 'DELIVERED') ?? 'CHANNEL_ERROR';
    if (whole(h, 100, 599)) status = ` (HTTP ${h})`; if (whole(t, 1, 100)) tries = ` after ${t} attempt(s)`;
  } catch { return { delivered: false, detail: 'NOT delivered: CHANNEL_ERROR' }; }
  return { delivered, detail: `${delivered ? 'delivered' : `NOT delivered: ${code}`}${status}${tries}` };
}
/** All ways out of one AIF. Which channel belongs to which organization is settled once, at the start. */
export class NotificationBoundary {
  private channels = new Map<string, { name: string; mode: 'live'; to: Notifier }>(); private waitMs: number;
  constructor(channels: Notifier | readonly Notifier[] | undefined, waitMs = 20_000) {
    this.waitMs = waitMs;
    for (const c of channels === undefined ? [] : Array.isArray(channels) ? channels : [channels as Notifier]) {
      if (c.mode === 'unconfigured') continue;
      if (typeof c.orgId !== 'string' || !c.orgId) throw new Error('a notifier has to name the organization it belongs to (orgId): otherwise it would receive the notices of every organization');
      if (this.channels.has(c.orgId)) throw new Error('two notifiers for the same organization'); this.channels.set(c.orgId, { name: String(c.name).slice(0, 60), mode: 'live', to: c });
    }
  }
  status(orgId: string): { name: string; mode: string } { const c = this.channels.get(orgId); return c ? { name: c.name, mode: c.mode } : { name: 'none', mode: 'unconfigured' }; }
  /** Never throws and never waits for ever: what happens to a notice changes nothing about the approval. */
  async approvalRequested(ev: ApprovalEvent, now: number): Promise<NoticeOutcome> {
    let c: { name: string; mode: 'live'; to: Notifier } | undefined; try { c = this.channels.get(ev.approval.orgId); } catch { /* unclear whose it is: no channel */ }
    const base = { notifier: c?.name ?? 'none', notifierMode: c?.mode ?? 'unconfigured' };
    if (!c) return { ...base, delivered: false, detail: 'no notification channel configured', notice: { decision: 'NO_CHANNEL', schema: NOTICE_VERSION } };
    let n: ReleasedNotice; try { n = releaseApproval(ev, now); } catch (e) { return { ...base, delivered: false, detail: 'NOT sent: refused by the notification boundary', notice: { decision: 'REFUSED', schema: NOTICE_VERSION, code: e instanceof NotificationRefused ? e.code : 'BOUNDARY_FAILED' } }; }
    let timer: ReturnType<typeof setTimeout> | undefined; let r: unknown;
    try { r = await Promise.race([Promise.resolve().then(() => c.to.notify(n)), new Promise((ok) => { timer = setTimeout(ok, this.waitMs, { delivered: false, code: 'TIMEOUT' }); })]); } catch { r = undefined; } finally { clearTimeout(timer); }
    return { ...base, ...said(r), notice: { decision: 'RELEASED', schema: NOTICE_VERSION, id: n.id } };
  }
}

/* ---------------------------------------------------------------- alerts of the Host Manager to the owner's own webhook */
/** Every alert there is, with every text it may have. Names, counts and causes stand on the owner's page, not here. */
export const HOST_ALERTS = Object.freeze({
  'aif.host.unclean_restart': ['AIF restarted after an unexpected stop'],
  'aif.service.failed': ['AIF engine could not be kept running', 'Dashboard could not be kept running'],
  'aif.backup.failed': ['The automatic backup failed'],
  'aif.agents.failed': ['The internal agents could not start', 'The cycle of the internal agents failed'],
  'aif.agents.attention': ['The internal agents need you'],
  'aif.isolation.weakened': ['Agents may act without isolation'],
  'aif.remote.failed': ['Remote access stopped working'],
  'aif.remote.on': ['Remote access was turned on (private)', 'Remote access was turned on (public)'],
  'aif.remote.off': ['Remote access was turned off'],
} as const);
export type HostAlert = { [K in keyof typeof HOST_ALERTS]: { type: K; text: (typeof HOST_ALERTS)[K][number] } }[keyof typeof HOST_ALERTS];
const instant: Check = (v) => { if (typeof v !== 'string') return false; const t = Date.parse(v); return time(t) && new Date(t).toISOString() === v; };
const ALERT_SCHEMA: Readonly<Record<string, Check>> = Object.freeze({ v: is(NOTICE_VERSION), deliveryId: form(/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/), type: listed(HOST_ALERTS), text: (v) => typeof v === 'string', createdAt: instant });
/** The bytes of an alert. What waited in the queue is checked again here: it may be older than this version, or changed. */
export function releaseHostAlert(i: { id: string; payload: unknown; createdAt: number }): string {
  try {
    const p = i.payload as HostAlert; if (!conforms(p, { type: listed(HOST_ALERTS), text: (v) => (HOST_ALERTS[p.type] as readonly unknown[]).includes(v) })) refuse('SCHEMA');
    const body = JSON.stringify({ v: NOTICE_VERSION, deliveryId: i.id, type: p.type, text: p.text, createdAt: new Date(i.createdAt).toISOString() }); wire(body, ALERT_SCHEMA); return body;
  } catch (e) { throw e instanceof NotificationRefused ? e : new NotificationRefused('BOUNDARY_FAILED'); }
}

/* ---------------------------------------------------------------- notices of AIF's internal agents */
/** The codes AIF's own agents use. The agent chooses the code, so any other word could be a message of its own: it stays in the journal. */
export const OPS_CODES = ['HEALTH_CHECK_FAILED', 'RECOVERY_NOT_READY', 'SECURITY_INCIDENT'] as const;
const OPS_FROM = ['maintenance', 'backup', 'defense'], OPS_SEVERITY = ['medium', 'high', 'critical'];
export interface OpsNotice { readonly from: string; readonly code: string; readonly severity: string }
export function releaseOpsNotice(from: unknown, code: unknown, severity: unknown): OpsNotice {
  if (!(OPS_CODES as readonly unknown[]).includes(code) || !OPS_FROM.includes(from as string) || !OPS_SEVERITY.includes(severity as string)) refuse('SCHEMA');
  return Object.freeze({ from: from as string, code: code as string, severity: severity as string });
}
