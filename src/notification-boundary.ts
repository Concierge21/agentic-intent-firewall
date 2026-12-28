/**
 * NTF-1: the one place where a notice for the outside is made. A notice says THAT somebody is needed, never what about.
 *
 * Nothing is cleaned here: cleaning has to recognize what is sensitive. A notice is built anew, and each of its fields can hold
 * only values from a closed set: a constant, a word from a fixed list, a number AIF drew itself, or a time. No field can hold a
 * text, so no argument, reason, name, amount or earlier payment has a place to stand. There is no setting that allows more.
 *
 * Two layers, each enough alone: `release...` builds and checks the notice; `checkWire` checks the finished bytes again directly
 * before they are sent. A channel gets the finished notice and nothing else, so it cannot write out the event: it never sees it.
 * src/notification-delivery.ts, which puts the bytes on the wire, checks them once more itself (`checkOutgoing`), whoever calls it.
 * Whatever is not clear stays here (`NotificationRefused`), and nothing about the approval changes by that.
 *
 * A notice is no permission. It carries nothing that signs in, approves or pays.
 */
import { createHmac, randomBytes } from 'node:crypto';
import type { Approval } from './approvals.ts';
import { guardFor, outside, runGuarded } from './netguard.ts';
import type { NetworkDeclaration } from './netguard.ts';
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
/** A notice that was accepted earlier and not finished (the program stopped). Only the bytes that were checked then come back, and they are checked again; nothing is made anew from the approval. */
export function reopenNotice(orgId: string, id: string, body: string): ReleasedNotice {
  if (typeof orgId !== 'string' || !orgId) refuse('WRONG_ORGANIZATION'); checkWire(body); if (JSON.parse(body).id !== id) refuse('SCHEMA');
  const out: ReleasedNotice = Object.freeze({ id, body }); released.set(out, orgId); return out;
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
/** NOT_SENT: no connection stood, so nothing can have arrived. DESTINATION: the address is not one a notice may go to. */
export const RESULT_CODES = ['DELIVERED', 'HTTP_STATUS', 'REDIRECT', 'TIMEOUT', 'NETWORK', 'NOT_SENT', 'DESTINATION', 'REFUSED', 'CHANNEL_ERROR'] as const;
export interface NotifyResult { delivered: boolean; code: (typeof RESULT_CODES)[number]; httpStatus?: number; attempts?: number; /** an earlier attempt may have arrived, whatever the last one says */ unsure?: boolean }
/**
 * PENDING    accepted for delivery: written down, and nothing was sent yet.
 * DELIVERING an attempt is under way, or was when the program stopped.
 * DELIVERED  the receiver said yes (HTTP 2xx). It does not mean that a person has read it.
 * FAILED     it did not arrive, for certain, and is not tried again.
 * UNKNOWN    it was tried, nobody knows whether it arrived, and it is not tried again.
 */
export type NoticeState = 'PENDING' | 'DELIVERING' | 'DELIVERED' | 'FAILED' | 'UNKNOWN';
export type SettledState = 'DELIVERED' | 'FAILED' | 'UNKNOWN';
/** What an answer of a channel means. Only what rules out an arrival is a failure; a broken receiver (5xx) may have the notice already. */
export function meaning(r: { delivered: boolean; code: string; httpStatus?: number; unsure?: boolean }): SettledState {
  if (r.delivered) return 'DELIVERED'; if (r.unsure) return 'UNKNOWN';
  return ['REDIRECT', 'NOT_SENT', 'DESTINATION', 'REFUSED'].includes(r.code) || (r.code === 'HTTP_STATUS' && r.httpStatus !== undefined && r.httpStatus < 500) ? 'FAILED' : 'UNKNOWN';
}
/** A way out of AIF. It belongs to ONE organization and gets only finished notices of that organization. */
export interface Notifier {
  name: string; mode: 'live' | 'unconfigured'; orgId?: string;
  /** Where it goes, in a form that changes when the receiver changes. AIF keeps only a keyed hash. Without it a notice that was interrupted is not sent again: nobody could tell that it still goes to the same place. */
  destination?: string;
  /** What it connects to. Said: everything else is refused while it runs. Not said: it is not watched (foreign code, see ARCH-1). */
  network?: NetworkDeclaration;
  notify(n: ReleasedNotice): Promise<NotifyResult>;
}
/** Honest default: never pretends a notification was sent. Slack/Teams/email adapters are NOT implemented yet. */
export class UnconfiguredNotifier implements Notifier {
  name = 'none'; mode = 'unconfigured' as const;
  async notify(): Promise<NotifyResult> { return { delivered: false, code: 'CHANNEL_ERROR' }; }
}
/** `state` NONE: there was nothing to deliver (refused, or no channel). */
export interface NoticeOutcome { notifier: string; notifierMode: string; delivered: boolean; state: NoticeState | 'NONE'; detail: string; notice: { decision: 'RELEASED' | 'REFUSED' | 'NO_CHANNEL'; schema: number; id?: string; code?: RefusalCode } }
const whole = (v: unknown, min: number, max: number): v is number => Number.isInteger(v) && (v as number) >= min && (v as number) <= max;
/** The answer of a channel, in AIF's own words: a channel is foreign code, and an error text may repeat an address, a key or the notice. Each field is read once: a second look could show something else. */
export interface Said { delivered: boolean; state: SettledState; code: string; detail: string }
export function said(r: unknown): Said {
  let delivered = false, code: string = 'CHANNEL_ERROR', status: number | undefined, tries = '', unsure = false;
  try {
    const { delivered: d, code: c, httpStatus: h, attempts: t, unsure: u } = (r && typeof r === 'object' ? r : {}) as Partial<NotifyResult>;
    if (d === true && c === 'DELIVERED') { delivered = true; code = 'DELIVERED'; } else code = RESULT_CODES.find((x) => x === c && x !== 'DELIVERED') ?? 'CHANNEL_ERROR';
    if (whole(h, 100, 599)) status = h; if (whole(t, 1, 100)) tries = ` after ${t} attempt(s)`; unsure = u !== undefined && u !== false;
  } catch { delivered = false; code = 'CHANNEL_ERROR'; status = undefined; tries = ''; }
  const state = meaning({ delivered, code, httpStatus: status, unsure }); const http = status === undefined ? '' : ` (HTTP ${status})`;
  return { delivered, state, code, detail: `${state === 'DELIVERED' ? 'delivered' : state === 'FAILED' ? `NOT delivered: ${code}` : `delivery NOT confirmed: ${code}`}${http}${tries}` };
}
export interface Prepared { outcome: NoticeOutcome; /** only when the notice may leave */ notice?: ReleasedNotice }
/** How many notices of one organization may be on their way at the same time. The next ones wait, written down, and hold up nobody. */
export const MAX_ON_THE_WAY = 64;
/** All ways out of one AIF. Which channel belongs to which organization is settled once, at the start. */
export class NotificationBoundary {
  private channels = new Map<string, { name: string; mode: 'live'; to: Notifier; destination?: string; network?: NetworkDeclaration }>(); private busy = new Map<string, number>(); readonly waitMs: number;
  constructor(channels: Notifier | readonly Notifier[] | undefined, waitMs = 20_000) {
    this.waitMs = waitMs;
    for (const c of channels === undefined ? [] : Array.isArray(channels) ? channels : [channels as Notifier]) {
      if (c.mode === 'unconfigured') continue;
      if (typeof c.orgId !== 'string' || !c.orgId) throw new Error('a notifier has to name the organization it belongs to (orgId): otherwise it would receive the notices of every organization');
      if (this.channels.has(c.orgId)) throw new Error('two notifiers for the same organization'); this.channels.set(c.orgId, { name: String(c.name).slice(0, 60), mode: 'live', to: c, destination: typeof c.destination === 'string' && c.destination ? c.destination : undefined, network: c.network });
    }
  }
  status(orgId: string): { name: string; mode: string } { const c = this.channels.get(orgId); return c ? { name: c.name, mode: c.mode } : { name: 'none', mode: 'unconfigured' }; }
  /** The place an organization's notices go to, as a keyed hash; undefined when there is no channel or it does not say where it goes. */
  destination(orgId: string, key: Buffer | string): string | undefined { const c = this.channels.get(orgId); return c?.destination === undefined ? undefined : createHmac('sha256', key).update(JSON.stringify(['aif-notice-destination', orgId, c.name, c.destination])).digest('hex'); }
  /** One of the places for notices on their way; false when all are taken. Taken before anything is waited for, so that many at the same moment cannot all find one free. */
  take(orgId: string): boolean { const k = this.busy.get(orgId) ?? 0; if (k >= MAX_ON_THE_WAY) return false; this.busy.set(orgId, k + 1); return true; }
  give(orgId: string): void { const k = (this.busy.get(orgId) ?? 0) - 1; if (k > 0) this.busy.set(orgId, k); else this.busy.delete(orgId); }
  /** The internal event becomes a notice that may leave, or an outcome that says why not. Sends nothing, waits for nothing and never throws. */
  prepare(ev: ApprovalEvent, now: number): Prepared {
    let c: { name: string; mode: 'live' } | undefined; try { c = this.channels.get(ev.approval.orgId); } catch { /* unclear whose it is: no channel */ }
    const base = { notifier: c?.name ?? 'none', notifierMode: c?.mode ?? 'unconfigured', delivered: false };
    if (!c) return { outcome: { ...base, state: 'NONE', detail: 'no notification channel configured', notice: { decision: 'NO_CHANNEL', schema: NOTICE_VERSION } } };
    try { const n = releaseApproval(ev, now); return { notice: n, outcome: { ...base, state: 'PENDING', detail: 'accepted for delivery; nothing was sent yet', notice: { decision: 'RELEASED', schema: NOTICE_VERSION, id: n.id } } }; }
    catch (e) { return { outcome: { ...base, state: 'NONE', detail: 'NOT sent: refused by the notification boundary', notice: { decision: 'REFUSED', schema: NOTICE_VERSION, code: e instanceof NotificationRefused ? e.code : 'BOUNDARY_FAILED' } } }; }
  }
  /** Hands a released notice to the channel of its organization. Never throws and never waits for ever: what happens to a notice changes nothing about the approval. */
  async deliver(orgId: string, n: ReleasedNotice): Promise<Said> {
    const c = this.channels.get(orgId); try { openNotice(n, orgId); } catch { return said({ delivered: false, code: 'REFUSED' }); } if (!c) return said({ delivered: false, code: 'NOT_SENT' });
    const g = c.network && guardFor('channel', c.network), run = <T>(f: () => T): T => (g ? runGuarded(g, f) : outside(f));
    let timer: ReturnType<typeof setTimeout> | undefined; let r: unknown;
    try { r = await Promise.race([Promise.resolve().then(() => run(() => c.to.notify(n))), new Promise((ok) => { timer = setTimeout(ok, this.waitMs, { delivered: false, code: 'TIMEOUT' }); })]); } catch { r = undefined; }
    finally { clearTimeout(timer); }
    return said(r);
  }
  /** Both steps for a caller that keeps nothing. */
  async approvalRequested(ev: ApprovalEvent, now: number): Promise<NoticeOutcome> {
    const p = this.prepare(ev, now); if (!p.notice) return p.outcome;
    const { delivered, state, detail } = await this.deliver(ev.approval.orgId, p.notice); return { ...p.outcome, delivered, state, detail };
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
/** The last look at bytes that are about to leave: a complete notice, or a complete alert with a sentence of its kind. Answers with the delivery id of an alert. */
export function checkOutgoing(body: unknown): string | undefined {
  try { checkWire(body); return undefined; } catch { wire(body, ALERT_SCHEMA); const o = JSON.parse(body as string); if (!(HOST_ALERTS[o.type as keyof typeof HOST_ALERTS] as readonly unknown[]).includes(o.text)) refuse('SCHEMA'); return o.deliveryId; }
}
/** The bytes of an alert. What waited in the queue is checked again here: it may be older than this version, or changed. */
export function releaseHostAlert(i: { id: string; payload: unknown; createdAt: number }): string {
  try {
    const p = i.payload as HostAlert; if (!conforms(p, { type: listed(HOST_ALERTS), text: (v) => (HOST_ALERTS[p.type] as readonly unknown[]).includes(v) })) refuse('SCHEMA');
    const body = JSON.stringify({ v: NOTICE_VERSION, deliveryId: i.id, type: p.type, text: p.text, createdAt: new Date(i.createdAt).toISOString() }); wire(body, ALERT_SCHEMA); return body;
  } catch (e) { throw e instanceof NotificationRefused ? e : new NotificationRefused('BOUNDARY_FAILED'); }
}

/** R04: what the owner's journal keeps of an alert that did not go out. Only words of AIF, numbers and a time: whatever was in the alert may come from somebody else. */
export const ALERT_ENDS = ['UNCLASSIFIED_FIELD', 'NOT_PENDING', 'SCHEMA', 'TOO_LARGE', 'NOT_RELEASED', 'WRONG_ORGANIZATION', 'BOUNDARY_FAILED', ...RESULT_CODES, 'MALFORMED', 'NOT_RETRY_SAFE', 'TOO_OLD', 'TOO_MANY_ATTEMPTS', 'OTHER_RECEIVER', 'NOT_QUEUED'] as const;
export interface AlertRecord { category: string; /** alerts are about the whole installation and no organization in it */ scope: 'installation'; delivery: string; reason: string; attempts: number; outcome: 'NOT_SENT' | 'FAILED' | 'UNKNOWN'; at: string }
export function alertRecord(x: { id?: unknown; payload?: unknown; reason?: unknown; attempts?: unknown; unsure?: boolean; now: number }): AlertRecord {
  let type: unknown; try { type = (x.payload as { type?: unknown } | null | undefined)?.type; } catch { /* not readable */ }
  const attempts = whole(x.attempts, 0, 1000) ? x.attempts : 0;
  return { category: typeof type === 'string' && Object.hasOwn(HOST_ALERTS, type) ? type : 'unknown', scope: 'installation', delivery: typeof x.id === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(x.id) ? x.id : 'none',
    reason: ALERT_ENDS.find((c) => c === x.reason) ?? 'BOUNDARY_FAILED', attempts, outcome: x.unsure ? 'UNKNOWN' : attempts ? 'FAILED' : 'NOT_SENT', at: new Date(x.now).toISOString() };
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
