/**
 * One intention, one effect (docs/platform/IDEMPOTENCY.md).
 *
 * A request id says "this is the same REQUEST". An operation says "this is the same BUSINESS EVENT", whoever asks, with whatever tool and id.
 * For a payment the owner states an IDENTITY CONTRACT: who is paid, under which reference, which amount and currency. Rules:
 *   0. a payment tool without a valid contract, or a payment without its identity, is never executed.
 *   1. while one is authorized, running or UNKNOWN, nobody in the organization may start the same one, or one that could be the same.
 *      No approval overrides that; only settling it does, with evidence.
 *   2. a finished one is never forgotten. The same one again, or one that could be the same, runs only when a person who was shown the earlier one approves it.
 *   3. the key given to the provider follows the operation: after a lost answer that was settled as "not done" it stays the same, so that a provider
 *      that did carry it out recognizes it. When the provider may have forgotten the key, "not done" has to be established again.
 * Everything here is pure. The ledger stores the records and moves them together with the execution, in one transaction.
 *
 * AIF does not promise exactly-once. A provider without keys, or after its keys have expired, can still be made to act twice by a wrong decision.
 */
import { canonical, hashOf, sha256 } from './crypto.ts';
import { normalizeText } from './normalize.ts';
import type { ExecState, ToolSpec } from './types.ts';
import { AifError } from './types.ts';

/** OPEN: authorized or running. NOT_SENT: never left AIF. REFUSED: the provider certainly did nothing. NOT_DONE: a PERSON said so after a lost answer. */
export type OperationState = 'OPEN' | 'UNKNOWN' | 'DONE' | 'REFUSED' | 'NOT_DONE' | 'NOT_SENT';
/** What somebody looked at before saying what happened. */
export const EVIDENCE_SOURCES = ['provider-dashboard', 'provider-api', 'provider-support', 'bank-statement', 'other-record'] as const;
export interface Evidence { source: typeof EVIDENCE_SOURCES[number]; /** number of the entry, ticket or statement that was looked at */ reference: string; checkedAt: number }
export interface Reconciliation extends Evidence { outcome: 'DONE' | 'NOT_DONE'; note: string; by: string; at: number }
export interface OperationRecord {
  executionId: string; orgId: string; tool: string; opKey: string; occurrence: number; attempt: number;
  /** absent only in records taken over from an older version that never sent a key, or written down by a person */ providerKey?: string;
  detailsHash: string; amount?: number; currency?: string; /** what it was called with (long texts left out); absent when an older version did not keep it */ args?: Record<string, unknown>;
  agentId: string; sessionId: string; workspace?: string; requestId?: string; approvalId?: string; contractVersion?: number;
  /** aif: made by this version; before: taken over at the upgrade; recorded: written down by a person */ origin: 'aif' | 'before' | 'recorded';
  state: OperationState; openedAt: number; updatedAt: number; /** what the provider answered, redacted and short */ answer?: string; /** the last one */ evidence?: Reconciliation;
}
/** AIF cannot rule out that it paid something it no longer knows of. Until a person has compared with the provider, nothing is paid. */
export interface HistoryGap { id: string; orgId: string; reason: string; /** the last moment that is certainly on record */ knownUntil: number; foundAt: number; closedAt?: number; closedBy?: string; evidence?: Evidence & { note: string } }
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
/** What AIF counts on when a connector does not say how long its provider keeps a key. The shortest published time found was 24 hours. */
export const DEFAULT_KEY_LIFETIME_MS = DAY;
const MARGIN = 300_000;
/** "It is not there" said earlier than this after the payment was sent proves nothing: it may still be under way. */
export const NOT_DONE_AFTER_MS = 300_000;

/* ---------------------------------------------------------------- the contract */
export const isPayment = (s: ToolSpec): boolean => s.kind === 'financial';
export const isOperation = (s: ToolSpec): boolean => s.operation !== undefined || s.kind === 'financial' || s.kind === 'destructive';
const FREE_TEXT = /(^|_)(notes?|memos?|comments?|remarks?|descriptions?|messages?|texts?|body|subject|purpose|reasons?)($|_)/i;
const CHANGES = /idempot|nonce|uuid|time_?stamp|(^|_)(request_?id|attempt|retry|retries|now|sent_?at|created_?at)($|_)/i;       // new with every try: with them a repeat always looks like something new
const CURRENCY = /(^|_)(currency|ccy|curr|iso4217)($|_)/i;
const snake = (f: string) => f.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
const HOW = `Register it again with operation: { "identity": [who is paid, under which reference], "reference": [the field with the invoice, order or case number] or "none", "currency": a field or a code like "EUR" }`;
/** What is wrong with the contract, in words for the person who configures the tool. Undefined: nothing. */
export function contractProblem(s: ToolSpec): string | undefined {
  const o = s.operation;
  if (o === undefined) return isPayment(s) ? `'${s.name}' is a payment tool, but it does not say what identifies a payment. ${HOW}` : undefined;
  const bad = (m: string) => `operation of '${s.name}': ${m}`;
  if (s.kind === 'read') return bad('a read changes nothing and needs none');
  if (!o || typeof o !== 'object' || Array.isArray(o)) return bad('must be { identity, reference?, currency?, group?, similar? }');
  const unknown = Object.keys(o).filter((k) => !['identity', 'reference', 'currency', 'group', 'similar'].includes(k));
  if (unknown.length) return bad(`${unknown.map((k) => `'${k}'`).join(', ')} is not part of it. Finished ones are always remembered, for the whole organization`);
  if (!Array.isArray(o.identity) || !o.identity.length || o.identity.length > 20 || o.identity.some((f) => typeof f !== 'string')) return bad('identity must name 1 to 20 parameters');
  const required = (f: string) => Object.hasOwn(s.params, f) && (!s.required || s.required.includes(f));
  for (const f of o.identity) {
    if (!required(f)) return bad(`'${f}' must be a required parameter: without it two different operations could look the same`);
    if (isPayment(s) && FREE_TEXT.test(snake(f))) return bad(`'${f}' is free text. It says nothing certain about whether two of them are the same`);
    if (CHANGES.test(snake(f))) return bad(`'${f}' is new with every try, so a repeat would never be recognized`);
    if (s.params[f] === 'object' || s.params[f] === 'array' || s.params[f] === 'boolean') return bad(`'${f}' must be a text or a number`);
  }
  if (o.group !== undefined && (typeof o.group !== 'string' || !/^[a-z0-9][a-z0-9_.-]{0,39}$/.test(o.group))) return bad('group must be a short name in small letters');
  if (o.similar !== undefined && o.similar !== 'ask') return bad(`similar can only be 'ask'`);
  const cur = o.currency; if (cur !== undefined && (typeof cur !== 'string' || !(Object.hasOwn(s.params, cur) ? required(cur) && s.params[cur] === 'string' : /^[A-Z]{3}$/.test(cur)))) return bad('currency must be a required text parameter, or a code like "EUR"');
  const ref = o.reference; if (ref !== undefined && ref !== 'none' && (!Array.isArray(ref) || !ref.length || ref.some((f) => !o.identity.includes(f) || f === s.amountField || f === cur))) return bad('reference must be "none" or name fields of identity other than amount and currency');
  if (!isPayment(s)) return undefined;
  if (ref === undefined) return bad(`say which field is the business reference (invoice, order, case number), or "none". ${HOW}`);
  const seen = Object.keys(s.params).find((f) => CURRENCY.test(snake(f))); if (cur === undefined && seen) return bad(`'${seen}' looks like the currency; name it in currency`);
  if (ref === 'none') {
    if (!s.amountField) return bad('without a reference the amount is needed: name it in amountField');
    if (!payeeFields(s).length) return bad('without a reference, identity must name who is paid');
  }
  return undefined;
}
export function checkOperation(s: ToolSpec): void { const p = contractProblem(s); if (p) throw new AifError('INVALID', p); }
const refFields = (s: ToolSpec): string[] => (Array.isArray(s.operation?.reference) ? s.operation.reference : []);
const payeeFields = (s: ToolSpec): string[] => (s.operation?.identity ?? []).filter((f) => !refFields(s).includes(f) && f !== s.amountField && f !== s.operation?.currency);
/** What the records of a tool are indexed by. A change means: index them again. */
export const contractOf = (s: ToolSpec): string => canonical({ o: s.operation ?? null, a: s.amountField ?? null, k: s.kind });
/** Ways in which `next` recognizes fewer repeats than `prev`. */
export function loosensOperation(prev: ToolSpec, next: ToolSpec): string[] {
  if (!isOperation(prev)) return []; if (!isOperation(next)) return ['repeats are no longer recognized'];
  if (isPayment(prev) && contractProblem(prev)) return [];        // it could not pay before either
  if (!prev.operation) { const had = Object.keys(prev.params), has = next.operation?.identity ?? Object.keys(next.params); return has.some((f) => !had.includes(f)) ? ['more fields must be equal for a repeat to be recognized'] : []; }
  const { similar: a, ...p } = prev.operation, { similar: b, ...n } = next.operation ?? { identity: [] };
  return canonical(p) !== canonical(n) || prev.amountField !== next.amountField || (a && !b) ? ['what makes two operations the same is changed'] : [];
}
export const operationWarnings = (s: ToolSpec): string[] => {
  if (isOperation(s) && !s.operation) return [`'${s.name}' does not say what makes two operations the same (operation.identity). AIF compares every argument: a changed text hides a repeat`];
  const apart = isPayment(s) && s.operation?.group ? [`'${s.name}' is compared only with payment tools of the group '${s.operation.group}'. The same invoice paid with a tool outside it is not noticed`] : [];
  if (isPayment(s) && s.operation?.reference === 'none') return [...apart, `'${s.name}' has no business reference: every further payment of the same amount to the same receiver waits for a person, and another amount is taken for another payment`];
  if (apart.length) return apart;
  if (!isPayment(s) && s.kind !== 'read' && s.amountField && /(^|_)(pay|payments?|payouts?|refunds?|transfers?|charges?|captures?|wire|remit)(_|$)/i.test(snake(s.name))) return [`'${s.name}' looks like a payment, but its kind is '${s.kind}'. The payment rules apply only to kind 'financial'`];
  return [];
};

/* ---------------------------------------------------------------- what makes two of them the same */
/** Spelling that a person would read as the same. */
function plain(v: unknown): unknown {
  if (typeof v === 'string') return v.normalize('NFKC').replace(/[\p{DI}\p{Cf}]/gu, '').replace(/[\s\p{Cc}]+/gu, ' ').trim().toLowerCase();
  if (Array.isArray(v)) return v.map(plain);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, plain(x)]));
  return v;
}
/** Only letters and numbers: no signs, no accents, no leading zeros, look-alike letters folded. "INV-0017" = "inv 17" = "INV#17"; "1-11" stays different from "11-1". */
export function loose(v: unknown): string {
  const t = normalizeText(String(v ?? '')).toLowerCase().match(/\p{N}+|[\p{L}\p{M}]+/gu) ?? []; let out = '', digits = false;
  for (const x of t) { const d = /^\p{N}/u.test(x); out += (d && digits ? '.' : '') + (d ? x.replace(/^0+(?=\p{N})/u, '') : x); digits = d; }
  return out;
}
/** What is left of a reference when words or numbers are taken from its beginning or its end: "INV-1 (2)" extends "INV-1". Only parts with a number say anything. */
const wordsOf = (s: string): string[] => (normalizeText(s).toLowerCase().match(/\p{N}+|[\p{L}\p{M}]+/gu) ?? []).map((x) => x.replace(/^0+(?=\p{N})/u, '')).slice(0, 12);
function partsOf(t: string[]): string[] {
  const out = new Set<string>();
  for (let i = 1; i < t.length; i++) for (const x of [t.slice(0, i), t.slice(i)]) if (x.some((y) => /^\p{N}/u.test(y))) out.add(x.join('.'));
  return [...out];
}
const numbersOf = (v: string): string => (v.match(/\p{N}+/gu) ?? []).map((x) => x.replace(/^0+(?=\p{N})/u, '')).join('.');
const EMPTY = new Set(['', '0', 'na', 'none', 'null', 'nil', 'undefined', 'unknown', 'tbd', 'tba', 'todo', 'missing', 'empty', 'xxx', 'notavailable', 'notapplicable', 'noreference', 'noinvoice', 'keine', 'unbekannt']);
/** What is missing in THIS call. An empty or made-up reference identifies nothing. */
export function identityProblem(s: ToolSpec, args: Record<string, unknown>): string | undefined {
  if (!isPayment(s)) return undefined;
  const f = [...refFields(s), ...payeeFields(s)].find((x) => typeof args[x] !== 'number' && EMPTY.has(loose(args[x]))); if (f) return `'${f}' identifies this payment, but it is empty or a placeholder. Give the real value`;
  const cur = s.operation?.currency; if (cur && Object.hasOwn(s.params, cur) && !/^[a-z]{3}$/i.test(String(args[cur] ?? '').trim())) return `'${cur}' must be a currency code of three letters`;
  if (s.amountField && !(typeof args[s.amountField] === 'number' && Number.isFinite(args[s.amountField]))) return `'${s.amountField}' must be the amount`;
  return undefined;
}
export const currencyOf = (s: ToolSpec, args: Record<string, unknown>): string | undefined => { const c = s.operation?.currency; return c === undefined ? undefined : Object.hasOwn(s.params, c) ? String(args[c] ?? '').trim().toUpperCase() : c; };
/** Why an earlier one could be the same. */
export type Lens = 'same' | 'reference' | 'other-receiver' | 'numbers' | 'extended' | 'no-reference' | 'similar' | 'unclear';
export interface Keys { /** the operation itself */ opKey: string; /** under which it is filed */ filed: string[]; /** under which earlier ones are looked for, strongest first */ asked: Array<{ key: string; lens: Lens }> }
const k = (...x: unknown[]): string => hashOf({ v: 2, k: x });
export const argsKey = (tool: string, argsHash: string): string => `args:${tool}:${argsHash}`;
/** For records whose identity is not known any more: every payment of the same amount could be the same. The key names the contract under which that was so:
 *  under another one the record is filed again, and what became clear is not found here any more. Without a tool: it was not registered when the record was taken over. */
export const unclearKey = (s: ToolSpec | undefined, amount: number | undefined): string => `unclear:${s ? k(s.name, contractOf(s)) : '?'}:${amount === undefined ? 'any' : cents(amount)}`;
/** Where such records of the payment tools of an organization would be found, for a payment of this amount. Tools of another group are not compared. */
export const unclearAsked = (s: ToolSpec, tools: readonly ToolSpec[], amount: number | undefined): Keys['asked'] =>
  [undefined, ...tools.filter((t) => isPayment(t) && (t.operation?.group ?? '') === (s.operation?.group ?? ''))].flatMap((t) => [unclearKey(t, amount), unclearKey(t, undefined)].map((key) => ({ key, lens: 'unclear' as const })));
const cents = (n: number) => Number(n.toPrecision(12));          // 0.1 + 0.2 is 0.3
export function keysOf(s: ToolSpec, args: Record<string, unknown>, argsHash: string): Keys {
  const pick = (fs: string[]) => Object.fromEntries(fs.map((f) => [f, plain(args[f] ?? null)])); const refs = refFields(s), payee = payeeFields(s), cur = s.operation?.currency;
  // with a reference, amount and currency are details: the same invoice with another amount is the same invoice
  const id = !s.operation ? plain(args) : pick([...new Set(refs.length ? [...payee, ...refs] : isPayment(s) ? [...payee, s.amountField!] : s.operation.identity)].sort());
  const opKey = k('op', s.name, id, refs.length || cur === undefined || s.operation!.identity.includes(cur) ? null : currencyOf(s, args));
  const same = { key: opKey, lens: 'same' as const }, exact = { key: argsKey(s.name, argsHash), lens: 'same' as const };
  if (!isPayment(s)) return { opKey, filed: [opKey, exact.key], asked: [same, exact] };
  const g = s.operation?.group ?? '', P = payee.map((f) => loose(args[f])).sort().join('|'), R = refs.map((f) => loose(args[f])).join('|'), n = numbersOf(refs.map((f) => normalizeText(String(args[f] ?? ''))).join(' '));
  const raw = s.amountField ? args[s.amountField] : undefined, A = typeof raw === 'number' ? cents(raw) : null, C = currencyOf(s, args) ?? '';
  const filed = [opKey, exact.key], asked: Keys['asked'] = [same, exact];
  // a currency nobody stated could be any: filed under its own name and under "*", looked for under the own one and "not stated"
  const money = (lens: Lens, name: string, ...x: unknown[]) => { for (const c of [C, '*']) filed.push(k(name, g, A, c, ...x)); for (const c of C ? [C, ''] : ['*']) asked.push({ key: k(name, g, A, c, ...x), lens }); };
  if (refs.length) {
    const r = k('ref', g, P, R); filed.push(r); asked.push({ key: r, lens: 'reference' });
    money('other-receiver', 'ref+amount', R); if (n) money('numbers', 'numbers', P, n);
    if (P) {      // one of the two references is the other one with something added: filed under both roles, and each role asks for the other
      const words = wordsOf(refs.map((f) => String(args[f] ?? '')).join(' ')), whole = words.join('.'), parts = partsOf(words);
      const file = (role: string, x: string) => { for (const c of [C, '*']) filed.push(k(role, g, A, c, P, x)); }, ask = (role: string, x: string) => { for (const c of C ? [C, ''] : ['*']) asked.push({ key: k(role, g, A, c, P, x), lens: 'extended' }); };
      file('ref-whole', whole); ask('ref-part', whole); for (const x of parts) { file('ref-part', x); ask('ref-whole', x); }
    }
  }
  if (P && A !== null) {
    for (const c of [C, '*']) filed.push(k('receiver', g, A, c, P), ...(refs.length ? [] : [k('receiver-no-ref', g, A, c, P)]));
    for (const c of C ? [C, ''] : ['*']) asked.push(refs.length && s.operation?.similar !== 'ask' ? { key: k('receiver-no-ref', g, A, c, P), lens: 'no-reference' } : { key: k('receiver', g, A, c, P), lens: refs.length ? 'similar' : 'no-reference' });
  }
  return { opKey, filed: [...new Set(filed)], asked };
}
const gone = (v: unknown) => v === undefined || v === null || (typeof v === 'string' && /\[[A-Z_]+(:[A-Z_]+)?\]|\[omitted|\*\*\*@/.test(v));
/** Files an earlier record under the contract of today. What it was called with may be incomplete: then it could be anything of that amount. */
export function filedUnder(s: ToolSpec, r: Pick<OperationRecord, 'args' | 'detailsHash' | 'amount'>): string[] {
  const a = r.args, amount = r.amount ?? (s.amountField && typeof a?.[s.amountField] === 'number' ? a[s.amountField] as number : undefined); const exact = argsKey(s.name, r.detailsHash);
  const needed = s.operation ? [...refFields(s), ...payeeFields(s), ...(Object.hasOwn(s.params, s.operation.currency ?? '') ? [s.operation.currency!] : [])] : Object.keys(a ?? {});
  if (!a || needed.some((f) => gone(a[f])) || (isPayment(s) && (contractProblem(s) || (s.amountField && amount === undefined)))) return [exact, ...(isPayment(s) ? [unclearKey(s, amount)] : [])];
  return keysOf(s, s.amountField && amount !== undefined ? { ...a, [s.amountField]: amount } : a, r.detailsHash).filed;
}
/** What is kept of the arguments, for the approver and for a later contract. Long texts are not needed for either. */
export const keptArgs = (args: Record<string, unknown>): Record<string, unknown> => Object.fromEntries(Object.entries(args).filter(([, v]) => typeof v === 'number' || typeof v === 'boolean' || (typeof v === 'string' && v.length <= 200)));
/** Derived, not random: an older copy of the database that forgot a payment still gives the provider the same key for it. */
export const providerKeyFor = (r: Pick<OperationRecord, 'orgId' | 'tool' | 'opKey' | 'occurrence' | 'attempt'>): string =>
  sha256(['operation', '2', r.orgId, r.tool, r.opKey, String(r.occurrence), String(r.attempt)].join('\u0000'));

/* ---------------------------------------------------------------- what comes next */
export type EarlierCode = 'REPEAT_OF_COMPLETED' | 'REPEAT_WITH_CHANGES' | 'POSSIBLE_REPEAT' | 'RETRY_CHANGED' | 'RETRY_UNPROTECTED';
export interface Earlier {
  code: EarlierCode; lens: Lens; executionId: string; tool: string; state: OperationState; at: number; agentId: string; amount?: number; currency?: string; identity?: Record<string, unknown>; approvalId?: string; requestId?: string;
  /** who settled it, and by what */ evidence?: Reconciliation; /** what the provider answered (redacted) */ answer?: string; origin: OperationRecord['origin'];
}
export interface Turn { stop?: { code: string; detail: string }; occurrence: number; attempt: number; providerKey?: string; earlier: Earlier[]; /** how many more there are than `earlier` shows */ more: number; /** names every one of them */ after?: string }
export interface Hit { record: OperationRecord; lens: Lens }
const SHOWN = 10;
/** What the next one would be, given every record that is, or could be, the same (oldest first, without NOT_SENT). */
export function nextTurn(hits: readonly Hit[], c: { detailsHash: string; amount?: number; currency?: string; now: number; keyLifetimeMs: number }): Turn {
  const rows = hits.filter((h) => h.lens === 'same').map((h) => h.record); const found: Earlier[] = [];
  const say = (code: EarlierCode, r: OperationRecord, lens: Lens) => found.push({ code, lens, executionId: r.executionId, tool: r.tool, state: r.state, at: r.updatedAt, agentId: r.agentId, amount: r.amount, currency: r.currency, identity: r.args, approvalId: r.approvalId, requestId: r.requestId, evidence: r.evidence, answer: r.answer, origin: r.origin });
  const open = hits.find((h) => h.record.state === 'UNKNOWN') ?? hits.find((h) => h.record.state === 'OPEN'); let stop = open && stopFor(open);
  let done: OperationRecord | undefined, occurrence = 1;
  for (const r of rows) if (r.state === 'DONE') { if (!done || r.updatedAt >= done.updatedAt) done = r; occurrence = Math.max(occurrence, r.occurrence + 1); }
  if (done) say(done.detailsHash === c.detailsHash || (done.amount === c.amount && done.currency === c.currency) ? 'REPEAT_OF_COMPLETED' : 'REPEAT_WITH_CHANGES', done, 'same');
  for (const h of hits) if (h.lens !== 'same' && (h.record.state === 'DONE' || h.record.state === 'NOT_DONE')) say(h.record.state === 'DONE' ? 'POSSIBLE_REPEAT' : 'RETRY_CHANGED', h.record, h.lens);
  let last: OperationRecord | undefined; for (const r of rows) if (r.occurrence === occurrence && (r.state === 'REFUSED' || r.state === 'NOT_DONE')) last = r;
  // the old key goes with the old details only; after a certain refusal some providers would repeat their refusal for it
  const again = last?.state === 'NOT_DONE' && last.detailsHash === c.detailsHash;
  if (last) rows.forEach((u, i) => {      // a person said "not done", and no certain answer of the provider under the same key has confirmed it since
    if (u.state !== 'NOT_DONE' || u.occurrence !== occurrence || (u.providerKey && rows.some((r, j) => j > i && r.state === 'REFUSED' && r.providerKey === u.providerKey))) return;
    const expired = Math.min(...rows.filter((r) => r.providerKey === u.providerKey).map((r) => r.openedAt)) + c.keyLifetimeMs - MARGIN;
    if (again && u.providerKey === last!.providerKey && u.providerKey && c.now < expired) return;       // the provider still recognizes it
    // "not done" was established while the provider still knew the key, or while the payment could still arrive. That says nothing about today
    if ((u.evidence?.checkedAt ?? 0) < expired && c.now >= expired) stop ??= { code: 'RECONCILE_AGAIN', detail: 'An earlier try got no answer and was settled as not done, but the provider may have forgotten its key since. An administrator must look again and settle it once more; no approval replaces that' };
    say(again && u.providerKey === last!.providerKey ? 'RETRY_UNPROTECTED' : 'RETRY_CHANGED', u, 'same');
  });
  const after = found.length ? sha256(found.map((x) => `${x.code}:${x.executionId}:${x.evidence?.at ?? ''}`).sort().join()) : undefined;
  const earlier = found.length > SHOWN ? [...found.slice(0, 1), ...found.slice(1).sort((a, b) => b.at - a.at).slice(0, SHOWN - 1)] : found;
  const t = { stop, occurrence, earlier, more: found.length - earlier.length, after };
  return !last ? { ...t, attempt: 1 } : again ? { ...t, attempt: last.attempt, providerKey: last.providerKey } : { ...t, attempt: last.attempt + 1 };
}
function stopFor(h: Hit): { code: string; detail: string } {
  const what = h.lens === 'same' ? 'The same operation' : 'A payment that could be the same';
  return h.record.state === 'UNKNOWN'
    ? { code: 'UNRESOLVED_EXECUTION', detail: `${what} was already started and its outcome is unknown; a lost answer is NOT proof that nothing happened. An administrator must reconcile it first, and no approval replaces that` }
    : { code: 'IN_FLIGHT_DUPLICATE', detail: `${what} is already authorized or executing; wait for its outcome instead of retrying` };
}
const SAY: Record<EarlierCode, string> = {
  REPEAT_OF_COMPLETED: 'This operation was already carried out', REPEAT_WITH_CHANGES: 'This reference was already paid, with another amount or currency', POSSIBLE_REPEAT: 'An earlier payment could be the same one',
  RETRY_CHANGED: 'An earlier try of this operation, with other details, got no answer and was settled by a person as not done',
  RETRY_UNPROTECTED: 'An earlier try of this operation got no answer and was settled by a person as not done, and the provider is not known to recognize a second try',
};
const WHY: Record<Lens, string> = {
  same: 'same identity', reference: 'same receiver and reference, written differently or with another tool', 'other-receiver': 'same reference and amount, other receiver', numbers: 'same receiver, amount and numbers in the reference', extended: 'same receiver and amount, and one reference is the other one with something added',
  'no-reference': 'same receiver and amount, and one of the two has no reference', similar: 'same receiver and amount, other reference', unclear: 'same amount; what else it was is no longer known',
};
/** For the agent: no word about whose it was. */
export const sayEarlier = (e: Earlier): string => `${SAY[e.code]} (${new Date(e.at).toISOString()}). ${e.code.startsWith('REPEAT') || e.code === 'POSSIBLE_REPEAT' ? 'Doing it' : 'Trying again'} needs a person who means it`;
const STATE: Record<OperationState, string> = { DONE: 'CARRIED OUT', NOT_DONE: 'settled as NOT carried out', UNKNOWN: 'outcome UNKNOWN', OPEN: 'under way', REFUSED: 'refused by the provider', NOT_SENT: 'never sent' };
/** For the approver. */
export function describeEarlier(e: Earlier): string {
  const id = Object.entries(e.identity ?? {}).map(([n, v]) => `${n}=${JSON.stringify(v)}`).join(', ') || 'details no longer known'; const v = e.evidence;
  const proof = v ? `settled by ${v.by} on ${new Date(v.at).toISOString()} from ${v.source}, reference ${JSON.stringify(v.reference)}, looked at ${new Date(v.checkedAt).toISOString()}: ${JSON.stringify(v.note.slice(0, 200))}` : e.answer ? `the provider answered ${e.answer}` : e.origin === 'before' ? 'recorded in the audit by an earlier version' : 'recorded by AIF as answered by the provider';
  return `EARLIER ONE: ${STATE[e.state]} on ${new Date(e.at).toISOString()}. Execution ${e.executionId}, tool ${e.tool}, agent ${e.agentId}${e.approvalId ? `, approval ${e.approvalId}` : ''}. ${id}${e.currency ? ` (${e.currency})` : ''}. Why it is shown: ${WHY[e.lens]}. Evidence: ${proof}. `
    + (e.state === 'NOT_DONE' ? 'If the first try did happen after all, approving makes it happen twice' : e.code === 'POSSIBLE_REPEAT' ? 'If it is the same one, approving makes it happen AGAIN' : 'If you approve, it happens AGAIN');
}
/* ---------------------------------------------------------------- evidence */
export function checkEvidence(e: unknown, now: number, notBefore = 0): Evidence {
  const bad = (m: string): never => { throw new AifError('INVALID', `evidence: ${m}`); }; const x = e as Evidence;
  if (!x || typeof x !== 'object') bad(`say what was looked at: { source: ${EVIDENCE_SOURCES.join(' | ')}, reference, checkedAt }`);
  if (!EVIDENCE_SOURCES.includes(x.source)) bad(`source must be one of ${EVIDENCE_SOURCES.join(', ')}`);
  if (typeof x.reference !== 'string' || x.reference.trim().length < 3 || x.reference.length > 200 || EMPTY.has(loose(x.reference))) bad('reference must be the number of the entry, statement or ticket that was looked at');
  if (!Number.isSafeInteger(x.checkedAt) || x.checkedAt > now + 60_000) bad('checkedAt must be the time of looking, in milliseconds, and not in the future');
  if (x.checkedAt < notBefore) bad(`it was looked at too early (before ${new Date(notBefore).toISOString()}): the payment could still have been on its way`);
  return { source: x.source, reference: x.reference.trim(), checkedAt: x.checkedAt };
}
