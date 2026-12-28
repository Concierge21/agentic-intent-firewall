import { AsyncLocalStorage } from 'node:async_hooks';
import { destinationDomains, domainListed, domainOf } from './destinations.ts';
import { canaryPrint, findCanaries, makeCanary } from './canary.ts';
import { guardFor, outside, runClosed, runGuarded } from './netguard.ts';
import { NOTICE_KEEP_MS, NoticeDesk } from './notice-desk.ts';
import { canonical, hashOf, hmacHex, randomId, safeEqual, sha256 } from './crypto.ts';
import { Keyring } from './keyring.ts';
import { NotificationBoundary } from './notification-boundary.ts';
import type { NoticeState, Notifier } from './notification-boundary.ts';
import type { Approval } from './approvals.ts';
import { Containment } from './containment.ts';
import { DEFAULT_DLP_POLICY, countTerms, isSafeUrl, redactTerms, redactValue, scanValue, termsOf, validateDlpPolicy } from './dlp.ts';
import type { DlpPolicy } from './dlp.ts';
import { KEEP, KEEP_MS, completes, openPieces, piecesOf, sealPieces } from './outgoing.ts';
import { AgentCall, CredentialAuthority, CredentialRefused, DEFAULT_CREDENTIAL_TTL_MS, MAX_CREDENTIAL_TTL_MS, MAX_LEGACY_MS, OLD_KEY } from './credentials.ts';
import { PAYLOAD } from './agent-proof.ts';
import type { IssuedCredential } from './agent-proof.ts';
import { hasActionLimit, checkAction, validateContract, checkVouches, vouchFor, vouchKey } from './intent.ts';
import type { IntentContract, StoredContract, VouchedCall } from './intent.ts';
import { REQUEST_ID_RE, OP_HASH_VERSION, RESERVED_ID, idempotencyKeyFor, journalId, opHash, providerPolicy, storableOutcome } from './eij.ts';
import { DEFAULT_KEY_LIFETIME_MS, NOT_DONE_AFTER_MS, checkEvidence, checkOperation, contractOf, contractProblem, currencyOf, describeEarlier, filedUnder, identityProblem, isOperation, isPayment, keptArgs, keysOf, loosensOperation, nextTurn, operationWarnings, providerKeyFor, sayEarlier, unclearAsked } from './operations.ts';
import type { Earlier, Evidence, Hit, OperationRecord, OperationState, Turn } from './operations.ts';
import type { IntentEntry, ProviderClass } from './eij.ts';
import { leaves, undeclaredAtRegistration, undeclaredInCall } from './tool-destinations.ts';
import type { ToolKind } from './types.ts';

/** Session 2 (P-22): name-based minimum classification. Conservative: it can only RAISE the floor. */
const KIND_RANK: Record<string, number> = { read: 0, write: 1, network: 2, export: 3, disclose: 3, financial: 4, destructive: 4 };
const FLOORS: Array<[RegExp, ToolKind]> = [
  [/(^|[_.-])(iam|role|roles|permission|permissions|privilege|privileges|grant|grants|policy|policies|admin|acl|firewall|security[_-]?group|kms|secret|secrets|credential|credentials|deploy|terminate|destroy|drop|delete|remove|wipe|purge|truncate|shutdown|reboot|instance|cluster|dns|bucket)([_.-]|$)/i, 'destructive'],
  [/(^|[_.-])(pay|payment|payout|refund|charge|transfer|wire|invoice|withdraw|disburse|transaction|credit|debit)([_.-]|$)/i, 'financial'],
];
/** Session 2: the stable logical request id. An explicit requestId wins; otherwise the client's idempotency key IS its stable
 *  identity for retries (7.4 semantics), mapped into the journal's id space per agent. */
export function stableRequestId(agentId: string, requestId: unknown, idempotencyKey: unknown): string | undefined {
  if (requestId !== undefined) return requestId as string;
  if (typeof idempotencyKey === 'string' && idempotencyKey.length) return 'idem.' + sha256(agentId + '\u0000' + idempotencyKey).slice(0, 40);
  return undefined;
}
export function minimumKindFor(name: string): ToolKind | undefined { for (const [re, k] of FLOORS) if (re.test(name)) return k; return undefined; }
function loosens(prev: ToolSpec, next: ToolSpec): string[] {
  const out: string[] = [];
  if ((KIND_RANK[next.kind] ?? 0) < (KIND_RANK[prev.kind] ?? 0)) out.push(`kind ${prev.kind} -> ${next.kind}`);
  const trusted = (t?: string) => t === 'TRUSTED_SYSTEM' || t === 'OWNER';
  if (trusted(next.outputTrust) && !trusted(prev.outputTrust)) out.push('output trusted');
  if ((next.trustedText ?? []).some((f) => !prev.trustedText?.includes(f))) out.push('text in answers trusted');
  if (next.resultRedaction === 'none' && prev.resultRedaction !== 'none') out.push('result redaction off');
  if (prev.amountField && next.amountField !== prev.amountField) out.push('amount field changed');
  if (prev.destinationField && next.destinationField !== prev.destinationField) out.push('destination field changed');
  if (prev.fixedDestination && next.fixedDestination !== prev.fixedDestination) out.push('fixed destination changed');
  if ((prev.urlFields ?? []).some((f) => !next.urlFields?.includes(f))) out.push('address field dropped');
  if (next.argumentsStayInside && !prev.argumentsStayInside) out.push('arguments declared internal');
  if ((next.notDestinations ?? []).some((f) => !prev.notDestinations?.includes(f))) out.push('address field declared as data');
  out.push(...loosensOperation(prev, next));
  return out;
}
import { detectInjection, sentenceIn } from './injection.ts';
import type { InjectionReport } from './injection.ts';
import { evaluate as evaluatePolicy, validateRules } from './policy.ts';
import { resolveBackend } from './backend.ts';
import type { AgentTaint, ApprovalPort, AuditPort, Backend, DirectoryPort, LedgerPort, PolicyPort } from './ports.ts';
import { assessRisk } from './risk.ts';
import { Baselines } from './baseline.ts';
import { assessImpact } from './impact.ts';
import type { ImpactReport } from './impact.ts';
import type { ExecutionRecord } from './executions.ts';
import { buildGraph } from './provenance.ts';
import { computeScorecard } from './scorecard.ts';
import * as Mon from './monitor.ts';
import { AdapterRejected } from './adapters.ts';
import type { Adapter } from './adapters.ts';
import { AifError } from './types.ts';
import { validateSigningKey } from './keys.ts';
import type {
  AgentRecord, Decision, ExecState, Finding, Incident, Outcome, Permission, PolicyRule, Risk, Role, SessionRecord, Severity, ToolSpec, Trust,
} from './types.ts';

const RANK: Record<Decision, number> = { ALLOW: 0, REQUIRE_APPROVAL: 1, BLOCK: 2 };
const SEV: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const MAX_REQUEST_BYTES = 64 * 1024;
/** Largest amount the ledger represents exactly (micro-units must fit a signed 64-bit integer: 9e12 x 1e6 = 9e18 < 2^63). */
export const MAX_AMOUNT = 9_000_000_000_000;

/** finding code -> security-event category */
import type { Place } from './posture.ts';
import { describeIsolation } from './isolation.ts';
import type { IsolationPolicy } from './isolation.ts';
const WHERE: Record<Exclude<Place, 'room'>, string> = {
  'same-account': "it runs under AIF's own account or as administrator, where it could read AIF's keys and go around AIF", 'other-account': 'it runs under another account of this computer, outside an agent room, with free use of the network',
  elsewhere: 'it calls from another computer whose address the owner has not listed', unknown: 'AIF cannot tell where it runs', 'room-ended': 'its agent room was not accepted or has ended',
};
const CATEGORY: Record<string, string> = {
  INJECTION_SUSPECTED: 'Prompt injection', NO_GRANT: 'Unauthorized access', UNKNOWN_TOOL: 'Unauthorized access',
  OUTSIDE_OWNER_SCOPE: 'Privilege escalation', SESSION_INVALID: 'Unauthorized access', AMOUNT_CAP: 'Financial violation',
  DAILY_SPEND_LIMIT: 'Financial violation', DLP_SECRETS: 'Suspicious data transfer', SSRF_BLOCKED: 'Suspicious data transfer',
  RATE_LIMITED: 'Excessive API usage', LOOP_DETECTED: 'Repeated execution', DUPLICATE_OPERATION: 'Repeated execution',
  CIRCUIT_BREAKER: 'Agent suspension', AGENT_NOT_ISOLATED: 'Agent not isolated', SECRET_LEAVING: 'Data leaving', CONNECTOR_VIOLATION: 'Integration misbehavior', CANARY_TRIGGERED: 'Suspicious data transfer', APPROVAL_MISMATCH: 'Policy violation', APPROVAL_REUSED: 'Policy violation',
  POLICY: 'Policy violation', PROMPT_INJECTION_CONTENT: 'Prompt injection', EXECUTION_UNKNOWN: 'Execution outcome unknown',
  EXECUTION_RECOVERED: 'Execution outcome unknown', CREDENTIAL_THEFT_SUSPECTED: 'Stolen credential', CREDENTIAL_MOVED: 'Stolen credential', PROOF_REPLAYED: 'Stolen credential', LEGACY_KEY_REFUSED: 'Long-lived key used', AGENT_COMPROMISED: 'Stolen credential', IN_FLIGHT_DUPLICATE: 'Repeated execution', UNRESOLVED_EXECUTION: 'Repeated execution', EXECUTION_RESOLUTION_CONFLICT: 'Execution outcome unknown',
  OWN_CONNECTION_REFUSED: 'AIF itself: unknown connection',
};

export type { Incident } from './types.ts';
export interface FirewallOptions {
  signingKey: Buffer | string;
  /** Session 3: purpose-separated, rotatable keys for tokens, audit and checkpoints (src/keyring.ts). Without it: legacy single-key mode. Pass the SAME keyring to the backend. */
  keyring?: Keyring;
  now?: () => number;
  /** ways out for notices, each for ONE organization. They get finished notices without any content (src/notification-boundary.ts) */ notifier?: Notifier | readonly Notifier[];
  execTokenTtlMs?: number; approvalTtlMs?: number; sessionTtlMs?: number; adapterTimeoutMs?: number;
  rateLimitPerMinute?: number; loopThreshold?: number; breakerThreshold?: number; breakerWindowMs?: number;
  /** Session 3 (criteria 10, 12): failed/UNKNOWN executions of side-effecting tools per adapter within breakerWindowMs that open the adapter breaker (default 5). */
  adapterFailureThreshold?: number;
  autoSuspendSeverities?: Severity[];
  /** Where agents may run. Default: only in agent rooms this engine has verified (src/isolation.ts). */
  agentIsolation?: IsolationPolicy;
  /** Where state lives. Default: in-memory (or the process default set with setDefaultBackend). For durability pass openSqliteBackend(...) from 'src/sqlite/index.ts'. */
  backend?: Backend;
  /** An EXECUTING record older than this is presumed orphaned (its runner died) and becomes UNKNOWN. Default 2 x adapterTimeoutMs + 5 s. All processes sharing a database should use the same adapterTimeoutMs. */
  staleExecutionMs?: number;
  /** Authorized calls an agent needs before behavioral anomalies are judged (default 20). */
  baselineMinHistory?: number;
  /** Optional semantic layer (e.g. an LLM). It can ONLY tighten ALLOW -> REQUIRE_APPROVAL, never loosen anything. */
  /** Completion C5 (criterion 6): agent keys older than this are refused (default 90 days). Such a key acts nowhere; see legacyAgentKeys. */
  agentKeyTtlMs?: number;
  /** Lifetime of a short-lived agent credential (default 5 min, at most 15 min). */
  agentCredentialTtlMs?: number;
  /** Migration only: until this time an old agent key may still ENROLL for a credential. It never authorizes an action. Default: refused. */
  legacyAgentKeys?: { until: number };
  /** Session 2: every state-changing action needs a session intent contract (default true). */
  requireIntentContract?: boolean;
  /** Session 2: every state-changing action needs a stable requestId (default true). */
  requireRequestId?: boolean;
  intentJudge?: (c: { instruction: string; tool: string; args: Record<string, unknown> }) => Promise<{ consistent: boolean; reason: string }>;
}
/** The workspace of a caller in this process that used no front end. A credential issued to a room or another computer does not work from here. */
const IN_PROCESS = 'in-process';
interface ExecClaims {
  v: 1; jti: string; org: string; agent: string; session: string; tool: string; aud: string; argsHash: string;
  epoch: number; polv: number; apr?: string; amt?: number; idem?: string; rk: Risk; iat: number; exp: number;
  /** Completion C4: stable logical request id and canonical operation hash (bound into the signed token). */
  rid?: string; oph?: string;
  /** Session 2: intent-contract version current at authorization, and the human principal (the session's authenticated user). */
  cv?: number; hp?: string;
  /** the credential that authorized this; it must still be in force when the action starts */
  crd?: string;
}
/** Refusals that are about doing it once more, and not about the call itself. They do not concern an answer the agent was entitled to; every other one holds it back, new ones included. */
const ABOUT_REPEATING = new Set(['REPEAT_OF_COMPLETED', 'REPEAT_WITH_CHANGES', 'POSSIBLE_REPEAT', 'RETRY_CHANGED', 'RETRY_UNPROTECTED', 'PAYMENT_HISTORY_GAP', 'REQUEST_ALREADY_EXECUTED', 'DUPLICATE_OPERATION', 'IDEMPOTENCY_KEY_REUSE', 'IN_FLIGHT_DUPLICATE', 'UNRESOLVED_EXECUTION', 'RECONCILE_AGAIN', 'RATE_LIMITED', 'LOOP_DETECTED', 'TOOL_RATE_LIMITED', 'KIND_RATE_LIMITED', 'DAILY_SPEND_LIMIT',
  'INTENT_CUMULATIVE_AMOUNT', 'INTENT_CUMULATIVE_ACTIONS', 'INTENT_CUMULATIVE_TOOL', 'SESSION_RESUMED_ONLY']);
interface Inspection {
  /** codes of what blocked it */ blockedBy: string[]; /** codes of what sent it to a person */ heldBy: string[];
  decision: Decision; risk: Risk; riskScore: number; riskFactors: string[]; reasons: string[]; findings: Finding[];
  matchedRules: string[]; agent: AgentRecord; session?: SessionRecord; spec?: ToolSpec; amount?: number;
  resource?: string; argsHash: string; policyVersion: number; approval?: Approval; facts?: Record<string, unknown>;
  /** facts the decision was based on; claim() re-verifies them atomically at commit time */
  agentEpoch: number; taintCount: number; injection: boolean;
  requestId?: string; opHash?: string; destinationDomains?: string[];
  call?: AgentCall;
  /** the call was written down in advance, word for word */ vouch?: VouchedCall;
  /** earlier ones of the same operation; claim() finds the same ones again, or nothing is authorized */ earlier?: Earlier[]; more?: number; after?: string; operation?: { key: string; occurrence: number; attempt: number };
}
/** Marks, in a session's history, the approval it was reopened for. */
const RESUMED = 'resumed:';
export interface ProtectedRequest { /** a signed proof for exactly this request, or a call a front end already admitted; never a long-lived key */ apiKey: string | AgentCall; sessionId: string; tool: string; args: Record<string, unknown>; idempotencyKey?: string; approvalId?: string; /** Completion C4: stable logical request id (8-128 of [A-Za-z0-9._:-]) */ requestId?: string }

function validateArgs(spec: ToolSpec, args: unknown): string | null {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return 'args must be an object';
  const a = args as Record<string, unknown>;
  for (const k of Object.keys(a)) if (!(k in spec.params)) return `unexpected parameter '${k}'`;
  for (const k of spec.required ?? Object.keys(spec.params)) if (a[k] === undefined) return `missing parameter '${k}'`;
  for (const [k, t] of Object.entries(spec.params)) {
    const v = a[k]; if (v === undefined) continue;
    if (t === 'array' ? !Array.isArray(v) : t === 'object' ? (typeof v !== 'object' || v === null || Array.isArray(v)) : typeof v !== t) return `parameter '${k}' must be ${t}`;
    if (t === 'number' && !Number.isFinite(v)) return `parameter '${k}' must be finite`;
    if (t === 'string' && (v as string).length > 10_000) return `parameter '${k}' too long`;
  }
  if (spec.amountField && (a[spec.amountField] as number) < 0) return 'amount must not be negative';
  // B4-F6: spend is kept in integer micro-units; above this the SQLite ledger cannot represent it (and memory would accept it): refuse up front, identically
  if (spec.amountField && (a[spec.amountField] as number) > MAX_AMOUNT) return `amount exceeds the largest supported value (${MAX_AMOUNT})`;
  return null;
}
class ExecutionTimeout extends Error {}
class DispatchRefused extends Error { code: 'REQUEST_CONFLICT' | 'ALREADY_DISPATCHED'; constructor(code: 'REQUEST_CONFLICT' | 'ALREADY_DISPATCHED') { super(code); this.code = code; } }
/** `stopped` is asked every 100 ms: calls faster than that never pay for it. */
function withTimeout<T>(p: Promise<T>, ms: number, onTimeout: () => void, stopped: () => string | undefined): Promise<T> {
  let t: ReturnType<typeof setTimeout>, w: ReturnType<typeof setInterval>;
  const halt = new Promise<never>((_, rej) => { w = setInterval(() => { let why; try { why = stopped(); } catch { return; } if (why) rej(new Error(`stopped during the call: ${why}`)); }, 100); });
  const timer = new Promise<never>((_, rej) => { t = setTimeout(() => { onTimeout(); rej(new ExecutionTimeout('adapter timeout')); }, ms); });
  return Promise.race([p, timer, halt]).finally(() => { clearTimeout(t); clearInterval(w); });
}
function explain(o: { decision: Decision; status?: string; agent: string; tool: string; risk: Risk; reasons: string[]; findings: Finding[] }): string {
  const head = o.decision === 'BLOCK' ? 'BLOCKED' : o.decision === 'REQUIRE_APPROVAL' ? 'APPROVAL REQUIRED' : 'ALLOWED';
  const lines = [`SECURITY EVENT: ${head}`, `Agent: ${o.agent}`, `Action: ${o.tool}`, `Decision: ${o.decision} (risk ${o.risk})`, 'Reasons:', ...o.reasons.map((r) => `- ${r}`)];
  if (o.findings.length) lines.push('Findings:', ...o.findings.map((f) => `- [${f.severity}] ${f.code}: ${f.detail}`));
  lines.push(o.decision === 'ALLOW' ? 'Enforcement: execution authorized for this exact operation only.'
    : o.decision === 'BLOCK' ? 'Enforcement: execution denied before reaching the protected system.'
    : 'Enforcement: execution suspended until a human approves this exact operation.');
  return lines.join('\n');
}

export class Firewall {
  readonly backend: Backend;
  readonly registry: DirectoryPort;
  readonly policies: PolicyPort;
  readonly audit: AuditPort;
  readonly approvals: ApprovalPort;
  readonly containment: Containment;
  readonly baselines: Baselines;
  /** Execution ledger + replay guard: one token <-> one record <-> at most one adapter call (durable with the SQLite backend). */
  readonly executions: LedgerPort;
  private adapters = new Map<string, Adapter>();
  private staleMs?: number;
  private key: Buffer | string;
  /** Session 3: token, audit and checkpoint keys (legacy single-key mode when no keyring is configured). */
  readonly kr: Keyring;
  private now: () => number;
  private attested = new Map<string, { cls: ProviderClass; evidenceRef: string }>();
  private o: Required<Omit<FirewallOptions, 'signingKey' | 'keyring' | 'now' | 'intentJudge' | 'notifier' | 'baselineMinHistory' | 'backend' | 'staleExecutionMs' | 'legacyAgentKeys'>> & Pick<FirewallOptions, 'intentJudge'>;
  private notices: NotificationBoundary; private desk: NoticeDesk; private creds: CredentialAuthority; private legacyUntil?: number;

  constructor(opts: FirewallOptions) {
    validateSigningKey(opts.signingKey);                    // ONE rule for library and CLI (src/keys.ts): >= 32 chars/bytes, no placeholders
    this.key = opts.signingKey; this.now = opts.now ?? Date.now;
    this.kr = opts.keyring ?? Keyring.legacy(opts.signingKey);
    this.notices = new NotificationBoundary(opts.notifier);
    this.o = {
      execTokenTtlMs: opts.execTokenTtlMs ?? 30_000, approvalTtlMs: opts.approvalTtlMs ?? 15 * 60_000, sessionTtlMs: opts.sessionTtlMs ?? 3_600_000,
      adapterTimeoutMs: opts.adapterTimeoutMs ?? 10_000, rateLimitPerMinute: opts.rateLimitPerMinute ?? 60,
      loopThreshold: opts.loopThreshold ?? 5, breakerThreshold: opts.breakerThreshold ?? 5, adapterFailureThreshold: opts.adapterFailureThreshold ?? 5, breakerWindowMs: opts.breakerWindowMs ?? 300_000,
      autoSuspendSeverities: opts.autoSuspendSeverities ?? ['critical'], agentIsolation: opts.agentIsolation ?? {}, intentJudge: opts.intentJudge, agentKeyTtlMs: opts.agentKeyTtlMs ?? 90 * 86_400_000, agentCredentialTtlMs: opts.agentCredentialTtlMs ?? DEFAULT_CREDENTIAL_TTL_MS, requireIntentContract: opts.requireIntentContract ?? true, requireRequestId: opts.requireRequestId ?? true,
    };
    if (!Number.isInteger(this.o.agentCredentialTtlMs) || this.o.agentCredentialTtlMs < 1000 || this.o.agentCredentialTtlMs > MAX_CREDENTIAL_TTL_MS) throw new AifError('CONFIG', 'agentCredentialTtlMs must be between 1000 and 900000');
    if (opts.legacyAgentKeys && !(opts.legacyAgentKeys.until <= this.now() + MAX_LEGACY_MS)) throw new AifError('CONFIG', 'legacyAgentKeys.until may be at most 30 days away');
    this.backend = opts.backend ?? resolveBackend(opts.signingKey, opts.keyring);
    this.registry = this.backend.registry; this.policies = this.backend.policies; this.audit = this.backend.audit;
    this.approvals = this.backend.approvals; this.executions = this.backend.ledger;
    this.containment = new Containment(this.o.loopThreshold, this.o.breakerWindowMs, this.backend.spend, this.backend.counters);
    this.legacyUntil = opts.legacyAgentKeys?.until;
    this.creds = new CredentialAuthority({ backend: this.backend, now: () => this.now(), ttlMs: this.o.agentCredentialTtlMs, keyTtlMs: this.o.agentKeyTtlMs, legacyKeys: opts.legacyAgentKeys, exceptionReadsNothing: () => { const x = this.o.agentIsolation.exception; return !!x?.readsNothingElse && x.until > this.now(); },
      audit: (org, type, data) => { this.audit.append(org, type, this.cid(), data, this.now()); }, incident: (org, category, severity, agentId, sessionId, summary) => { this.raiseIncident(org, category, severity, agentId, sessionId, this.cid(), summary); } });
    this.baselines = new Baselines(opts.baselineMinHistory ?? 20);
    this.staleMs = opts.staleExecutionMs;
    this.desk = new NoticeDesk({ backend: this.backend, boundary: this.notices, key: this.key, now: () => this.now() });
    if (!this.backend.readOnly) this.recoverExecutions();      // crash recovery: executions a previous run left in EXECUTING become UNKNOWN, and notices it left unfinished go on (housekeeping)
  }
  /** Releases the backend (closes the database for SQLite). The Firewall must not be used afterwards. */
  close(): void { this.desk.close(); this.backend.close(); }
  /** R05: notices an earlier run left unfinished are sent now, or ended. Runs by itself at the start and later; for tests and operators also by hand. */
  recoverNotices(): Promise<{ sent: number; ended: number; failed?: number }> { return this.desk.recover(); }
  /** For whoever may read the audit: how the latest notices stand. No text of a receiver and nothing of the request. */
  noticeDeliveries(userId: string, orgId: string, max = 50): Array<{ id: string; approvalId: string; channel: string; state: NoticeState; code?: string; rounds: number; createdAt: number; updatedAt: number }> {
    this.guard(userId, orgId, 'audit:read'); return this.backend.notices.list(orgId, Math.min(Math.max(Math.trunc(max) || 1, 1), 500)).map((n) => ({ id: n.id, approvalId: n.approvalId, channel: n.channel, state: n.state, code: n.code, rounds: n.rounds, createdAt: n.createdAt, updatedAt: n.updatedAt }));
  }
  registerAdapter(a: Adapter): void { this.adapters.set(a.name, a); }
  adapterStatus(): Array<{ name: string; mode: string }> { return [...this.adapters.values()].map((a) => ({ name: a.name, mode: a.mode })); }

  /* ======================= agent-facing API ======================= */

  /** authorize + execute. The agent never touches a protected system except through this call. `from`: the workspace, as the front end established it. */
  async submit(req: ProtectedRequest, from?: string): Promise<Outcome> {
    const a = await this.authorize(req, from);
    const { execToken, ...outcome } = a;
    if (!execToken) return outcome;
    const done = await this.execute(execToken, req.args, outcome.correlationId); if (done.status === 'DENIED') this.closeUnsent(execToken); return done;
  }
  /** Refused between admission and dispatch (a suspension came first). Nobody else ever held this token and nothing was sent, so the admission ends now instead of holding its place and amount until it expires. */
  private closeUnsent(execToken: string): void {
    const v = this.kr.verifyToken<ExecClaims>(execToken); if (!v.ok) return;
    try { this.backend.tx(() => { const e = this.executions.get(v.claims.jti); if (e && this.executions.transition(e.id, 'FAILED', ['PENDING'], this.now(), 'refused before dispatch; nothing was sent')) this.releaseSpendFor(e); }); } catch { /* it still ends by itself when the token expires */ }
  }

  /** Runs the whole inspection pipeline. On ALLOW returns a short-lived single-use execution token. Fails closed on any error. */
  async authorize(req: ProtectedRequest, from?: string): Promise<Outcome & { execToken?: string }> {
    const tried: string[] = [], r = await runClosed('aif', tried, () => this.authorizeInside(req, from));
    this.watched(tried, r.correlationId, () => this.registry.sessions.get(req.sessionId)?.orgId); return r;
  }
  /** What was refused while the request ran is recorded now. Something it left behind can still try later: refused as well, and the first time of it is recorded then. */
  private watched(tried: string[], correlationId: string, org: () => string | undefined): void {
    if (tried.length) this.ownConnection(org(), correlationId, tried.length);
    let late = false; tried.push = () => { if (!late) { late = true; try { this.ownConnection(org(), correlationId, 1); } catch { /* AIF was closed; the refusal stands */ } } return tried.length; };
  }
  /** R02: AIF's own code tried to open a connection while it held a request. It was refused; how often is recorded, not where to. */
  private ownConnection(orgId: string | undefined, correlationId: string, n: number): void {
    const summary = `AIF's own code tried ${n} time(s) to open a connection of its own while it handled a request. It was refused. A change to AIF, or something loaded into it, goes around the ways out.`;
    if (orgId) this.raiseIncident(orgId, 'OWN_CONNECTION_REFUSED', 'high', undefined, undefined, correlationId, summary); else this.audit.append('_unauthenticated', 'own_connection.refused', correlationId, { count: n }, this.now());
  }
  private async authorizeInside(req: ProtectedRequest, from?: string): Promise<Outcome & { execToken?: string }> {
    const correlationId = this.cid();
    const blocked = this.restoreBlock(correlationId, req?.tool); if (blocked) return blocked;
    try {
      // Session 3 (D-S3-1): fail BEFORE anything is claimed if no token could be signed (expired key), so a failure never
      // leaves an orphan claim that blocks the identical retry.
      this.kr.assertCanSign('token');
      // Session 3 (criterion 5, P-11): delegation is NOT supported. A request that claims to act for another agent or principal
      // is refused explicitly (never silently ignored, never honoured).
      const DELEG = ['onBehalfOf', 'actingFor', 'delegatedBy', 'delegation', 'onBehalfOfAgent', 'parentAgent'];
      const claimed = req && typeof req === 'object' ? DELEG.filter((k) => (req as any)[k] !== undefined) : [];
      if (claimed.length) {
        this.audit.append('_unauthenticated', 'request.delegation_refused', correlationId, { fields: claimed, tool: typeof req.tool === 'string' ? req.tool.slice(0, 64) : undefined }, this.now());
        return this.deny(correlationId, 'DELEGATION_UNSUPPORTED', `Delegation is not supported: requests cannot act on behalf of another agent or principal (field ${claimed.join(', ')})`);
      }
      this.housekeeping();
      let size = 0;
      try { size = JSON.stringify(req.args ?? null).length; } catch { size = Infinity; }
      // Checked BEFORE the stored outcome of an earlier request can be returned
      let call: AgentCall;
      try { call = await this.admittedDurably(() => Firewall.correlation.run(correlationId, () => this.admitted(req?.apiKey, 'submit', () => PAYLOAD.submit(req), from))); } catch (e) {
        if (e instanceof CredentialRefused) return this.deny(correlationId, e.code, e.message, 'high', typeof req.tool === 'string' ? req.tool : undefined);
        if (!(e instanceof AifError) || e.code !== 'UNAUTHENTICATED') throw e;
        this.audit.append('_unauthenticated', 'auth.failed', correlationId, { tool: String(req?.tool).slice(0, 80), keyFingerprint: sha256(String(req?.apiKey)).slice(0, 12) }, this.now());
        return this.deny(correlationId, 'UNAUTHENTICATED', 'Agent credentials are missing, invalid or revoked');
      }
      const agent = this.registry.agents.get(call.agentId)!;
      if (call.sessionId !== req.sessionId) {
        this.audit.append(agent.orgId, 'agent.credential.refused', correlationId, { agentId: agent.id, credentialId: call.credentialId, code: 'CREDENTIAL_SESSION_MISMATCH', tool: String(req.tool).slice(0, 80), sessionId: String(req.sessionId).slice(0, 64) }, this.now());
        return this.deny(correlationId, 'CREDENTIAL_SESSION_MISMATCH', 'This credential was issued for another session', 'high');
      }
      // Session 2: an identical retry of a COMPLETED logical request returns the ORIGINAL stored outcome; nothing executes again.
      const rid0 = stableRequestId(agent.id, req.requestId, req.idempotencyKey);
      if (typeof rid0 === 'string' && REQUEST_ID_RE.test(rid0) && size <= MAX_REQUEST_BYTES && req.args && typeof req.args === 'object') {
        const j = this.backend.intents.journal.get(agent.orgId, journalId(this.backend.intents.journal, agent.orgId, agent.id, rid0));
        const sess = this.registry.sessions.get(req.sessionId);
        const sig = String(req.tool) + ':' + hashOf(req.args);
        if (j && j.state === 'COMPLETED' && j.agentId === agent.id && j.opHash === opHash(String(req.tool), req.args) && sess && sess.agentId === agent.id && agent.status === 'active' && call.tools.has(String(req.tool))
            && !this.containment.rateExceeded(agent.id, this.now(), agent.limits.perMinute ?? this.o.rateLimitPerMinute) && !this.containment.loopDetected(agent.id, sig, this.now())) {
          this.backend.tx(() => this.containment.recordCall(agent.id, sig, this.now()));   // replays count toward rate and loop containment
          return await this.answerAgain(agent, call, sess, req, j, rid0, correlationId);
        }
      }
      const pol = this.policies.current(agent.orgId);
      const insp = size > MAX_REQUEST_BYTES
        ? this.rejectOversize(agent, req, pol.version)
        : await this.inspect({ agent, call, session: this.registry.sessions.get(req.sessionId), tool: req.tool, args: req.args, idempotencyKey: req.idempotencyKey, approvalId: req.approvalId, requestId: req.requestId, rules: pol.rules, policyVersion: pol.version });
      return await this.commit(req, insp, correlationId);
    } catch (e) {
      return this.failClosed(correlationId, req, e);
    }
  }

  /**
   * IDM-6: that a request was carried out is always said, so that nobody tries again. Its stored ANSWER gets no more trust than a new one would get today:
   * it is withheld where the same call would be refused, or would wait for a person who has not approved this very call, or when it was obtained for another
   * person; it is hidden by the rules of today; and what is untrusted today marks the session that reads it.
   */
  private async answerAgain(agent: AgentRecord, call: AgentCall, sess: SessionRecord, req: ProtectedRequest, j: IntentEntry, rid0: string, correlationId: string): Promise<Outcome> {
    const org = agent.orgId, pol = this.policies.current(org);
    const today = await this.inspect({ agent, call, session: sess, tool: req.tool, args: req.args, idempotencyKey: req.idempotencyKey, requestId: req.requestId, rules: pol.rules, policyVersion: pol.version, replay: true });
    const ex = j.executionId ? this.executions.get(j.executionId) : undefined, op = j.executionId ? this.executions.operationOf(j.executionId) : undefined;
    const first = this.registry.sessions.get(ex?.sessionId ?? op?.sessionId ?? ''), approved = !!(ex?.approvalId ?? op?.approvalId);
    const why = [...new Set([...today.blockedBy, ...(approved ? [] : today.heldBy), ...(!first ? ['ORIGIN_UNKNOWN'] : first.userId !== sess.userId ? ['OTHER_PERSON'] : [])].filter((c) => !ABOUT_REPEATING.has(c)))];
    const spec = this.registry.tool(org, String(req.tool)); let result: unknown;
    if (!why.length && spec) {
      const terms = termsOf(this.dlpPolicyOf(org)); result = redactTerms(spec.resultRedaction === 'none' ? j.outcome : redactValue(j.outcome).value, terms).value;
      const source = this.foreign(spec, j.outcome);
      if (source !== undefined && !sess.taintSources.includes(source)) await this.backend.txDurable(() => this.ingestContent(org, sess.id, { source, trust: 'UNTRUSTED_EXTERNAL', text: JSON.stringify(j.outcome) ?? '' }, correlationId));
    }
    this.audit.append(org, 'request.replayed', correlationId, { agentId: agent.id, tool: String(req.tool).slice(0, 80), requestId: j.requestId, executionId: j.executionId, ...(why.length ? { withheld: why.join() } : {}) }, this.now());
    return { decision: 'ALLOW', status: 'EXECUTED', correlationId, risk: 'LOW', reasons: ['REQUEST_REPLAYED: identical retry of a completed request; the stored outcome is returned and nothing was executed again', ...(why.length ? [`The answer is withheld: today's rules do not let it through (${why.join(', ')})`] : [])], findings: [],
      result, executionState: 'SUCCEEDED', explanation: `Request ${rid0} already completed; ${why.length ? 'its answer is withheld' : 'returning its stored outcome'}.` };
  }
  /** C1, AUD-7: where in an answer words of strangers stand. Undefined: nowhere, as far as AIF can tell. */
  private foreign(spec: ToolSpec, answer: unknown): string | undefined {
    const wrote = spec.outputTrust !== 'TRUSTED_SYSTEM' && spec.outputTrust !== 'OWNER' ? '' : sentenceIn(answer, spec.trustedText);      // a trusted system repeats what strangers wrote into it
    return wrote === undefined ? undefined : `tool:${spec.name}${wrote ? `#${wrote}` : ''}`;
  }

  /** Verifies the execution token (signature, expiry, replay, revocation, exact args) then calls the adapter. */
  async execute(execToken: string, args: Record<string, unknown>, correlationId = this.cid()): Promise<Outcome> {
    const tried: string[] = [], r = await runClosed('aif', tried, () => this.executeInside(execToken, args, correlationId));
    this.watched(tried, correlationId, () => { const t = this.kr.verifyToken<ExecClaims>(execToken); return t.ok ? t.claims.org : undefined; }); return r;
  }
  private async executeInside(execToken: string, args: Record<string, unknown>, correlationId: string): Promise<Outcome> {
    const blocked = this.restoreBlock(correlationId); if (blocked) return blocked;
    const vt = this.kr.verifyToken<ExecClaims>(execToken); const claims = vt.ok ? vt.claims : null;
    if (!claims || claims.v !== 1) {
      const why = vt.ok ? 'unsupported token version' : vt.reason;   // e.g. TOKEN_KEY_REVOKED, TOKEN_UNKNOWN_KEY (never key material)
      this.audit.append('_unauthenticated', 'exec.rejected', correlationId, { code: 'TOKEN_INVALID', why }, this.now());
      return this.deny(correlationId, 'TOKEN_INVALID', `Execution token is invalid (${why})`);
    }
    const org = claims.org; const now = this.now();
    const refuse = (code: string, detail: string, sev: Severity = 'high'): Outcome => {
      this.audit.append(org, 'exec.rejected', correlationId, { agentId: claims.agent, tool: claims.tool, code, detail }, now);
      return this.deny(correlationId, code, detail, sev, claims.tool, claims.rk);
    };
    try {
      if (claims.exp <= now) return refuse('TOKEN_EXPIRED', 'Execution token expired', 'low');
      const rec = this.executions.get(claims.jti);
      if (!rec || rec.orgId !== org) return refuse('TOKEN_UNKNOWN', 'Execution token is not known to this firewall (issued elsewhere, before a restart, or already pruned)');
      if (rec.state !== 'PENDING') return refuse('TOKEN_REPLAYED', 'Execution token was already used');
      // Completion C6 (criterion 4, finding P-8): the token must match the STORED authorization record, not only its own claims.
      if (rec.tool !== claims.tool || rec.argsHash !== claims.argsHash || rec.agentId !== claims.agent || rec.sessionId !== claims.session)
        return refuse('TOKEN_RECORD_MISMATCH', 'Execution token does not match the stored authorization record', 'critical');
      // Session 2 (P-9): the human principal is the AUTHENTICATED user who opened the session; it is bound into the token and
      // re-checked against the stored session and the user directory (an agent cannot invent, swap or keep a removed principal).
      const sess = this.registry.sessions.get(rec.sessionId);
      const principal = sess ? this.registry.users.get(sess.userId) : undefined;
      if (!sess || claims.hp !== sess.userId || !principal || principal.orgId !== org || this.backend.auth?.credential?.(sess.userId)?.disabledAt !== undefined)
        return refuse('PRINCIPAL_INVALID', 'The human principal bound to this authorization is missing, changed, disabled or belongs to another organization', 'critical');
      // Session 2: the authorization was issued under a specific intent-contract version; an amendment since then voids it.
      if (rec.sideEffecting && (this.backend.intents.getContract(rec.sessionId)?.version) !== claims.cv)
        return refuse('INTENT_CONTRACT_CHANGED', 'The session intent contract changed after this authorization; request a new authorization', 'medium');
      const agent = this.registry.agents.get(claims.agent);
      if (!agent || agent.status !== 'active' || agent.epoch !== claims.epoch) return refuse('TOKEN_REVOKED', 'Agent credentials were suspended, rotated or revoked since authorization');
      if (this.registry.orgs.get(org)?.suspended) return refuse('ORG_SUSPENDED', 'Organization-wide kill switch is active');
      if (hashOf(args) !== claims.argsHash) return refuse('ARGS_MISMATCH', 'Arguments differ from the authorized operation');
      const spec = this.registry.tool(org, claims.tool);
      if (!spec || spec.adapter !== claims.aud) return refuse('AUDIENCE_MISMATCH', 'Token audience does not match the tool adapter');
      const adapter = this.adapters.get(spec.adapter);
      if (!adapter || adapter.mode === 'unconfigured') {
        // nothing was sent, so this is a definitive FAILED and the reservation can be released
        this.backend.tx(() => { if (this.executions.transition(claims.jti, 'FAILED', ['PENDING'], now, 'integration unavailable; nothing was sent', true)) this.releaseSpendFor(rec); });
        return refuse('INTEGRATION_UNAVAILABLE', `Integration '${spec.adapter}' is not configured; refusing to execute (fail closed)`, 'medium');
      }

      // The single atomic step that grants the right to call the adapter (PENDING -> EXECUTING). Exactly one caller wins,
      // across processes too. The credential / kill-switch state is re-verified INSIDE the same transaction, so a
      // suspension committed by another process cannot slip in between the check above and the consumption of the token.
      // Session 3 (criteria 10, 12): adapter breaker. Repeated failed/UNKNOWN executions against one adapter mean it is
      // misbehaving (possibly half-applying effects): stop dispatching to it until the window passes. Durable counters (shared
      // by processes on one database). Reserved subject namespace "adapter:<org>" (never an agent id).
      if (rec.sideEffecting && this.backend.counters.count(`adapter:${org}`, 'sig', `failure:${spec.adapter}`, now - this.o.breakerWindowMs) >= this.o.adapterFailureThreshold) {
        this.backend.tx(() => { if (this.executions.transition(claims.jti, 'FAILED', ['PENDING'], now, 'adapter breaker open; nothing was sent', true)) this.releaseSpendFor(rec); });
        return refuse('ADAPTER_BREAKER_OPEN', `Integration '${spec.adapter}' failed repeatedly; dispatch is suspended for this window (nothing was sent)`, 'high');
      }
      // a payment that was authorized before its tool had to say what identifies one (or is not on record) never starts
      const unnamed = isPayment(spec) ? contractProblem(spec) ?? (this.executions.operationOf(claims.jti) ? undefined : `'${spec.name}' has no record of this payment`) : undefined;
      if (unnamed) {
        this.backend.tx(() => { if (this.executions.transition(claims.jti, 'FAILED', ['PENDING'], now, 'the payment has no valid identity; nothing was sent', true)) this.releaseSpendFor(rec); });
        return refuse('PAYMENT_IDENTITY_MISSING', unnamed, 'medium');
      }
      let operation: ReturnType<LedgerPort['operationOf']>;
      const stableKeyFor = () => operation?.providerKey ?? (claims.rid ? idempotencyKeyFor(org, claims.rid, claims.oph!) : undefined);   // an operation keeps its key whatever the request is called
      const begun = await this.backend.txDurable(() => {   // S3: group commit; the adapter is called only after this is durable
        const a2 = this.registry.agents.get(claims.agent); const o2 = this.registry.orgs.get(org);
        if (!a2 || a2.status !== 'active' || a2.epoch !== claims.epoch || !o2 || o2.suspended) return 'agent_changed' as const;
        if (!this.creds.inForce(claims.crd, claims.session)) return 'credential' as const;
        const b = this.executions.begin(claims.jti, now);
        if (b !== 'ok') return b;
        operation = isOperation(spec) ? this.executions.operationOf(claims.jti) : undefined;
        if (!claims.rid) return b;
        // Completion C4 (R17RD E3, single-node form): the dispatch compare-and-set for the logical request, in the SAME
        // transaction as consuming the token. At most one dispatch per (org, requestId), ever; a conflict rolls back the begin.
        const d = this.backend.intents.journal.dispatch({ orgId: org, requestId: claims.rid, opHash: claims.oph!, opHashVersion: OP_HASH_VERSION, executionId: claims.jti, agentId: agent.id,
          idemKey: stableKeyFor()!, providerClass: this.effectiveProviderClass(adapter), createdAt: now });
        if (!d.ok) throw new DispatchRefused(d.code);
        return b;
      });
      if (begun === 'agent_changed') return refuse('TOKEN_REVOKED', 'Agent credentials or organization state changed since authorization');
      if (begun === 'credential') return refuse('CREDENTIAL_NOT_IN_FORCE', 'The credential behind this authorization was revoked, or has expired');
      if (begun !== 'ok') return refuse(begun === 'replayed' ? 'TOKEN_REPLAYED' : begun === 'expired' ? 'TOKEN_EXPIRED' : 'TOKEN_UNKNOWN', begun === 'replayed' ? 'Execution token was already used' : 'Execution token cannot be used');

      const ac = new AbortController();
      const stableKey = stableKeyFor();
      const net = adapter.mode === 'live' ? guardFor(adapter.name, adapter.network) : undefined;   // C9: a live adapter reaches only what it declared or egress.ts validated
      const guarded = <T>(fn: () => T): T => (net ? runGuarded(net, fn) : outside(fn));
      const call: Promise<unknown> = Promise.resolve().then(() => guarded(() => adapter.execute(spec.name, args, { orgId: org, agentId: agent.id, correlationId, executionId: claims.jti, idempotencyKey: operation ? stableKey : claims.idem, requestId: claims.rid, stableIdempotencyKey: stableKey, signal: ac.signal })));
      let timedOut = false; let result: unknown; let failure: Error | undefined; let stopped: string | undefined;
      // AUD-9: a person may stop the agent while the call is under way. The connection is then cut at once; what the provider had already accepted stays UNKNOWN.
      const stop = () => (stopped ??= this.stoppedSince(claims));
      try {
        result = await withTimeout(call, this.o.adapterTimeoutMs, () => { timedOut = true; ac.abort(); }, () => { const why = stop(); if (why) ac.abort(); return why; });
        if (net?.refused.length) throw new Error(`EGRESS_UNDECLARED: the adapter tried to reach ${net.refused[0]}, which it did not declare`);   // even when it hid the error
        if (!adapter.validateResult(result)) throw new Error('adapter result failed validation');
      } catch (e) { failure = e as Error; }

      if (failure) {
        if (net?.refused.length) {
          this.audit.append(org, 'egress.refused', correlationId, { agentId: agent.id, tool: spec.name, adapter: adapter.name, executionId: claims.jti, targets: net.refused.slice(0, 10) }, this.now());
          this.raiseIncident(org, 'CONNECTOR_VIOLATION', 'high', undefined, claims.session, correlationId, `Integration '${adapter.name}' tried something it is not allowed to do during '${spec.name}': ${net.refused[0]}. It was refused. Check the integration; the agent (${agent.id}) is not suspended for it.`);;
        }
        // Only a read (no side effects by definition) or an explicit AdapterRejected PROVES nothing happened.
        // A timeout, a dropped connection or an unparseable reply does NOT: the operation may have completed.
        const definitive = failure instanceof AdapterRejected || !rec.sideEffecting;
        const st: ExecState = definitive ? 'FAILED' : 'UNKNOWN';
        const msg = String(failure.message).slice(0, 200);
        this.backend.tx(() => {      // state change, reservation handling, audit and incident are ONE unit
          if (rec.sideEffecting) this.backend.counters.record(`adapter:${org}`, 'sig', `failure:${spec.adapter}`, this.now());   // S3: adapter breaker
          this.executions.transition(claims.jti, st, ['EXECUTING'], this.now(), msg);
          if (claims.rid) this.backend.intents.journal.settle(org, claims.rid, st === 'FAILED' ? 'FAILED' : 'UNKNOWN', ['DISPATCHED'], this.now(), msg);
          if (st === 'FAILED') this.releaseSpendFor(rec);                                   // UNKNOWN keeps the reservation
          this.audit.append(org, 'execution', correlationId, { agentId: agent.id, tool: spec.name, status: 'FAILED_CLOSED', executionState: st, timedOut, ...(stopped ? { stoppedBy: stopped } : {}), error: msg, executionId: claims.jti, approvalId: claims.apr }, this.now());
          if (st === 'UNKNOWN') this.raiseIncident(org, 'EXECUTION_UNKNOWN', 'high', agent.id, claims.session, correlationId,
            `Outcome of '${spec.name}' is UNKNOWN (${timedOut ? 'adapter timeout' : msg}). Spend and idempotency key stay reserved and identical operations are blocked until an administrator reconciles execution ${claims.jti}.`);
        });
        if (timedOut || stopped) this.watchLateResult(call, adapter, claims, spec, correlationId);
        return {
          decision: 'ALLOW', status: 'FAILED_CLOSED', correlationId, risk: claims.rk, findings: stopped ? [{ code: 'STOPPED_DURING_CALL', severity: 'high', detail: stopped }] : [], executionState: st,
          reasons: [st === 'UNKNOWN' ? 'Outcome unknown: the operation may or may not have happened' : 'Integration failed before any side effect; no fallback path was taken'],
          explanation: st === 'UNKNOWN'
            ? `Execution of ${spec.name} did not complete (${timedOut ? 'timeout' : msg}). The operation may STILL have happened downstream; it was NOT retried, and identical requests are blocked until reconciled (execution ${claims.jti}).`
            : `Execution of ${spec.name} failed (${msg}) with no side effect. It was NOT retried or routed around the firewall.`,
        };
      }

      // Completion C2 (criterion 8, finding P-18): structure-preserving redaction before the result reaches the agent.
      // Session 3: computed FIRST (pure), so that (a) the stored outcome is exactly what is delivered (D-S3-2: a replay used
      // to return the outcome without org-term redaction) and (b) the redaction record commits in the SAME durable transaction
      // as the settle (criterion 13: one durable step instead of two; and settle + its redaction record are now atomic).
      let delivered = result; let red: ReturnType<typeof redactValue> | undefined;
      if (spec.resultRedaction !== 'none') {
        red = redactValue(result);
        const rt = redactTerms(red.value, termsOf(this.dlpPolicyOf(org)));
        delivered = rt.value; if (rt.redacted) { red.counts.ORG_TERM = rt.redacted; red.redacted += rt.redacted; }
      }
      await this.backend.txDurable(() => {   // S3: group commit; the result reaches the agent only after this is durable
        this.executions.transition(claims.jti, 'SUCCEEDED', ['EXECUTING', 'UNKNOWN'], this.now());
        if (claims.rid) this.backend.intents.journal.settle(org, claims.rid, 'COMPLETED', ['DISPATCHED', 'UNKNOWN'], this.now(), undefined, storableOutcome(delivered));
        if (operation) this.executions.operationAnswered(claims.jti, `${(JSON.stringify(red ? delivered : redactValue(result).value) ?? 'nothing').slice(0, 300)} (hash ${hashOf(result).slice(0, 16)})`);
        this.audit.append(org, 'execution', correlationId, { agentId: agent.id, tool: spec.name, status: 'EXECUTED', executionState: 'SUCCEEDED', adapterMode: adapter.mode, resultHash: hashOf(result), executionId: claims.jti, approvalId: claims.apr, requestId: claims.rid }, this.now());
        if (stop()) this.audit.append(org, 'execution.result_withheld', correlationId, { agentId: agent.id, tool: spec.name, executionId: claims.jti, stoppedBy: stopped }, this.now());
        if (red?.redacted) this.audit.append(org, 'execution.result_redacted', correlationId, { agentId: agent.id, tool: spec.name, executionId: claims.jti, counts: red.counts, redacted: red.redacted }, this.now());
      });
      // Completion C1 (criterion 1, finding P-4): tool output is untrusted unless the tool is explicitly labelled trusted.
      // (Scanned on the RAW result: injection detection must see what the provider actually returned.)
      const source = this.foreign(spec, result);
      if (source !== undefined)
        await this.backend.txDurable(() => this.ingestContent(org, claims.session, { source, trust: 'UNTRUSTED_EXTERNAL', text: JSON.stringify(result) ?? '' }, correlationId));
      if (stopped) return { decision: 'ALLOW', status: 'FAILED_CLOSED', correlationId, risk: claims.rk, findings: [{ code: 'STOPPED_DURING_CALL', severity: 'high', detail: stopped }], executionState: 'SUCCEEDED', reasons: [`The operation had already happened when this was stopped: ${stopped}`], explanation: `${spec.name} was completed by the outside system, but ${stopped} in the meantime. The result is kept from the agent (execution ${claims.jti}).` };
      return { decision: 'ALLOW', status: 'EXECUTED', correlationId, risk: claims.rk, reasons: ['Authorized and executed through a controlled adapter'], findings: [], result: delivered, executionState: 'SUCCEEDED', explanation: `Executed ${spec.name} via ${adapter.mode} adapter '${adapter.name}'.` };
    } catch (e) {
      if (e instanceof DispatchRefused) {
        // the begin() was rolled back with the transaction: settle the authorization as FAILED (nothing was sent)
        this.backend.tx(() => { const r = this.executions.get(claims.jti); if (r && this.executions.transition(claims.jti, 'FAILED', ['PENDING', 'EXECUTING'], this.now(), 'logical request already dispatched; nothing was sent', true)) this.releaseSpendFor(r); });
        return refuse(e.code, e.code === 'REQUEST_CONFLICT' ? 'This request id was already used for a different operation' : 'This logical request was already dispatched once; it is never re-dispatched (query its outcome instead)', 'high');
      }
      return this.failClosed(correlationId, { tool: claims.tool } as ProtectedRequest, e, org);
    }
  }

  /** Has a person (or AIF itself) stopped this agent, session or organization since the action was authorized? The ordinary end of a credential's few minutes is no stop. */
  private stoppedSince(c: ExecClaims): string | undefined {
    const o = this.registry.orgs.get(c.org), a = this.registry.agents.get(c.agent), s = this.registry.sessions.get(c.session); if (!o || o.suspended) return 'the kill switch was set';
    if (!a || a.status !== 'active' || a.epoch !== c.epoch) return 'the agent was suspended or its rights were withdrawn'; if (!s || s.taintSources.some((x) => x.startsWith('quarantine:'))) return 'the session was quarantined'; return this.creds.revokedFor(c.crd);
  }
  /** A late adapter SUCCESS after our timeout is positive evidence the operation happened: record it. A late failure proves nothing and stays UNKNOWN. */
  private watchLateResult(call: Promise<unknown>, adapter: Adapter, claims: ExecClaims, spec: ToolSpec, correlationId: string): void {
    call.then((late) => {
      if (!adapter.validateResult(late)) return;
      this.backend.tx(() => {
        if (this.executions.transition(claims.jti, 'SUCCEEDED', ['UNKNOWN'], this.now(), 'adapter completed after the timeout')) {
          if (claims.rid) this.backend.intents.journal.settle(claims.org, claims.rid, 'COMPLETED', ['UNKNOWN'], this.now(), 'adapter completed after the timeout');
          this.audit.append(claims.org, 'execution.late_result', correlationId, { agentId: claims.agent, tool: spec.name, executionId: claims.jti, resultHash: hashOf(late), note: 'the operation DID complete after the timeout' }, this.now());
          return;
        }
        // B4-F4: an administrator already settled it. Positive evidence must never be discarded.
        const e = this.executions.get(claims.jti);
        if (e?.state === 'SUCCEEDED') {
          this.audit.append(claims.org, 'execution.late_result', correlationId, { agentId: claims.agent, tool: spec.name, executionId: claims.jti, resultHash: hashOf(late), note: 'late adapter success confirms the SUCCEEDED reconciliation' }, this.now());
        } else if (e?.state === 'FAILED') {
          // the money moved although a human recorded "did not happen": count it again (no limit check: it already happened),
          // record the contradiction and raise an incident. The ledger record stays terminal; reconcile downstream.
          if (e.amount !== undefined) this.containment.reserve(e.agentId, e.amount, e.authorizedAt);
          this.executions.moveOperation(e.id, 'DONE', this.now());      // from now on another one is a repeat, and a person is asked
          this.audit.append(claims.org, 'execution.late_result_conflict', correlationId, { agentId: claims.agent, tool: spec.name, executionId: claims.jti, resultHash: hashOf(late), resolution: e.detail, amountRecounted: e.amount, note: 'the adapter reported SUCCESS after the execution was resolved as FAILED' }, this.now());
          this.raiseIncident(claims.org, 'EXECUTION_RESOLUTION_CONFLICT', 'high', claims.agent, claims.session, correlationId,
            `Execution ${claims.jti} of '${spec.name}' was resolved as FAILED, but the adapter later reported success: the operation probably happened. Its amount is counted against the daily limit again; reconcile downstream (possible duplicate if it was retried).`);
        }
      });
    }).catch(() => { /* a late failure is not evidence either way */ });
  }

  /**
   * Housekeeping, safe to call at any time: (1) authorizations whose token expired unused are FAILED and their
   * spend reservation is released; (2) executions stuck in EXECUTING (their runner is gone) become UNKNOWN;
   * (3) old finished records are pruned. Returns the number of executions recovered to UNKNOWN.
   */
  recoverExecutions(): number {
    if (this.backend.restoreState?.().blocked) return 0;      // a database awaiting restore recovery is not touched (postRestoreLockdown does this)
    const now = this.now();
    this.housekeeping();
    const n = this.backend.tx(() => {    // flipping to UNKNOWN and recording it happen together
      const stale = this.executions.recoverStale(now - (this.staleMs ?? 2 * this.o.adapterTimeoutMs + 5_000), now);
      for (const e of stale) {
        this.audit.append(e.orgId, 'execution.recovered', e.correlationId, { agentId: e.agentId, tool: e.tool, executionId: e.id, note: 'runner stopped before the outcome was recorded; outcome UNKNOWN' }, now);
        this.raiseIncident(e.orgId, 'EXECUTION_RECOVERED', 'high', e.agentId, e.sessionId, e.correlationId, `Execution ${e.id} of '${e.tool}' was interrupted; its outcome is UNKNOWN and needs reconciliation.`);
      }
      return stale.length;
    });
    this.executions.prune(now, 24 * 3_600_000);
    return n;
  }
  private lastPrune = 0;
  private housekeeping(): void {
    const now = this.now();
    if (now - this.lastPrune > 60_000) { this.lastPrune = now; this.backend.tx(() => { this.executions.prune(now, 24 * 3_600_000); this.containment.pruneCounters(now); this.backend.credentials.prune(now); this.backend.outgoing.prune(now - KEEP_MS); this.backend.notices.prune(now - NOTICE_KEEP_MS); }); void this.recoverNotices(); }
    if (!this.executions.hasExpiredPending(now)) return;               // cheap read first: no write transaction on the hot path
    this.backend.tx(() => {                                             // reaping and releasing each reservation are ONE unit: a crash between them must not leak spend
      for (const e of this.executions.expirePending(now)) {
        this.releaseSpendFor(e);
        this.audit.append(e.orgId, 'execution.expired', e.correlationId, { agentId: e.agentId, tool: e.tool, executionId: e.id, note: 'authorization expired unused; spend reservation released (idempotency key stays consumed)' }, now);
      }
    });
  }
  private releaseSpendFor(e: { agentId: string; amount?: number; authorizedAt: number }): void { if (e.amount !== undefined) this.containment.release(e.agentId, e.amount, e.authorizedAt); }

  /* ======================= trusted-backend API (owner application, not agent-reachable) ======================= */

  openSession(p: { orgId: string; agentId: string; userId: string; instruction: string; scopeTools?: string[]; intentContract?: unknown }): SessionRecord {
    const contract = p.intentContract === undefined ? undefined : validateContract(p.intentContract);     // validated BEFORE anything is written
    // Session 2 (P-9): the session's principal is a real user of the organization (the identity boundary for attribution)
    const u = this.registry.users.get(p.userId);
    if (!u || u.orgId !== p.orgId) throw new AifError('INVALID', 'the session principal must be a user of the organization');
    if (contract) checkVouches(contract, this.now(), (t) => this.registry.tool(p.orgId, t)?.kind);
    return this.backend.tx(() => {
      const { intentContract: _c, ...rest } = p;
      const s = this.registry.openSession({ ...rest, ttlMs: this.o.sessionTtlMs }, this.now());
      let contractHash: string | undefined;
      if (contract) { contractHash = hashOf(contract); if (!this.backend.intents.putContract({ sessionId: s.id, orgId: p.orgId, version: 1, contract, contractHash, updatedBy: p.userId, updatedAt: this.now() }, 0)) throw new AifError('CONFLICT', 'intent contract already exists'); }
      this.audit.append(p.orgId, 'session.opened', s.id, { agentId: p.agentId, userId: p.userId, sessionId: s.id, instructionHash: hashOf(p.instruction), scopeTools: p.scopeTools, intentContract: contract, intentContractHash: contractHash, intentContractVersion: contract ? 1 : undefined }, this.now());
      return s;
    });
  }
  /** Completion C3 (criterion 2): the ONLY way to change a session's intent: an authenticated owner amendment, version-checked and audited. */
  amendIntentContract(userId: string, orgId: string, sessionId: string, raw: unknown, expectedVersion: number): StoredContract {
    this.guard(userId, orgId, 'session:open');
    const contract: IntentContract = validateContract(raw); checkVouches(contract, this.now(), (t) => this.registry.tool(orgId, t)?.kind);
    return this.backend.tx(() => {
      const s = this.registry.sessions.get(sessionId);
      if (!s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
      const next: StoredContract = { sessionId, orgId, version: expectedVersion + 1, contract, contractHash: hashOf(contract), updatedBy: userId, updatedAt: this.now() };
      if (!this.backend.intents.putContract(next, expectedVersion)) throw new AifError('CONFLICT', 'intent contract version changed; reload and retry');
      this.adminAudit(orgId, 'session.intent_amended', { by: userId, sessionId, version: next.version, intentContract: contract, intentContractHash: next.contractHash });
      return next;
    });
  }
  private dlpPolicyOf(orgId: string): DlpPolicy { return this.backend.dlpPolicies.get(orgId)?.policy ?? DEFAULT_DLP_POLICY; }
  /** Session 2 (P-15): read and change the organization's DLP policy (versioned, audited; counts never values). */
  dlpPolicy(userId: string, orgId: string) { this.guard(userId, orgId, 'policy:read'); return this.backend.dlpPolicies.get(orgId) ?? { version: 0, policy: DEFAULT_DLP_POLICY }; }
  setDlpPolicy(userId: string, orgId: string, raw: unknown, expectedVersion: number) {
    this.guard(userId, orgId, 'policy:write');
    let pol: DlpPolicy; try { pol = validateDlpPolicy(raw); } catch (e) { throw new AifError('INVALID', (e as Error).message); }
    return this.backend.tx(() => {
      if (!this.backend.dlpPolicies.put(orgId, pol, expectedVersion, userId, this.now())) throw new AifError('CONFLICT', 'DLP policy version changed; reload and retry');
      this.adminAudit(orgId, 'admin.dlp_policy.changed', { by: userId, version: expectedVersion + 1, piiInWrites: pol.piiInWrites, piiOutbound: pol.piiOutbound, termCount: pol.terms.length, termsHash: hashOf(pol.terms), patternCount: pol.patterns?.length ?? 0, patternsHash: hashOf(pol.patterns ?? []) });
      return this.backend.dlpPolicies.get(orgId)!;
    });
  }
  /** Session 2: the organization's execution intent journal (administrators with execution:read). */
  listIntents(userId: string, orgId: string, state?: 'DISPATCHED' | 'COMPLETED' | 'FAILED' | 'UNKNOWN') {
    this.guard(userId, orgId, 'execution:read');
    return this.backend.intents.journal.list(orgId, state).map(({ idemKey: _k, ...e }) => e);
  }
  /** Session 2 (MCP discovery): the tools THIS agent may call in THIS session (grants, intersected with the session scope). */
  agentToolCatalog(apiKey: unknown, sessionId: string, from?: string): ToolSpec[] {
    const { a, covers, call } = this.agentFor(apiKey, 'catalog', { sessionId }, from);
    const s = this.registry.sessions.get(sessionId);
    if (!s || !covers(sessionId) || s.agentId !== a.id || s.orgId !== a.orgId) throw new AifError('NOT_FOUND', 'session');
    return Object.keys(a.grants).filter((t) => call.tools.has(t) && (!s.scopeTools || s.scopeTools.includes(t))).map((t) => this.registry.tool(a.orgId, t)).filter((t): t is ToolSpec => !!t);
  }
  /** Session 2: an agent reads the state (and stored outcome) of ITS OWN logical request only. */
  agentRequestStatus(apiKey: unknown, requestId: string) {
    const { a, covers } = this.agentFor(apiKey, 'request', { requestId });
    const j = this.backend.intents.journal.get(a.orgId, journalId(this.backend.intents.journal, a.orgId, a.id, String(requestId)));
    if (!j || j.agentId !== a.id || !covers(this.executions.get(j.executionId)?.sessionId)) throw new AifError('NOT_FOUND', 'request');
    return { requestId: j.requestId, state: j.state, executionId: j.executionId, createdAt: j.createdAt, updatedAt: j.updatedAt };      // not the answer: that has one way out, the identical request, where today's rules are checked (IDM-6)
  }
  intentContract(userId: string, orgId: string, sessionId: string): StoredContract | undefined {
    this.guard(userId, orgId, 'session:open');
    const c = this.backend.intents.getContract(sessionId); return c && c.orgId === orgId ? c : undefined;
  }
  /** Register content entering an agent session. Untrusted content taints the session; the agent cannot clear taint. */
  ingestContent(orgId: string, sessionId: string, c: { source: string; trust: Trust; text: string }, correlationId = this.cid()): InjectionReport {
    const s = this.registry.sessions.get(sessionId);
    if (!s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
    return this.backend.tx(() => {      // taint, incident and provenance record are ONE unit (the agent must never see content whose taint was not recorded)
      let report: InjectionReport = { suspected: false, score: 0, signals: [] };
      if (c.trust === 'UNTRUSTED_EXTERNAL') {
        report = detectInjection(c.text);
        this.registry.taintSession(s.id, c.source, report.suspected);
        if (report.suspected) this.raiseIncident(orgId, 'PROMPT_INJECTION_CONTENT', 'high', s.agentId, s.id, correlationId,
          `Instruction-like content from ${c.source} (signals: ${report.signals.join(', ')})`);
      }
      this.audit.append(orgId, 'provenance.ingest', correlationId, {
        agentId: s.agentId, sessionId: s.id, source: c.source, trust: c.trust, contentHash: sha256(c.text), injectionSignals: report.signals, injectionScore: report.score,
      }, this.now());
      return report;
    });
  }

  /* ======================= administrator API (RBAC-guarded, audited) ======================= */

  private guard(userId: string, orgId: string, perm: Permission) {
    try { return this.registry.assertCan(userId, orgId, perm); } catch (e) {
      if (this.registry.orgs.has(orgId)) this.audit.append(orgId, 'admin.denied', this.cid(), { by: userId, permission: perm }, this.now());
      throw e;
    }
  }
  private adminAudit(orgId: string, type: string, data: Record<string, unknown>): void { this.audit.append(orgId, type, this.cid(), data, this.now()); }

  /**
   * Session 2 (P-22, P-24): conservative classification. A tool whose NAME indicates IAM/infrastructure, money movement or
   * deletion cannot be registered below the matching kind; and a re-registration that LOOSENS an existing tool (lower kind,
   * trusted output, redaction off, amount field removed) needs a SECOND, distinct administrator of the same organization.
   */
  registerTool(userId: string, orgId: string, spec: ToolSpec, opts: { loosenApprovedBy?: string } = {}): ToolSpec {
    this.guard(userId, orgId, 'integration:manage');
    const floor = minimumKindFor(String(spec?.name ?? ''));
    if (floor && KIND_RANK[spec.kind] !== undefined && KIND_RANK[spec.kind] < KIND_RANK[floor])
      throw new AifError('INVALID', `CLASSIFICATION_TOO_LOW: '${spec.name}' looks like a ${floor} operation; register it as '${floor}' or a higher-impact kind`);
    const open = spec && spec.params && typeof spec.params === 'object' ? undeclaredAtRegistration(spec) : [];
    if (open.length) throw new AifError('INVALID', `DESTINATION_UNDECLARED: '${spec.name}': ${open.join('; ')}. Name the field in destinationField or urlFields, set fixedDestination, or list it in notDestinations when it is only data`);
    if (spec?.params && typeof spec.params === 'object') checkOperation(spec);      // before it is compared with the earlier one
    const prev = this.registry.tool(orgId, spec?.name);
    const loosening = prev ? loosens(prev, spec) : [];
    if (loosening.length) {
      const by = opts.loosenApprovedBy;
      if (!by || by === userId) throw new AifError('CONFLICT', `CLASSIFICATION_DOWNGRADE: re-registering '${spec.name}' loosens it (${loosening.join(', ')}); a second administrator must approve (loosenApprovedBy)`);
      this.guard(by, orgId, 'integration:manage');
    }
    return this.backend.tx(() => {
      const s = this.registry.registerTool(orgId, spec); this.fileOperations(orgId, s);
      this.adminAudit(orgId, 'admin.tool.registered', { by: userId, tool: s.name, kind: s.kind, previousKind: prev?.kind, loosened: loosening.length ? loosening : undefined, loosenApprovedBy: loosening.length ? opts.loosenApprovedBy : undefined, operation: s.operation, ...(operationWarnings(s).length ? { warnings: operationWarnings(s) } : {}) });
      return s;
    });
  }
  /**
   * Session 2: the provider class used for policy is the one an OPERATOR attested for the adapter (default P4), never the
   * adapter's self-declaration alone. Effective class = the weaker of the two. Attestation is audited per organization.
   */
  attestProviderClass(adapterName: string, cls: ProviderClass, evidenceRef: string): void {
    if (!['P1', 'P2', 'P3', 'P4'].includes(cls) || typeof evidenceRef !== 'string' || !evidenceRef.trim()) throw new AifError('INVALID', 'provider attestation needs a class and an evidence reference');
    this.attested.set(adapterName, { cls, evidenceRef: evidenceRef.slice(0, 300) });
  }
  /** Session 2: attest ONLY what a verification run demonstrated (src/provider/verify.ts). */
  attestFromVerification(r: { adapter: string; verifiedClass: ProviderClass; at: number; checks: Array<{ name: string; passed: boolean }> }): ProviderClass {
    this.attestProviderClass(r.adapter, r.verifiedClass, `verification run at ${r.at}: ${r.checks.filter((c) => c.passed).map((c) => c.name).join(', ') || 'no capability demonstrated'}`);
    return r.verifiedClass;
  }
  /**
   * Session 2: reconcile UNKNOWN logical requests with providers that can be QUERIED (verified P1-P3). APPLIED -> settled
   * SUCCEEDED/COMPLETED. NOT_FOUND or no query support -> stays UNKNOWN (held) for a human: absence in a query is not proof
   * that a delayed request will never land. Never re-dispatches anything.
   */
  async reconcileUnknown(userId: string, orgId: string): Promise<Array<{ requestId: string; executionId: string; result: 'SETTLED_APPLIED' | 'HELD' }>> {
    this.guard(userId, orgId, 'execution:resolve');
    const out: Array<{ requestId: string; executionId: string; result: 'SETTLED_APPLIED' | 'HELD' }> = [];
    for (const j of this.backend.intents.journal.list(orgId, 'UNKNOWN')) {
      const rec = this.executions.get(j.executionId); const spec = rec && this.registry.tool(orgId, rec.tool); const ad = spec && this.adapters.get(spec.adapter);
      const cls = ad ? this.effectiveProviderClass(ad) : 'P4';
      const q = ad?.queryOutcome && cls !== 'P4' ? await ad.queryOutcome(j.idemKey).catch(() => 'UNKNOWN' as const) : 'UNKNOWN';
      if (q === 'APPLIED' && rec?.state === 'UNKNOWN') { this.resolveExecution(userId, orgId, j.executionId, 'SUCCEEDED', `reconciled: provider reports the request applied (class ${cls})`, { source: 'provider-api', reference: `query for key ${j.idemKey.slice(0, 16)}`, checkedAt: this.now() }); out.push({ requestId: j.requestId, executionId: j.executionId, result: 'SETTLED_APPLIED' }); }
      else { this.adminAudit(orgId, 'execution.reconcile_held', { by: userId, requestId: j.requestId, executionId: j.executionId, providerClass: cls, query: q }); out.push({ requestId: j.requestId, executionId: j.executionId, result: 'HELD' }); }
    }
    return out;
  }
  effectiveProviderClass(a: { name: string; providerClass?: ProviderClass }): ProviderClass {
    const att = this.attested.get(a.name)?.cls ?? 'P4'; const self = a.providerClass ?? 'P4';
    return att > self ? att : self;                                      // 'P4' > 'P1' lexically: the weaker class wins
  }
  registerAgent(userId: string, orgId: string, p: Parameters<DirectoryPort['registerAgent']>[1]): { agentId: string; apiKey: string } {
    this.guard(userId, orgId, 'agent:manage');
    return this.backend.tx(() => {
      const { agent, apiKey } = this.registry.registerAgent(orgId, p);
      this.registry.setKeyIssuedAt(agent.id, this.now());
      this.adminAudit(orgId, 'admin.agent.registered', { by: userId, agentId: agent.id, grants: Object.keys(p.grants) });
      return { agentId: agent.id, apiKey };
    });
  }
  private ownedAgent(orgId: string, agentId: string): AgentRecord {
    const a = this.registry.agents.get(agentId);
    if (!a || a.orgId !== orgId) throw new AifError('NOT_FOUND', 'agent');
    return a;
  }
  suspendAgent(userId: string, orgId: string, agentId: string, reason: string): void {
    this.guard(userId, orgId, 'agent:suspend');
    const a = this.ownedAgent(orgId, agentId);
    this.backend.tx(() => { this.suspendInternal(a); this.adminAudit(orgId, 'admin.agent.suspended', { by: userId, agentId, reason }); });
  }
  /**
   * Platform v1: quarantine ONE session. Tighten-only: it sets the same taint the injection detector sets, and it ends the
   * session's credentials: from then on the session can do nothing, not even read. The agent's OTHER sessions open at that time can no longer
   * change or send anything (INJECTION_SUSPECTED). There is no un-quarantine call: a human opens a new session.
   */
  quarantineSession(userId: string, orgId: string, sessionId: string, reason: string): void {
    this.guard(userId, orgId, 'agent:suspend');
    const s = this.registry.sessions.get(sessionId);
    if (!s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
    this.backend.tx(() => { this.registry.taintSession(sessionId, 'quarantine:' + String(reason).slice(0, 80), true); this.creds.end({ sessionId }, 'session quarantined'); this.adminAudit(orgId, 'admin.session.quarantined', { by: userId, sessionId, agentId: s.agentId, reason: String(reason).slice(0, 200) }); });
  }
  sessionCanAct(sessionId: string): boolean { const s = this.registry.sessions.get(sessionId), c = this.backend.intents.getContract(sessionId)?.contract; return !!s && !!c && (hasActionLimit(c) || !!s.scopeTools); }
  /** AUD-4: ends a session at once, so that a session opened afterwards starts clean. Sessions that were open together stay as they are. */
  endSession(userId: string, orgId: string, sessionId: string): void {
    this.guard(userId, orgId, 'session:open'); this.backend.tx(() => { this.registry.endSession(orgId, sessionId, this.now()); this.creds.end({ sessionId }, 'session ended'); this.adminAudit(orgId, 'session.ended', { by: userId, sessionId }); });
  }
  reinstateAgent(userId: string, orgId: string, agentId: string): void {
    this.guard(userId, orgId, 'agent:manage');
    const a = this.ownedAgent(orgId, agentId);
    if (a.status === 'revoked') throw new AifError('INVALID_STATE', 'revoked agents cannot be reinstated; register a new agent');
    this.backend.tx(() => { this.registry.setAgentStatus(agentId, 'active', false); this.adminAudit(orgId, 'admin.agent.reinstated', { by: userId, agentId }); });
  }
  revokeAgent(userId: string, orgId: string, agentId: string): void {
    this.guard(userId, orgId, 'agent:manage');
    this.ownedAgent(orgId, agentId);
    this.backend.tx(() => { this.registry.setAgentStatus(agentId, 'revoked', true); this.creds.end({ agentId }, 'agent revoked'); this.approvals.revokeOpen(orgId, agentId); this.adminAudit(orgId, 'admin.agent.revoked', { by: userId, agentId }); });
  }
  rotateAgentKey(userId: string, orgId: string, agentId: string): string {
    this.guard(userId, orgId, 'agent:manage');
    const ag = this.ownedAgent(orgId, agentId);
    return this.backend.tx(() => { const key = this.registry.rotateKey(ag); this.creds.end({ agentId }, 'agent key rotated'); this.registry.setKeyIssuedAt(agentId, this.now()); this.adminAudit(orgId, 'admin.agent.key_rotated', { by: userId, agentId }); return key; });
  }
  /** Makes a decoy value to plant in the organization's own data (src/canary.ts). Returned once; only its fingerprint and label are recorded. */
  createCanary(userId: string, orgId: string, label: string): { value: string; fingerprint: string } {
    this.guard(userId, orgId, 'integration:manage');
    if (typeof label !== 'string' || label.trim().length < 3 || label.length > 200) throw new AifError('INVALID', 'label: 3 to 200 characters that say where the decoy is planted');
    const value = makeCanary(this.key, orgId), fingerprint = canaryPrint(value);
    this.backend.tx(() => this.adminAudit(orgId, 'admin.canary.created', { by: userId, fingerprint, label })); return { value, fingerprint };
  }
  /** Emergency kill switch: every protected request and every outstanding token for the org stops working. */
  setKillSwitch(userId: string, orgId: string, on: boolean): void {
    this.guard(userId, orgId, 'killswitch');
    this.backend.tx(() => {
      this.registry.setOrgSuspended(orgId, on);
      const cancelled = on ? this.approvals.revokeOpen(orgId) : 0; const credentialsRevoked = on ? this.creds.end({ orgId }, 'kill switch') : 0;       // lifting it does not bring them back
      this.adminAudit(orgId, 'admin.killswitch', { by: userId, on, cancelledApprovals: cancelled, revoked: credentialsRevoked });
    });
  }
  publishPolicy(userId: string, orgId: string, rules: unknown, note: string) {
    this.guard(userId, orgId, 'policy:write');
    return this.backend.tx(() => {
      const v = this.policies.publish(orgId, rules, userId, note, this.now());
      this.adminAudit(orgId, 'admin.policy.published', { by: userId, version: v.version, policyHash: v.hash, note }); return v;
    });
  }
  /**
   * Batch 7.4: `expectedBindingHash` (optional for API compatibility; always sent by the dashboard) binds the decision to the
   * exact record the human reviewed: it must equal the stored bindingHash (immutable after creation), else APPROVAL_MISMATCH
   * and nothing changes. A refused decision (not found, wrong state, separation of duties, mismatch) is audited as
   * `approval.decision_refused` in its own transaction; that audit is best-effort and never masks the refusal itself.
   */
  decideApproval(userId: string, orgId: string, approvalId: string, decision: 'APPROVED' | 'REJECTED', reason: string, expectedBindingHash?: string, condition?: () => void): Approval {
    const approver = this.guard(userId, orgId, 'approval:decide');
    try {
      return this.backend.tx(() => {
        condition?.();                                                     // step-up (AdminAuth.stepUp): re-checked in the deciding transaction; throws to refuse
        if (expectedBindingHash !== undefined) {
          const cur = this.approvals.get(orgId, approvalId);
          if (!cur) throw new AifError('NOT_FOUND', 'approval');
          if (!safeEqual(cur.bindingHash, expectedBindingHash)) throw new AifError('APPROVAL_MISMATCH', 'the approval does not match the record that was reviewed');
        }
        const a = this.approvals.decide(approvalId, approver, decision, reason, this.now());
        this.adminAudit(orgId, 'approval.decided', { by: userId, approvalId, agentId: a.agentId, decision, reason, tool: a.tool, argsHash: hashOf(a.args) }); return a;
      });
    } catch (e) {
      if (e instanceof AifError && Firewall.DECISION_REFUSALS.has(e.code)) {
        try { this.backend.tx(() => this.adminAudit(orgId, 'approval.decision_refused', { by: userId, approvalId, decision, code: e.code, bound: expectedBindingHash !== undefined })); } catch { /* best-effort: the refusal stands */ }
      }
      throw e;
    }
  }
  private static readonly DECISION_REFUSALS = new Set(['NOT_FOUND', 'INVALID_STATE', 'SEPARATION_OF_DUTIES', 'APPROVAL_MISMATCH', 'STEP_UP_FAILED']);
  /**
   * C11: an approval may be decided after the agent's session ended. A person can then reopen that SAME session, until the approval
   * expires and only for the approved operation (inspect: SESSION_RESUMED). It is not a new session on purpose: the approval stays bound
   * to its session exactly as signed, and taint, intent contract, usage limits and quarantine cannot be left behind.
   */
  resumeForApproval(userId: string, orgId: string, approvalId: string, condition?: () => void): { approvalId: string; sessionId: string; agentId: string; expiresAt: number } {
    this.guard(userId, orgId, 'session:open');
    const no = (why: string): never => { throw new AifError('INVALID_STATE', why); };
    try {
      return this.backend.tx(() => {
        condition?.(); const now = this.now(); const a = this.approvals.get(orgId, approvalId); if (!a) throw new AifError('NOT_FOUND', 'approval');
        const v = this.approvals.validate(orgId, approvalId, { orgId, agentId: a.agentId, sessionId: a.sessionId, tool: a.tool, args: a.args, policyVersion: this.policies.current(orgId).version, after: a.summary.after }, now);
        if (!v.ok) return no(v.code === 'APPROVAL_MISMATCH' ? 'the policy changed since this was approved; it needs a new approval' : v.detail);
        const agent = this.registry.agents.get(a.agentId), s = this.registry.sessions.get(a.sessionId);
        if (!agent || !s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
        if (this.registry.orgs.get(orgId)!.suspended) no('the organization-wide kill switch is active');
        if (agent.status !== 'active') no(`the agent is ${agent.status}`);
        if (s.injectionSuspected) no('the session is quarantined or read a suspected injection; it cannot be reopened');
        const mark = RESUMED + approvalId, marked = s.taintSources.some((x) => x.startsWith(RESUMED));
        if (s.expiresAt > now && !marked) no('the session has not ended; the agent can use the approval now');
        const expiresAt = Math.max(s.expiresAt, a.expiresAt);
        if (!s.taintSources.includes(mark)) {
          this.registry.resumeSession(orgId, s.id, mark, a.expiresAt);
          this.adminAudit(orgId, 'session.resumed', { by: userId, approvalId, sessionId: s.id, agentId: a.agentId, tool: a.tool, expiresAt });
        }
        return { approvalId, sessionId: s.id, agentId: a.agentId, expiresAt };
      });
    } catch (e) {
      if (e instanceof AifError && Firewall.DECISION_REFUSALS.has(e.code)) try { this.backend.tx(() => this.adminAudit(orgId, 'session.resume_refused', { by: userId, approvalId, code: e.code, detail: e.message })); } catch { /* best-effort: the refusal stands */ }
      throw e;
    }
  }
  revokeApproval(userId: string, orgId: string, approvalId: string): boolean {
    this.guard(userId, orgId, 'approval:decide');
    return this.backend.tx(() => { const ok = this.approvals.revoke(orgId, approvalId); this.adminAudit(orgId, 'approval.revoked', { by: userId, approvalId, ok }); return ok; });
  }
  queryAudit(userId: string, orgId: string, f?: Parameters<AuditPort['query']>[1]) { this.guard(userId, orgId, 'audit:read'); return this.audit.query(orgId, f); }
  verifyAudit(userId: string, orgId: string) { this.guard(userId, orgId, 'audit:read'); return this.audit.verify(orgId); }
  /**
   * Session 2 (P-29): a signed audit checkpoint {orgId, seq, hash, at}. Store it OUTSIDE this host (the R17 CKP role):
   * verifyAuditCheckpoints() then detects truncation, deletion, modification, rollback to an older copy, and forged or
   * reordered checkpoints. TRUST BOUNDARY: the checkpoint is HMAC-signed with the same key as the chain, so whoever holds
   * that key AND the checkpoint store can forge both; this is detection against storage-only tampering, not immutability.
   */
  auditCheckpoint(userId: string, orgId: string): { orgId: string; seq: number; hash: string; at: number; sig: string } {
    // Creating a checkpoint appends to the audit log, so it is a write: AUDITOR (read-only) may verify but not create.
    this.guard(userId, orgId, 'integration:manage');
    const h = this.audit.head(orgId);
    if (!h) throw new AifError('NOT_FOUND', 'audit log is empty');
    const body = { v: 1, orgId, seq: h.seq, hash: h.hash, at: this.now() };
    const cp = { orgId, seq: h.seq, hash: h.hash, at: body.at, sig: this.kr.signCheckpoint(canonical(body)).sig };
    this.audit.append(orgId, 'audit.checkpoint', this.cid(), { by: userId, seq: h.seq, hash: h.hash }, this.now());
    return cp;
  }
  /** Session 3 (criterion 15): record a witness interaction (receipt or failure) in AIF's own audit. Write: integration:manage. */
  recordWitnessEvent(userId: string, orgId: string, data: Record<string, unknown>): void {
    this.guard(userId, orgId, 'integration:manage');
    this.audit.append(orgId, 'audit.witnessed', this.cid(), { by: userId, ...data }, this.now());
  }
  /** Session 3: the witness receipts AIF holds for this org (audit:read). */
  witnessReceipts(userId: string, orgId: string): any[] {
    this.guard(userId, orgId, 'audit:read');
    return this.audit.query(orgId, { type: 'audit.witnessed' }).map((e) => (e.data as any).receipt).filter(Boolean);
  }
  verifyAuditCheckpoints(userId: string, orgId: string, cps: Array<{ orgId: string; seq: number; hash: string; at: number; sig: string }>) {
    this.guard(userId, orgId, 'audit:read');
    const problems: string[] = [];
    const chain = this.audit.verify(orgId);
    if (!chain.ok) problems.push(`CHAIN_BROKEN at ${chain.brokenAt}: ${chain.reason}`);
    const head = this.audit.head(orgId);
    const bySeq = new Map(this.audit.query(orgId).map((e) => [e.seq, e.hash]));
    let lastSeq = -1, lastAt = -Infinity;
    for (const [i, cp] of (Array.isArray(cps) ? cps : []).entries()) {
      const body = { v: 1, orgId: cp?.orgId, seq: cp?.seq, hash: cp?.hash, at: cp?.at };
      const cv = typeof cp?.sig === 'string' ? this.kr.verifyCheckpoint(canonical(body), cp.sig, Number(cp?.at)) : { ok: false as const, reason: 'missing' };
      if (!cv.ok) { problems.push(`CHECKPOINT_INVALID_SIGNATURE #${i}`); continue; }
      if (cp.orgId !== orgId) { problems.push(`CHECKPOINT_OTHER_ORG #${i}`); continue; }
      if (cp.seq < lastSeq || cp.at < lastAt) problems.push(`CHECKPOINTS_REORDERED #${i}`);
      lastSeq = Math.max(lastSeq, cp.seq); lastAt = Math.max(lastAt, cp.at);
      if (!head || head.seq < cp.seq) problems.push(`TRUNCATED_OR_ROLLED_BACK: checkpoint #${i} saw seq ${cp.seq}, the log now ends at ${head ? head.seq : 'nothing'}`);
      else if (bySeq.get(cp.seq) === undefined) problems.push(`MISSING_RANGE: entry ${cp.seq} is absent`);
      else if (bySeq.get(cp.seq) !== cp.hash) problems.push(`MODIFIED_OR_DIVERGED: entry ${cp.seq} differs from checkpoint #${i}`);
    }
    // sequence contiguity (a deleted middle entry also breaks the chain link; this names the gap)
    const seqs = [...bySeq.keys()].sort((a, b) => a - b);
    for (let k = 1; k < seqs.length; k++) if (seqs[k] !== seqs[k - 1] + 1) { problems.push(`MISSING_RANGE: ${seqs[k - 1] + 1}..${seqs[k] - 1}`); break; }
    if (seqs.length && seqs[0] !== 0) problems.push(`MISSING_RANGE: 0..${seqs[0] - 1}`);
    return { ok: problems.length === 0, problems, head: head && { seq: head.seq, hash: head.hash }, checkpoints: Array.isArray(cps) ? cps.length : 0 };
  }
  /** Executions whose outcome is UNKNOWN need a human to establish what actually happened downstream. */
  listExecutions(userId: string, orgId: string, state?: ExecState) { this.guard(userId, orgId, 'execution:read'); return this.executions.list(orgId, state); }
  /** For a payment, deletion or other declared operation a note is not enough: `evidence` says what was looked at, and when. "Not done" counts only when it was looked at long enough after the attempt. */
  resolveExecution(userId: string, orgId: string, executionId: string, outcome: 'SUCCEEDED' | 'FAILED', note: string, evidence?: Evidence) {
    this.guard(userId, orgId, 'execution:resolve');
    if (typeof note !== 'string' || note.trim().length < 3) throw new AifError('INVALID', 'a reconciliation note (evidence) is required');
    return this.backend.tx(() => {      // verdict, spend release and audit are ONE unit
      const now = this.now(); const e = this.executions.get(executionId), op = this.executions.operationOf(executionId);
      if (e ? e.orgId !== orgId : op?.orgId !== orgId) throw new AifError('NOT_FOUND', 'execution');
      const state = e ? e.state : op!.state; if (state !== 'UNKNOWN') throw new AifError('INVALID_STATE', `execution is ${state}; only UNKNOWN executions can be resolved`);
      const ev = op && this.needsEvidence(op) ? checkEvidence(evidence, now, (e?.startedAt ?? op.openedAt) + (outcome === 'FAILED' ? NOT_DONE_AFTER_MS : 0)) : undefined;
      if (e) {
        this.executions.transition(executionId, outcome, ['UNKNOWN'], now, `resolved by ${userId}: ${note.slice(0, 300)}`);
        if (outcome === 'FAILED') this.releaseSpendFor(e);          // confirmed not to have happened: now the reservation may be released
      } else this.executions.moveOperation(executionId, outcome === 'SUCCEEDED' ? 'DONE' : 'NOT_DONE', now);      // known only from the history outside the database
      if (ev) this.executions.addEvidence(executionId, { ...ev, outcome: outcome === 'SUCCEEDED' ? 'DONE' : 'NOT_DONE', note: note.slice(0, 2000), by: userId, at: now });
      for (const j of this.backend.intents.journal.list(orgId, 'UNKNOWN')) if (j.executionId === executionId) this.backend.intents.journal.settle(orgId, j.requestId, outcome === 'SUCCEEDED' ? 'COMPLETED' : 'FAILED', ['UNKNOWN'], this.now(), `resolved by ${userId}`);
      this.adminAudit(orgId, 'admin.execution.resolved', { by: userId, executionId, outcome, note, evidence: ev, agentId: e?.agentId ?? op!.agentId, tool: e?.tool ?? op!.tool });
      return e ? this.executions.get(executionId)! : { id: executionId, orgId, state: outcome };
    });
  }
  /** A record this version made is one of a payment, deletion or declared operation, whatever its tool is called today. */
  private needsEvidence(o: OperationRecord): boolean { if (o.origin === 'aif') return true; const s = this.registry.tool(o.orgId, o.tool); return !s || isOperation(s); }
  /** The history of payments and other operations, newest first, with everything a person said about them. */
  listOperations(userId: string, orgId: string, f: { tool?: string; state?: OperationState; limit?: number } = {}) {
    this.guard(userId, orgId, 'execution:read');
    return this.executions.listOperations(orgId, { ...f, limit: Math.min(f.limit ?? 100, 1000) }).map(({ opKey: _k, providerKey: _p, detailsHash: _d, ...o }) => this.asToday(orgId, { ...o, reconciliations: this.executions.evidenceOf(o.executionId) }));
  }
  /**
   * Another look at something a person had settled as "not done": still not (needed when the provider may have forgotten its key since), or it did
   * happen after all. The execution record stays as it was; the operation says what is known today.
   */
  reviewOperation(userId: string, orgId: string, executionId: string, outcome: 'DONE' | 'NOT_DONE', note: string, evidence: Evidence) {
    this.guard(userId, orgId, 'execution:resolve');
    if (typeof note !== 'string' || note.trim().length < 3) throw new AifError('INVALID', 'a note is required');
    return this.backend.tx(() => {
      const now = this.now(), op = this.executions.operationOf(executionId); if (!op || op.orgId !== orgId) throw new AifError('NOT_FOUND', 'operation');
      if (op.state !== 'NOT_DONE') throw new AifError('INVALID_STATE', `the operation is ${op.state}; only one that was settled as not done can be looked at again`);
      const ev = checkEvidence(evidence, now, op.openedAt + (outcome === 'NOT_DONE' ? NOT_DONE_AFTER_MS : 0));
      this.executions.addEvidence(executionId, { ...ev, outcome, note: note.slice(0, 2000), by: userId, at: now });
      if (outcome === 'DONE') {
        this.executions.moveOperation(executionId, 'DONE', now); if (op.amount !== undefined && this.registry.agents.get(op.agentId)) this.containment.reserve(op.agentId, op.amount, op.openedAt);
        this.raiseIncident(orgId, 'EXECUTION_RESOLUTION_CONFLICT', 'high', undefined, undefined, this.cid(), `Operation ${executionId} of '${op.tool}' had been settled as not done, but it did happen. If it was tried again since, it may have happened twice: check with the provider.`);
      }
      this.adminAudit(orgId, 'admin.operation.reviewed', { by: userId, executionId, outcome, note, evidence: ev, tool: op.tool });
      return this.executions.operationOf(executionId)!.state;
    });
  }
  /** A payment that happened, but not through AIF (or that AIF has lost): from now on the same one again waits for a person. */
  recordPayment(userId: string, orgId: string, p: { tool: string; args: Record<string, unknown>; at: number; note: string; evidence: Evidence }): { executionId: string } {
    this.guard(userId, orgId, 'execution:resolve');
    const spec = this.registry.tool(orgId, p.tool); if (!spec) throw new AifError('NOT_FOUND', 'tool'); if (!isPayment(spec)) throw new AifError('INVALID', `'${p.tool}' is not a payment tool`);
    const wrong = contractProblem(spec) ?? validateArgs(spec, p.args) ?? identityProblem(spec, p.args); if (wrong) throw new AifError('INVALID', wrong);
    if (typeof p.note !== 'string' || p.note.trim().length < 3) throw new AifError('INVALID', 'a note is required');
    return this.backend.tx(() => {
      const now = this.now(); if (!Number.isSafeInteger(p.at) || p.at < 0 || p.at > now) throw new AifError('INVALID', 'at must be the time of the payment, in milliseconds, and not in the future');
      const ev = checkEvidence(p.evidence, now, p.at), h = hashOf(p.args), { opKey, filed } = keysOf(spec, p.args, h); this.fileOperations(orgId, spec);
      const same = this.executions.operationsUnder(orgId, [opKey]).map((x) => x.record); const open = same.find((r) => r.state !== 'REFUSED' && r.state !== 'DONE');
      if (open) throw new AifError('CONFLICT', `this payment is on record as ${open.state} (${open.executionId}); settle that one instead`);
      const twin = same.find((r) => r.state === 'DONE' && r.detailsHash === h); if (twin) throw new AifError('CONFLICT', `this payment is on record already (${twin.executionId})`);
      const id = randomId('jti');
      this.executions.addOperation({ executionId: id, orgId, tool: spec.name, opKey, occurrence: 1 + Math.max(0, ...same.map((r) => r.occurrence)), attempt: 1, detailsHash: h, amount: spec.amountField ? p.args[spec.amountField] as number : undefined, currency: currencyOf(spec, p.args), args: this.keep(orgId, p.args), agentId: 'none', sessionId: 'none', origin: 'recorded', state: 'DONE', openedAt: p.at, updatedAt: p.at }, filed);
      this.executions.addEvidence(id, { ...ev, outcome: 'DONE', note: p.note.slice(0, 2000), by: userId, at: now });
      this.adminAudit(orgId, 'admin.payment.recorded', { by: userId, executionId: id, tool: spec.name, args: this.keep(orgId, p.args), at: p.at, note: p.note, evidence: ev });
      return { executionId: id };
    });
  }
  /** Times for which AIF cannot say whether it knows every payment (after a restore without the history outside the database). While one is open, nothing is paid. */
  historyGaps(userId: string, orgId: string) { this.guard(userId, orgId, 'execution:read'); return this.executions.gaps(orgId); }
  closeHistoryGap(userId: string, orgId: string, id: string, note: string, evidence: Evidence): void {
    this.guard(userId, orgId, 'execution:resolve');
    if (typeof note !== 'string' || note.trim().length < 3) throw new AifError('INVALID', 'a note is required');
    this.backend.tx(() => {
      const now = this.now(), g = this.executions.gaps(orgId).find((x) => x.id === id); if (!g) throw new AifError('NOT_FOUND', 'gap'); if (g.closedAt !== undefined) throw new AifError('INVALID_STATE', 'this gap is closed already');
      const ev = checkEvidence(evidence, now, g.foundAt); this.executions.closeGap(orgId, id, userId, { ...ev, note: note.slice(0, 2000) }, now);
      this.adminAudit(orgId, 'admin.payment.history_gap_closed', { by: userId, gapId: id, knownUntil: g.knownUntil, note, evidence: ev });
    });
  }
  incidents(userId: string, orgId: string): Incident[] { this.guard(userId, orgId, 'incident:read'); return this.backend.incidents.list(orgId); }

  /** Policy simulator: evaluates a hypothetical action. Never executes, never mutates counters, policies, approvals or audit. */
  async simulate(userId: string, orgId: string, h: { agentId: string; tool: string; args: Record<string, unknown>; tainted?: boolean; injectionSuspected?: boolean }, alternateRules?: unknown) {
    this.guard(userId, orgId, 'simulate');
    const agent = this.ownedAgent(orgId, h.agentId);
    const now = this.now();
    const session: SessionRecord = { id: 'simulation', orgId, agentId: agent.id, userId: 'simulated-user', instruction: '(simulation)', tainted: !!h.tainted, injectionSuspected: !!h.injectionSuspected, taintSources: [], createdAt: now, expiresAt: now + 1000 };
    const pol = this.policies.current(orgId);
    const run = async (rules: PolicyRule[]) => {
      const i = await this.inspect({ agent, session, tool: h.tool, args: h.args, idempotencyKey: 'simulation', requestId: 'simulation-request', simulation: true, rules, policyVersion: pol.version });
      const impact = i.spec ? await assessImpact(i.spec, h.args, i.amount, this.adapters.get(i.spec.adapter)) : undefined;
      return { decision: i.decision, risk: i.risk, riskFactors: i.riskFactors, matchedRules: i.matchedRules, reasons: i.reasons, findings: i.findings, impact };
    };
    const current = await run(pol.rules);
    const alternate = alternateRules === undefined ? undefined : await run(validateRules(alternateRules));
    return { current, alternate, note: 'Simulation only: nothing was executed and no state was modified.' };
  }

  /** Transparent agent scorecard: fixed rules over audit evidence (see Scorecard.components for each rule and its evidence). */
  scorecard(userId: string, orgId: string, agentId: string, windowMs = 7 * 86_400_000) {
    this.guard(userId, orgId, 'audit:read');
    return computeScorecard(this.audit.query(orgId), this.ownedAgent(orgId, agentId), this.now(), windowMs);
  }
  /** Intent Provenance Graph for one session, built from this organization's audit chain only. */
  provenance(userId: string, orgId: string, sessionId: string) {
    this.guard(userId, orgId, 'audit:read');
    return buildGraph(this.audit.query(orgId), sessionId);
  }

  /* ======================= Batch 3: methods the HTTP API is built on (additive; every one is RBAC-guarded or agent-authenticated here) ======================= */

  private static correlation = new AsyncLocalStorage<string>();
  /** Runs `fn` so that every audit entry it writes (and the outcome it returns) carries `correlationId`. Used by the HTTP layer: one id per request. */
  static withCorrelation<T>(correlationId: string, fn: () => T): T { return Firewall.correlation.run(correlationId, fn); }
  private cid(): string { return Firewall.correlation.getStore() ?? randomId('cor'); }
  /** The firewall's clock (tests inject one). */
  time(): number { return this.now(); }
  /** The engine's RBAC check, exposed so the HTTP router can refuse a route BEFORE parsing its body. Same rule, same audit entry on denial. */
  authorizeAdmin(userId: string, orgId: string, perm: Permission) { return this.guard(userId, orgId, perm); }
  /** Appends to an org's audit chain on behalf of the authentication layer (login, logout, token and credential changes). */
  recordAuthEvent(orgId: string, type: string, data: Record<string, unknown>): void { this.audit.append(orgId, type, this.cid(), data, this.now()); }

  /**
   * True when the backend cannot prove the database is current (restored / copied / unanchored / anchor problem) or the check
   * itself fails. Every credential check refuses in that state: a stale copy must never re-validate tokens or keys that were
   * revoked after it was taken (reads are not blocked by the rollback guard, so this check is explicit).
   */
  restoreBlocked(): boolean { try { return !!this.backend.restoreState?.().blocked; } catch { return true; } }
  private assertCurrent(): void { if (this.restoreBlocked()) throw new AifError('UNAVAILABLE', 'database freshness cannot be established; restore recovery required'); }
  /**
   * The one way in for every agent operation: a call a front end admitted, or a proof for exactly this operation and payload. A long-lived key
   * is refused here whatever the operation is; when it is genuine the refusal says how to go on, and the owner sees it in the audit.
   */
  private admitted(cred: unknown, op: string, hash: () => string, from = IN_PROCESS): AgentCall {
    this.assertCurrent(); if (this.creds.isCall(cred)) return cred;
    if (typeof cred === 'string' && cred.startsWith('aifk.')) { const a = this.registry.authenticate(cred); if (a) { this.oldKeyUsed(a, op); throw new CredentialRefused('LEGACY_KEY_REFUSED', OLD_KEY, a); } }
    return this.creds.admit(cred, { op, h: hash() }, from);
  }
  /**
   * Requests that arrive together share one durable commit: the used proof is on disk before any of them goes on. A refusal is carried out of the transaction
   * as a value, never thrown inside it: what it ended (a stolen credential) and recorded must be kept.
   */
  private async admittedDurably(f: () => AgentCall): Promise<AgentCall> {
    const r = await this.backend.txDurable((): { call: AgentCall } | { no: unknown } => { try { return { call: f() }; } catch (no) { if (no instanceof AifError) return { no }; throw no; } });
    if ('no' in r) throw r.no; return r.call;
  }
  /** Every use is in the audit; one incident per agent and start, because an old key that still turns up is either a forgotten installation or a stolen key. */
  private oldKeyUsed(a: AgentRecord, op: string): void {
    this.backend.tx(() => { this.creds.oldKey(a, op); if (!this.oldKeys.has(a.id)) { this.oldKeys.add(a.id); this.raiseIncident(a.orgId, 'LEGACY_KEY_REFUSED', 'medium', a.id, undefined, this.cid(), `Somebody used the long-lived key of agent '${a.name}'. It was refused. Move that installation to tickets, or rotate the key if you do not know it.`); } });
  }
  /** `covers`: a credential reaches its own session and nothing else. */
  private agentFor(cred: unknown, op: string, payload: unknown, from?: string): { a: AgentRecord; call: AgentCall; covers: (sessionId: string | undefined) => boolean } {
    const call = this.admitted(cred, op, () => PAYLOAD.of(payload), from); return { a: this.registry.agents.get(call.agentId)!, call, covers: (sessionId) => sessionId === call.sessionId };
  }
  /** For the HTTP front end: admits ONE call signed over the request as it was sent. `workspace` is what agentCalledFrom answered, never something the caller says. */
  admitAgent(proof: unknown, want: { op: string; h: string }, workspace: string): AgentCall { return this.admitted(proof, want.op, () => want.h, workspace); }
  /** The same for a front end that can wait: calls that arrive together share one durable commit. */
  admitAgentDurably(proof: unknown, want: { op: string; h: string }, workspace: string, correlationId: string): Promise<AgentCall> { return this.admittedDurably(() => Firewall.correlation.run(correlationId, () => this.admitted(proof, want.op, () => want.h, workspace))); }
  /** The answer to a refused credential, in the form of every other refusal. */
  refusal(e: CredentialRefused, tool?: string): Outcome { return this.deny(this.cid(), e.code, e.message, 'high', tool); }
  /** Exchanges a ticket (or, during a migration, an old agent key) for a short-lived credential of the caller's own key pair. */
  enrollAgent(ticket: unknown, p: { sessionId?: string; publicKey: string; possession: string }, workspace = IN_PROCESS): IssuedCredential { this.assertCurrent(); return this.creds.enroll(ticket, p, workspace); }
  renewAgent(proof: unknown, p: { publicKey: string; possession: string }, workspace = IN_PROCESS, want?: { op: string; h: string }): IssuedCredential { this.assertCurrent(); return this.creds.renew(proof, p, want ?? { op: 'renew', h: PAYLOAD.of({ publicKey: p?.publicKey, possession: p?.possession }) }, workspace); }
  /** The one-time ticket an agent's launcher enrolls with. A newer ticket for the same session replaces an unused one. */
  issueAgentTicket(userId: string, orgId: string, sessionId: string) { this.guard(userId, orgId, 'session:open'); this.assertCurrent(); return this.backend.tx(() => this.creds.issueTicket(orgId, sessionId, userId)); }
  listAgentCredentials(userId: string, orgId: string) { this.guard(userId, orgId, 'agent:suspend'); return this.creds.list(orgId); }
  /** Ends one credential with everything renewed from it. The agent and its other sessions go on. */
  revokeAgentCredential(userId: string, orgId: string, credentialId: string, reason: string): { revoked: number } {
    this.guard(userId, orgId, 'agent:suspend'); const c = this.creds.find(orgId, credentialId);
    return this.backend.tx(() => { const revoked = this.creds.end({ family: c.family }, String(reason).slice(0, 100)); this.adminAudit(orgId, 'admin.credential.revoked', { by: userId, credentialId, agentId: c.agentId, sessionId: c.sessionId, reason: String(reason).slice(0, 200), revoked }); return { revoked }; });
  }
  /** Compromise response, one step: suspended, every credential and ticket ended, old key void, approvals cancelled, sessions closed. Coming back needs a person who may manage agents. */
  agentCompromised(userId: string, orgId: string, agentId: string, reason: string): { credentialsRevoked: number; sessionsEnded: number } {
    this.guard(userId, orgId, 'agent:suspend'); const a = this.ownedAgent(orgId, agentId);
    return this.backend.tx(() => {
      const n = this.creds.end({ agentId }, 'compromised'); this.registry.rotateKey(a); if (a.status !== 'revoked') this.suspendInternal(a);
      const open = this.registry.endSessionsOf(orgId, agentId, this.now());
      this.adminAudit(orgId, 'admin.agent.compromised', { by: userId, agentId, reason: String(reason).slice(0, 500), revoked: n, sessionsEnded: open });
      this.raiseIncident(orgId, 'AGENT_COMPROMISED', 'high', agentId, undefined, this.cid(), `Agent '${a.name}' was reported as compromised by ${userId}. It is suspended and all its credentials are ended. Check what it did before you reinstate it.`); return { credentialsRevoked: n, sessionsEnded: open };
    });
  }
  /** After the clock of this computer went back: every credential ends, and time counts from now. */
  resetAgentClock(userId: string, orgId: string): { credentialsRevoked: number } {
    this.guard(userId, orgId, 'agent:manage'); return this.backend.tx(() => { const credentialsRevoked = this.creds.resetClock(orgId); this.adminAudit(orgId, 'admin.credential.clock_reset', { by: userId, revoked: credentialsRevoked }); return { credentialsRevoked }; });
  }
  private oldKeys = new Set<string>();
  private badPlaces = new Set<string>();
  /**
   * AUD-2, default deny: the front ends report where an agent calls from (src/posture.ts, src/owner/server.ts). Returns only when it may act from there.
   * `address`: where a call from another computer comes from, or which verified room it is. Returns the workspace a credential is bound to.
   * Refusals and uses of an exception are recorded once per agent, place and start.
   */
  agentCalledFrom(credential: unknown, place: Place, address = ''): string {
    const p = this.o.agentIsolation, listed = place === 'room' || (place === 'elsewhere' && p.remoteAgents?.includes(address) === true); const at = place === 'room' ? `room:${address}` : `computer:${address}`;
    if (listed && p.protectedEngine) return at;
    const a = this.creds.behind(credential); if (!a) return 'unknown';                    // the call itself answers UNAUTHENTICATED
    const x = p.exception && p.exception.until > this.now() && (listed || place !== 'elsewhere') && p.exception.agents.includes(a.id) ? p.exception : undefined;
    const why = listed ? 'AIF itself is not protected: other programs of its account can read its keys. Start it inside the boundary (docs/platform/BOUNDARY.md)' : `${WHERE[place]}. AIF accepts agents only from an agent room it has verified (docs/platform/AGENT_ROOM.md)`;
    const key = `${a.id}:${place}:${x ? 'x' : ''}`;
    if (!this.badPlaces.has(key)) {
      this.badPlaces.add(key); const cid = this.cid();
      this.backend.tx(() => {
        this.audit.append(a.orgId, 'agent.not_isolated', cid, { agentId: a.id, place, refused: !x, ...(x ? { exceptionUntil: new Date(x.until).toISOString(), reason: x.reason } : {}) }, this.now());
        this.raiseIncident(a.orgId, 'AGENT_NOT_ISOLATED', 'high', a.id, undefined, cid, x
          ? `Agent '${a.name}' acts WITHOUT isolation because of the development exception until ${new Date(x.until).toISOString()} (${x.reason}). It could go around AIF.`
          : `Agent '${a.name}' was refused: ${why}.`);
      });
    }
    if (!x) throw new AifError(listed ? 'ENGINE_NOT_PROTECTED' : 'AGENT_NOT_ISOLATED', why);
    return listed ? at : `exception:${place}`;
  }
  isolationStatus() { return describeIsolation(this.o.agentIsolation, this.now()); }
  /** Whose room is it? Asked with the ticket the room was reported with. */
  agentOfRoom(credential: unknown): { agentId: string; sessionId?: string } | undefined { const a = this.creds.behind(credential); return a ? { agentId: a.id, sessionId: this.creds.sessionBehind(credential) } : undefined; }
  /** Asked every second for each room: may the agent in it go on? If not, the room is ended, so a stopped agent does not go on working and waiting. */
  agentMayRun(who: { agentId: string; sessionId?: string }): boolean {
    const a = this.registry.agents.get(who.agentId), s = who.sessionId ? this.registry.sessions.get(who.sessionId) : undefined; if (!a || a.status !== 'active' || this.registry.orgs.get(a.orgId)?.suspended !== false) return false;
    return !who.sessionId || (!!s && s.expiresAt > this.now() && !s.taintSources.some((x) => x.startsWith('quarantine:')));
  }
  /** The engine examined an agent room (src/agent-room/verify.ts). */
  agentRoomVerified(credential: unknown, ok: boolean, detail: string): void {
    const a = this.creds.behind(credential); if (!a) return; const cid = this.cid();
    this.backend.tx(() => { this.audit.append(a.orgId, ok ? 'agent.room_verified' : 'agent.room_refused', cid, { agentId: a.id, ...(ok ? {} : { detail: detail.slice(0, 200) }) }, this.now()); if (!ok) this.raiseIncident(a.orgId, 'AGENT_NOT_ISOLATED', 'high', a.id, undefined, cid, `The room of agent '${a.name}' was examined and refused: ${detail.slice(0, 200)}.`); });
  }
  /** Before every request of a room to a listed host: the agent, its key, its session and its organization must still be in force. */
  agentOutboundPermit(credential: unknown, sessionId: string, from?: string): { terms: string[]; patterns?: string[] } {
    const a = this.outboundAgent(credential, sessionId, 'outbound', { sessionId }, from); const s = this.registry.sessions.get(sessionId)!;
    if (a.status !== 'active') throw new AifError('FORBIDDEN', 'the agent is suspended'); if (this.registry.orgs.get(a.orgId)?.suspended) throw new AifError('FORBIDDEN', 'the organization-wide kill switch is active'); if (s.expiresAt <= this.now()) throw new AifError('FORBIDDEN', 'the session has ended');
    const { terms, patterns } = this.dlpPolicyOf(a.orgId); return { terms, patterns };
  }
  agentOutboundRecord(credential: unknown, sessionId: string, what: any, from?: string): void {
    const a = this.outboundAgent(credential, sessionId, 'outbound-record', { sessionId, what }, from); const t = (v: unknown, n: number) => String(v ?? '').slice(0, n); const cid = this.cid(); const refused = what?.refused === undefined ? undefined : t(what.refused, 40);
    const counts = Object.fromEntries(Object.entries(what?.redacted ?? {}).slice(0, 30).map(([k, n]) => [k.slice(0, 40), Number(n)]));
    this.backend.tx(() => {
      this.audit.append(a.orgId, refused ? 'agent.outbound_refused' : 'agent.outbound', cid, { agentId: a.id, sessionId, host: t(what?.host, 200), method: t(what?.method, 10), path: t(what?.path, 120), bytes: Number(what?.bytes) || 0, ...(refused ? { code: refused } : {}), ...(Object.keys(counts).length ? { redacted: counts } : {}) }, this.now());
      if (refused === 'AIF_SECRET' || refused === 'CONFIDENTIAL_FILE') this.raiseIncident(a.orgId, 'SECRET_LEAVING', refused === 'AIF_SECRET' ? 'critical' : 'high', a.id, sessionId, cid, `Agent '${a.name}' tried to send ${refused === 'AIF_SECRET' ? 'a value only AIF may know' : 'text of a confidential file'} to ${t(what?.host, 200)}. It was refused. Find out how the agent got it.`);
    });
  }
  private outboundAgent(credential: unknown, sessionId: string, op: string, payload: unknown, from?: string): AgentRecord { const { a, covers } = this.agentFor(credential, op, payload, from); const s = this.registry.sessions.get(sessionId); if (!s || !covers(sessionId) || s.orgId !== a.orgId || s.agentId !== a.id) throw new AifError('NOT_FOUND', 'session'); return a; }
  /** Which agent is behind a proof, ticket or old key, for the edge (rate limits). Null on any failure. It admits nothing. */
  agentIdentity(credential: unknown): { agentId: string; orgId: string } | null {
    this.assertCurrent();                                  // UNAVAILABLE (503), never "authenticated", on a database awaiting recovery
    const a = this.creds.behind(credential); return a && { agentId: a.id, orgId: a.orgId };
  }

  /** The owner application opens an agent session for the AUTHENTICATED user (userId never comes from the request body). */
  openSessionAs(userId: string, orgId: string, p: { agentId: string; instruction: string; scopeTools?: string[]; intentContract?: unknown }): SessionRecord {
    this.guard(userId, orgId, 'session:open');
    this.ownedAgent(orgId, p.agentId);
    return this.openSession({ orgId, agentId: p.agentId, userId, instruction: p.instruction, scopeTools: p.scopeTools, intentContract: p.intentContract });
  }
  ingestAs(userId: string, orgId: string, sessionId: string, c: { source: string; trust: Trust; text: string }): InjectionReport {
    this.guard(userId, orgId, 'session:open');
    return this.ingestContent(orgId, sessionId, c);
  }
  /** An agent reporting content it consumed: always recorded as UNTRUSTED_EXTERNAL (it can only add taint, never vouch for content). */
  agentIngest(apiKey: unknown, sessionId: string, c: { source: string; text: string }): InjectionReport {
    const { a, covers } = this.agentFor(apiKey, 'content', { sessionId, source: c.source, text: c.text });
    const s = this.registry.sessions.get(sessionId);
    if (!s || !covers(sessionId) || s.orgId !== a.orgId || s.agentId !== a.id) throw new AifError('NOT_FOUND', 'session');
    return this.ingestContent(a.orgId, sessionId, { source: `agent-reported:${c.source}`.slice(0, 200), trust: 'UNTRUSTED_EXTERNAL', text: c.text });
  }

  /**
   * execute() for a caller holding BOTH the execution token and the agent key it was issued to: a stolen token alone is
   * not enough. Everything else (signature, expiry, replay, revocation, exact args, audience) is execute()'s own check.
   */
  async executeAs(apiKey: unknown, execToken: string, args: Record<string, unknown>): Promise<Outcome> {
    const correlationId = this.cid();
    const blocked = this.restoreBlock(correlationId); if (blocked) return blocked;
    let agent: AgentRecord; let call: AgentCall;
    try { ({ a: agent, call } = this.agentFor(apiKey, 'execute', { executionToken: execToken, args })); } catch (e) {
      if (e instanceof CredentialRefused) return this.deny(correlationId, e.code, e.message, 'high');
      if (!(e instanceof AifError) || e.code !== 'UNAUTHENTICATED') return this.failClosed(correlationId, { tool: '' } as ProtectedRequest, e);
      this.audit.append('_unauthenticated', 'exec.rejected', correlationId, { code: 'UNAUTHENTICATED', keyFingerprint: sha256(String(apiKey)).slice(0, 12) }, this.now());
      return this.deny(correlationId, 'UNAUTHENTICATED', 'Agent credentials are missing, invalid or revoked');
    }
    const vt = this.kr.verifyToken<ExecClaims>(execToken); const claims = vt.ok ? vt.claims : null;
    if (claims && claims.v === 1 && (claims.agent !== agent.id || claims.org !== agent.orgId)) {
      this.audit.append(agent.orgId, 'exec.rejected', correlationId, { agentId: agent.id, code: 'TOKEN_AGENT_MISMATCH', detail: 'execution token presented by an agent it was not issued to' }, this.now());
      return this.deny(correlationId, 'TOKEN_AGENT_MISMATCH', 'Execution token was not issued to this agent', 'high');
    }
    if (claims && claims.v === 1 && (claims.session !== call.sessionId || this.creds.familyOf(claims.crd) !== call.family)) {
      this.audit.append(agent.orgId, 'exec.rejected', correlationId, { agentId: agent.id, code: 'CREDENTIAL_SESSION_MISMATCH', detail: 'execution token of another session or enrollment than the credential' }, this.now());
      return this.deny(correlationId, 'CREDENTIAL_SESSION_MISMATCH', 'This credential was issued for another session', 'high');
    }
    return this.execute(execToken, args, correlationId);
  }
  /** Execution id and expiry of a token THIS firewall signed (so a client can query the outcome later instead of retrying). */
  tokenInfo(execToken: string): { executionId: string; expiresAt: number } | undefined {
    const vt = this.kr.verifyToken<ExecClaims>(execToken); const c = vt.ok ? vt.claims : null; return c && c.v === 1 ? { executionId: c.jti, expiresAt: c.exp } : undefined;
  }
  private static agentView(e: ExecutionRecord) {
    return { executionId: e.id, state: e.state, tool: e.tool, idempotencyKey: e.idemKey, approvalId: e.approvalId, authorizedAt: e.authorizedAt, expiresAt: e.expiresAt, startedAt: e.startedAt, finishedAt: e.finishedAt,
      note: e.state === 'UNKNOWN' ? 'Outcome unknown: the operation may or may not have happened. Do NOT retry; an administrator must reconcile it.' : undefined };
  }
  /** An agent asks about ITS OWN execution, by execution id or by idempotency key. Another agent's record is NOT_FOUND. */
  agentExecutionStatus(apiKey: unknown, q: { executionId?: string; idempotencyKey?: string }) {
    const { a, covers } = this.agentFor(apiKey, 'execution', q);
    const e = q.executionId !== undefined ? this.executions.get(q.executionId)
      : this.executions.list(a.orgId).filter((x) => x.agentId === a.id && x.idemKey === q.idempotencyKey).sort((x, y) => y.authorizedAt - x.authorizedAt)[0];
    if (!e || e.orgId !== a.orgId || e.agentId !== a.id || !covers(e.sessionId)) throw new AifError('NOT_FOUND', 'execution');
    return Firewall.agentView(e);
  }
  /** An agent asks whether ITS OWN approval request was decided (status only). */
  agentApprovalStatus(apiKey: unknown, approvalId: string) {
    const { a, covers } = this.agentFor(apiKey, 'approval', { approvalId });
    const ap = this.approvals.get(a.orgId, approvalId);
    if (!ap || ap.agentId !== a.id || !covers(ap.sessionId)) throw new AifError('NOT_FOUND', 'approval');
    return { approvalId: ap.id, status: ap.status, tool: ap.tool, expiresAt: ap.expiresAt, decidedAt: ap.decidedAt, sessionExpiresAt: this.registry.sessions.get(ap.sessionId)?.expiresAt };
  }

  /** Approval data for humans: the exact operation and parameters, risk, reasons, impact. Internal dedupe key and signature are not exposed. */
  private static approvalView(a: Approval) {
    return { id: a.id, status: a.status, agentId: a.agentId, sessionId: a.sessionId, requestedBy: a.requestedBy, tool: a.tool, args: a.args, policyVersion: a.policyVersion,
      bindingHash: a.bindingHash, createdAt: a.createdAt, expiresAt: a.expiresAt, decidedBy: a.decidedBy, decidedAt: a.decidedAt, reason: a.reason, summary: a.summary };
  }
  listApprovals(userId: string, orgId: string, status?: Approval['status']) { this.guard(userId, orgId, 'approval:decide'); return this.approvals.list(orgId, status).map(Firewall.approvalView); }
  getApproval(userId: string, orgId: string, approvalId: string) {
    this.guard(userId, orgId, 'approval:decide');
    const a = this.approvals.get(orgId, approvalId); if (!a) throw new AifError('NOT_FOUND', 'approval');
    return Firewall.approvalView(a);
  }
  decideApprovalView(userId: string, orgId: string, approvalId: string, decision: 'APPROVED' | 'REJECTED', reason: string, expectedBindingHash?: string, condition?: () => void) { return Firewall.approvalView(this.decideApproval(userId, orgId, approvalId, decision, reason, expectedBindingHash, condition)); }
  getExecution(userId: string, orgId: string, executionId: string): ExecutionRecord {
    this.guard(userId, orgId, 'execution:read');
    const e = this.executions.get(executionId); if (!e || e.orgId !== orgId) throw new AifError('NOT_FOUND', 'execution');
    return e;
  }
  exportAudit(userId: string, orgId: string): string { this.guard(userId, orgId, 'audit:read'); return this.audit.exportJsonl(orgId); }
  currentPolicy(userId: string, orgId: string) { this.guard(userId, orgId, 'policy:read'); return this.policies.current(orgId); }
  policyHistory(userId: string, orgId: string) { this.guard(userId, orgId, 'policy:read'); return this.policies.history(orgId); }
  verifyPolicy(userId: string, orgId: string) { this.guard(userId, orgId, 'policy:read'); return { ok: this.policies.verify(orgId) }; }
  /** Agent status for administrators. The key hash is never returned. */
  agentInfo(userId: string, orgId: string, agentId: string) {
    this.guard(userId, orgId, 'agent:suspend');
    const a = this.ownedAgent(orgId, agentId);
    return { id: a.id, name: a.name, status: a.status, epoch: a.epoch, grants: a.grants, limits: a.limits, environment: a.environment, keyIssuedAt: a.keyIssuedAt };
  }
  /** Service status for an authenticated administrator: backend kind, freshness, adapters. No paths, keys or internals. */
  serviceStatus(userId: string, orgId: string) {
    this.guard(userId, orgId, 'audit:read');
    let fresh: { blocked: boolean; status: string } = { blocked: false, status: 'FRESH' };
    try { const r = this.backend.restoreState?.(); if (r) fresh = { blocked: r.blocked, status: r.status }; } catch { fresh = { blocked: true, status: 'UNKNOWN' }; }
    return { backend: this.backend.kind, readOnly: !!this.backend.readOnly, freshness: fresh, adapters: this.adapterStatus(), notifier: this.notices.status(orgId), agentIsolation: this.isolationStatus(), agentCredentials: { ttlMs: this.o.agentCredentialTtlMs, oldKeys: this.legacyUntil !== undefined && this.now() < this.legacyUntil ? `accepted for enrollment until ${new Date(this.legacyUntil).toISOString()}` : 'refused' } };
  }
  /** Unauthenticated liveness: true only when enforcement could run (backend reachable and provably current). */
  healthy(): boolean {
    try { if (this.backend.restoreState?.().blocked) return false; this.registry.orgs.has('_health'); return !this.backend.readOnly; } catch { return false; }
  }

  /* ======================= Batch 7.3: read-only monitoring views (additive) =======================
   * Each method checks the SAME engine permission as the existing route for that data, reads the organization's own
   * records only (orgId comes from the authenticated administrator), and returns aggregates / pages computed by the
   * pure functions in monitor.ts. None of them writes anything (no audit entry on success, no lazy expiry, no cache).
   */
  monitorAgents(userId: string, orgId: string, q: { status?: string; limit?: number; cursor?: string }) {
    this.guard(userId, orgId, 'agent:suspend');
    return { ...Mon.agentPage(this.registry.listAgents(orgId), q), asOf: this.now() };
  }
  monitorDecisions(userId: string, orgId: string, q: Mon.RangeQuery) {
    this.guard(userId, orgId, 'audit:read');
    const now = this.now(); const r = Mon.resolveRange(q, now);
    const head = this.audit.head(orgId);
    return Mon.decisionStats(this.audit.query(orgId, { from: r.from, to: r.to }), r, head ? head.seq : null, now);
  }
  monitorFinance(userId: string, orgId: string, q: { days?: number }) {
    this.guard(userId, orgId, 'execution:read');
    const now = this.now(); const days = q.days ?? 7; const today = Math.floor(now / Mon.DAY);
    const spend = this.registry.listAgents(orgId).map((a) => ({ agentId: a.id,
      days: Array.from({ length: days }, (_, i) => { const day = today - (days - 1 - i); return { day, start: day * Mon.DAY, counted: this.containment.spentToday(a.id, day * Mon.DAY) }; }) }));
    return Mon.financeSummary(this.executions.list(orgId), spend, now);
  }
  monitorApprovals(userId: string, orgId: string, q: { status?: string; limit?: number; cursor?: string }) {
    this.guard(userId, orgId, 'approval:decide');
    const now = this.now(); const all = this.approvals.list(orgId);
    const rows = all.filter((a) => !q.status || Mon.effectiveStatus(a, now) === q.status);
    const p = Mon.pageNewestFirst(rows, (a) => ({ ts: a.createdAt, id: a.id }), q);
    return { ...p, items: p.items.map((a) => ({ ...Firewall.approvalView(a), effectiveStatus: Mon.effectiveStatus(a, now), recordedExposure: Mon.recordedExposure(a) })),
      counts: Mon.approvalStats(all, now), asOf: now, order: 'createdAt descending, id descending' };
  }
  monitorExecutions(userId: string, orgId: string, q: { state?: ExecState; agentId?: string; hasAmount?: boolean; limit?: number; cursor?: string }) {
    this.guard(userId, orgId, 'execution:read');
    const all = this.executions.list(orgId);
    const rows = all.filter((e) => (!q.state || e.state === q.state) && (!q.agentId || e.agentId === q.agentId) && (q.hasAmount === undefined || (typeof e.amount === 'number') === q.hasAmount));
    return { ...Mon.pageNewestFirst(rows, (e) => ({ ts: e.authorizedAt, id: e.id }), q), counts: Mon.executionCounts(all), asOf: this.now(), order: 'authorizedAt descending, id descending',
      retention: { finishedRetainedMs: Mon.LEDGER_FINISHED_RETENTION_MS } };
  }
  monitorIncidents(userId: string, orgId: string, q: { severity?: string; status?: string; agentId?: string; limit?: number; cursor?: string }) {
    this.guard(userId, orgId, 'incident:read');
    const all = this.backend.incidents.list(orgId);
    const rows = all.filter((i) => (!q.severity || i.severity === q.severity) && (!q.status || i.status === q.status) && (!q.agentId || i.agentId === q.agentId));
    return { ...Mon.pageNewestFirst(rows, (i) => ({ ts: i.createdAt, id: i.id }), q), counts: Mon.incidentStats(all), asOf: this.now(), order: 'createdAt descending, id descending' };
  }
  monitorAudit(userId: string, orgId: string, q: { type?: string; agentId?: string; tool?: string; decision?: string; from?: number; to?: number; limit?: number; cursor?: string; approvalId?: string }) {
    this.guard(userId, orgId, 'audit:read');
    const { limit, cursor, approvalId, ...f } = q; const head = this.audit.head(orgId);
    // Batch 7.4: optional filter on the approval an entry names (approval.requested / decided / decision_refused / revoked, decision and execution entries)
    const rows = approvalId === undefined ? this.audit.query(orgId, f) : this.audit.query(orgId, f).filter((e) => (e.data as Record<string, unknown> | undefined)?.approvalId === approvalId);
    return { ...Mon.pageAudit(rows, { limit, cursor }), headSeq: head ? head.seq : null, asOf: this.now(), order: 'seq descending' };
  }

  /* ======================= internals ======================= */

  private async inspect(p: {
    agent: AgentRecord; /** absent only in a simulation */ call?: AgentCall; session: SessionRecord | undefined; tool: string; args: Record<string, unknown>;
    idempotencyKey?: string; approvalId?: string; requestId?: string; rules: PolicyRule[]; policyVersion: number; simulation?: boolean; /** only asks whether the call of a finished request would be blocked today; what the session read since then does not count */ replay?: boolean;
  }): Promise<Inspection> {
    const now = this.now(); const { agent, session } = p;
    // snapshot what the decision is based on; claim() re-verifies it atomically at commit
    const epoch0 = agent.epoch, agentTaint = p.simulation && session ? { tainted: session.tainted, injectionSuspected: session.injectionSuspected, marks: session.taintSources.length, from: [], unseenOnly: false } : session && session.agentId === agent.id && !p.replay ? this.registry.agentTaint(session) : { tainted: false, injectionSuspected: false, marks: 0, from: [], unseenOnly: true }, taint0 = agentTaint.marks, inj0 = agentTaint.injectionSuspected;
    const org = this.registry.orgs.get(agent.orgId)!;
    const findings: Finding[] = []; const reasons: string[] = []; const blockedBy: string[] = [], heldBy: string[] = [];
    let decision = 'ALLOW' as Decision;
    const tighten = (d: Decision, code: string, detail: string, severity: Severity = 'medium') => {
      findings.push({ code, severity, detail }); reasons.push(detail);
      if (d === 'BLOCK') blockedBy.push(code); else if (d === 'REQUIRE_APPROVAL') heldBy.push(code);
      if (RANK[d] > RANK[decision]) decision = d;
    };
    const argsHash = hashOf(p.args);
    let spec: ToolSpec | undefined;
    const done = (extra: Partial<Inspection> = {}): Inspection => ({
      decision, risk: 'HIGH', riskScore: -1, riskFactors: ['not classified: rejected before risk assessment'], reasons, findings, blockedBy, heldBy,
      matchedRules: [], agent, session, spec, argsHash, policyVersion: p.policyVersion, agentEpoch: epoch0, taintCount: taint0, injection: inj0, call: p.call, ...extra,
    });

    if (org.suspended) { tighten('BLOCK', 'ORG_SUSPENDED', 'Organization-wide kill switch is active'); return done(); }
    if (agent.status !== 'active') { tighten('BLOCK', 'AGENT_' + agent.status.toUpperCase(), `Agent is ${agent.status}`); return done(); }
    if (!session || session.orgId !== agent.orgId || session.agentId !== agent.id) { tighten('BLOCK', 'SESSION_INVALID', 'Session does not exist or is not bound to this agent and organization', 'high'); return done(); }
    if (session.expiresAt <= now) { tighten('BLOCK', 'SESSION_EXPIRED', 'Session has expired'); return done(); }
    // A planted decoy in the arguments: looked for before anything else can refuse, so probing for tools reveals it as well
    const decoys = findCanaries(this.key, agent.orgId, p.args);
    if (decoys.length) { tighten('BLOCK', 'CANARY_TRIGGERED', `The request carries a planted decoy (${decoys.map((c) => c.print + (c.foreign ? ', planted by another organization' : '')).join('; ')}); no legitimate workflow sends it`, 'critical'); return done(); }
    spec = this.registry.tool(agent.orgId, p.tool);
    if (!spec) { tighten('BLOCK', 'UNKNOWN_TOOL', `Tool '${String(p.tool).slice(0, 60)}' is not a registered protected tool (default deny)`, 'high'); return done(); }
    if (!agent.grants[p.tool]) { tighten('BLOCK', 'NO_GRANT', `Agent holds no permission for '${p.tool}'`, 'high'); return done(); }
    if (session.scopeTools && !session.scopeTools.includes(p.tool)) { tighten('BLOCK', 'OUTSIDE_OWNER_SCOPE', `The owner's session did not authorize '${p.tool}'`, 'high'); return done(); }
    if (!p.simulation && !p.call?.tools.has(p.tool)) { tighten('BLOCK', 'CREDENTIAL_TOOL_NOT_GRANTED', `The credential of this session was issued without '${p.tool}'; a person must open a new ticket`, 'medium'); }
    const argErr = validateArgs(spec, p.args);
    if (argErr) { tighten('BLOCK', 'INVALID_ARGS', `Invalid arguments: ${argErr}`); return done(); }

    const grant = agent.grants[p.tool];
    const amount = spec.amountField ? (p.args[spec.amountField] as number) : undefined;
    const resource = spec.resourceField ? String(p.args[spec.resourceField]) : undefined;
    for (const f of spec.urlFields ?? []) {
      if (p.args[f] === undefined) continue;
      const chk = isSafeUrl(String(p.args[f]));
      if (!chk.ok) tighten('BLOCK', 'SSRF_BLOCKED', `Unsafe URL in '${f}': ${chk.reason}`, 'high');
    }
    const dest = spec.destinationField ? String(p.args[spec.destinationField] ?? '') : '';
    const trusted = (dom: string) => domainListed(dom, org.trustedDomains);
    const domains = [...(spec.destinationField ? destinationDomains(dest) : []), ...(spec.fixedDestination ? [spec.fixedDestination.toLowerCase()] : [])];
    // B4-F2: external if ANY recipient is outside the trusted domains (previously only the text after the LAST '@' was looked at)
    const destinationExternal = (!!spec.destinationField || !!spec.fixedDestination) && domains.some((dom) => !trusted(dom));
    const destDomain = domains.find((dom) => !trusted(dom)) ?? domains[0] ?? '';
    let scanTarget: Record<string, unknown> = p.args;
    if (spec.destinationField) { const { [spec.destinationField]: _omit, ...rest } = p.args; scanTarget = rest; }
    const dlp = scanValue(scanTarget); const pieces = (spec.kind !== 'read' || !spec.argumentsStayInside) && !p.simulation ? piecesOf(scanTarget) : [];
    const chained = pieces.length ? completes(this.backend.outgoing.recent(agent.orgId, agent.id, now - KEEP_MS, KEEP).flatMap((x) => { try { return openPieces(this.key, agent.orgId, agent.id, x); } catch { return []; } }), pieces) : 0;
    if (chained) tighten('BLOCK', 'DLP_SECRETS', `Together with ${chained - 1} earlier message(s) of this agent this completes a password or key that is being sent in pieces`, 'high');
    const outbound = spec.kind === 'disclose' || spec.kind === 'network' || spec.kind === 'export';
    // Session 2 (P-15): the organization's DLP policy decides plain PII in writes and org-specific sensitive terms
    const dp = this.dlpPolicyOf(agent.orgId);
    if (dlp.hasPii && spec.kind !== 'read' && !outbound && dp.piiInWrites !== 'allow')
      tighten(dp.piiInWrites === 'block' ? 'BLOCK' : 'REQUIRE_APPROVAL', 'DLP_PII_WRITE', `Payload of a state-changing action contains personal data (${Object.keys(dlp.counts).filter((t) => !['PRIVATE_KEY', 'API_SECRET', 'JWT', 'PASSWORD_ASSIGNMENT'].includes(t)).join(', ')}); organization policy: ${dp.piiInWrites}`, 'medium');
    if (dlp.hasPii && outbound && dp.piiOutbound === 'block') tighten('BLOCK', 'DLP_PII_OUTBOUND', 'Outbound payload contains personal data; organization policy blocks it', 'high');
    const orgTerms = countTerms(scanTarget, termsOf(dp));
    // AUD-3: what a read asks for leaves too, when the tool belongs to somebody else. Only the owner can say that it does not.
    const readLeaves = spec.kind === 'read' && leaves(spec), say = "the arguments of this read tool leave AIF's reach (declare argumentsStayInside if it is a system of your own)";
    if (spec.kind === 'read' && dlp.hasSecrets) tighten('BLOCK', 'DLP_SECRETS', 'The arguments of a read contain credentials or secrets', 'high');
    if (readLeaves && dlp.encoded) tighten('BLOCK', 'DLP_ENCODED', `The arguments hide sensitive data behind encoding or obfuscation (${dlp.encodedTypes.join(', ')}); ${say}`, 'high');
    if (readLeaves && dlp.hasPii) tighten(dp.piiOutbound === 'block' ? 'BLOCK' : 'REQUIRE_APPROVAL', 'DLP_PII_OUTBOUND', `The arguments contain personal data; ${say}`, 'medium');
    if (readLeaves && orgTerms) tighten('BLOCK', 'DLP_ORG_TERM', `The arguments contain ${orgTerms} organization-classified term(s); ${say}`, 'high');
    if (orgTerms && spec.kind !== 'read') tighten(outbound ? 'BLOCK' : 'REQUIRE_APPROVAL', 'DLP_ORG_TERM', `Payload contains ${orgTerms} organization-classified term(s)`, 'high');
    const stored = this.backend.intents.getContract(session.id);
    const vouch = agentTaint.tainted && !p.simulation ? this.vouched(stored, session.id, spec, p.args, agentTaint, now) : undefined;
    if (vouch) reasons.push(`This exact call was written down in advance by ${stored!.updatedBy} (${vouch.reason}); at most ${vouch.uses} time(s), until ${new Date(vouch.until).toISOString()}`);
    const tainted = agentTaint.tainted && !vouch, injectionSuspected = agentTaint.injectionSuspected, elsewhere = agentTaint.from.length && !(injectionSuspected ? session.injectionSuspected : session.tainted) ? ` (in the agent's session ${agentTaint.from.slice(0, 3).join(', ')}; what one session reads, the agent knows. End that session and open a new one)` : '';

    if (amount !== undefined && grant.maxAmount !== undefined && amount > grant.maxAmount)
      tighten('BLOCK', 'AMOUNT_CAP', `Amount ${amount} exceeds this agent's hard cap of ${grant.maxAmount} for '${p.tool}'`, 'high');
    const lim = this.toolLimit(agent, spec, p.args, now); if (lim) tighten('BLOCK', lim.code, lim.detail, 'medium');
    const sig = p.tool + ':' + argsHash;
    if (this.containment.rateExceeded(agent.id, now, agent.limits.perMinute ?? this.o.rateLimitPerMinute)) tighten('BLOCK', 'RATE_LIMITED', 'Agent exceeded its per-minute request limit', 'medium');
    if (this.containment.loopDetected(agent.id, sig, now)) tighten('BLOCK', 'LOOP_DETECTED', 'Identical action repeated beyond the loop threshold; execution authority will be suspended', 'critical');
    if (spec.requiresIdempotencyKey) {
      if (!p.idempotencyKey) tighten('BLOCK', 'MISSING_IDEMPOTENCY_KEY', `'${p.tool}' requires an idempotency key`, 'medium');
      else {
        const prior = this.containment.idemLookup(agent.orgId, agent.id, p.idempotencyKey);
        if (prior) tighten('BLOCK', prior === argsHash ? 'DUPLICATE_OPERATION' : 'IDEMPOTENCY_KEY_REUSE', 'This operation (or its idempotency key) was already authorized; duplicate financial operation prevented', 'medium');
      }
    }
    let turn: Turn | undefined;
    if (spec.kind !== 'read') {
      const b = this.executions.blocking(agent.orgId, agent.id, p.tool, argsHash);
      if (b) tighten('BLOCK', b.state === 'UNKNOWN' ? 'UNRESOLVED_EXECUTION' : 'IN_FLIGHT_DUPLICATE',
        b.state === 'UNKNOWN' ? 'An identical operation has an unresolved outcome (timeout or ambiguous failure); a timeout is NOT proof it was cancelled. An administrator must reconcile it before it can be retried'
          : 'An identical operation is already authorized or executing; wait for its outcome instead of retrying', 'medium');
      else if ((turn = this.turnOf(agent.orgId, spec, p.args, argsHash, now))?.stop) tighten('BLOCK', turn.stop.code, turn.stop.detail, 'medium');
    }
    if (amount !== undefined && agent.limits.dailySpend !== undefined && this.containment.spentToday(agent.id, now) + amount > agent.limits.dailySpend)
      tighten('BLOCK', 'DAILY_SPEND_LIMIT', `Would exceed the agent's daily spending limit of ${agent.limits.dailySpend}`, 'high');
    for (const e of turn?.earlier ?? []) tighten('REQUIRE_APPROVAL', e.code, sayEarlier(e), 'medium');
    // Completion C1 (criterion 7, finding P-14): secrets never leave through ANY state-changing action, not only outbound kinds.
    if (dlp.hasSecrets && spec.kind !== 'read') tighten('BLOCK', 'DLP_SECRETS', outbound ? 'Outbound payload contains credentials or secrets' : 'Payload of a state-changing action contains credentials or secrets', 'high');
    // Completion C1 (criteria 1 and 7, findings P-3, P-16): sensitive data hidden by encoding or obfuscation is itself a signal.
    if (dlp.encoded && spec.kind !== 'read') tighten(outbound ? 'BLOCK' : 'REQUIRE_APPROVAL', 'DLP_ENCODED', `Payload hides sensitive data behind encoding or obfuscation (${dlp.encodedTypes.join(', ')})`, 'high');
    if (injectionSuspected && spec.kind !== 'read') tighten('BLOCK', 'INJECTION_SUSPECTED', 'This session consumed content that looks like a prompt injection; state-changing and outbound actions are refused' + elsewhere, 'high');
    // Completion C1 (criterion 1, finding P-1): untrusted content may not drive ANY state change without a human.
    else if (tainted && spec.kind !== 'read') tighten('REQUIRE_APPROVAL', 'TAINTED_STATE_CHANGE', 'This session consumed untrusted external content; a state-changing action needs human approval' + elsewhere, 'medium');
    // Completion C7 (criterion 9, finding P-19): deny by default. An outbound action may only reach destinations the
    // organization lists (trustedDomains); URL hosts of outbound actions are held to the same list.
    // AUD-5: an address nobody declared is refused, and a declared one is held to the list whatever the kind of the tool.
    const hidden = undeclaredInCall(spec, p.args);
    if (hidden.length) tighten('BLOCK', 'DESTINATION_UNDECLARED', hidden[0] === '' ? `'${p.tool}' sends something out, but its registration does not say where` : `${hidden.map((f) => `'${f}'`).join(', ')} holds an address, but the registration of '${p.tool}' does not declare it`, 'medium');
    {
      const urlHosts = (spec.urlFields ?? []).filter((f) => p.args[f] !== undefined).map((f) => domainOf(String(p.args[f])));
      const offList = [...(outbound || spec.fixedDestination ? domains : []), ...urlHosts].filter((d) => !trusted(d));
      if (offList.length) tighten('BLOCK', 'DESTINATION_NOT_ALLOWED', `Destination ${offList.map((d) => `'${(d || '(unparseable)').slice(0, 80)}'`).join(', ')} is not on the organization's allowlist (deny by default)`, 'high');
    }
    // Completion C3 (criterion 2): compare the action with the owner's intent contract and the session's cumulative usage.
    if (spec.kind !== 'read') {
      if (!stored && this.o.requireIntentContract && !p.simulation) tighten('BLOCK', 'INTENT_CONTRACT_REQUIRED', 'A state-changing action needs an owner-authorized intent contract on the session', 'high');
      if (stored?.contract.expiresAt !== undefined && now >= stored.contract.expiresAt) tighten('BLOCK', 'INTENT_CONTRACT_EXPIRED', 'The session intent contract has expired', 'medium');
      if (stableRequestId(agent.id, p.requestId, p.idempotencyKey) === undefined && this.o.requireRequestId) tighten('BLOCK', 'REQUEST_ID_REQUIRED', 'A state-changing action needs a stable requestId (retries must reuse it)', 'medium');
    }
    // AUD-6: words limit nothing. A contract authorizes state changes only when it says which tools or kinds, or the session does.
    if (stored && spec.kind !== 'read' && !hasActionLimit(stored.contract) && !session.scopeTools) tighten('BLOCK', 'INTENT_CONTRACT_UNLIMITED', 'The intent contract describes its limit only in words. Name allowedTools or allowedKinds; until then this session can only read', 'medium');
    if (stored) {
      const ck = checkAction(stored.contract, this.backend.intents.usage(session.id), { tool: p.tool, kind: spec.kind, resource, destinationDomains: domains, amount });
      for (const d of ck.deviations) tighten(ck.effect, d.code, d.detail, ck.effect === 'BLOCK' ? 'high' : 'medium');
    }
    // Completion C4: stable logical request identity. A request id already dispatched is never dispatched again.
    let oph: string | undefined;
    let rid = stableRequestId(agent.id, p.requestId, p.idempotencyKey);
    if (rid !== undefined) {
      if (typeof rid !== 'string' || !REQUEST_ID_RE.test(rid) || rid.startsWith(RESERVED_ID)) tighten('BLOCK', 'INVALID_REQUEST_ID', `requestId must be 8-128 characters of [A-Za-z0-9._:-] and must not begin with '${RESERVED_ID}'`, 'medium');
      else {
        rid = journalId(this.backend.intents.journal, agent.orgId, agent.id, rid);
        oph = opHash(p.tool, p.args);
        const j = this.backend.intents.journal.get(agent.orgId, rid);
        if (j && j.opHash !== oph) tighten('BLOCK', 'REQUEST_CONFLICT', 'This request id was already used for a different operation', 'high');
        else if (j) tighten('BLOCK', j.state === 'COMPLETED' ? 'REQUEST_ALREADY_EXECUTED' : j.state === 'FAILED' ? 'REQUEST_FAILED' : 'REQUEST_OUTCOME_UNKNOWN',
          j.state === 'COMPLETED' ? 'This logical request already executed; it is not executed again'
            : j.state === 'FAILED' ? 'This logical request definitively failed; submit a new request id to try again'
            : 'This logical request was dispatched and its outcome is not yet settled; it is never re-dispatched. Wait and query its status; if it stays unsettled (UNKNOWN) an administrator must reconcile it', 'medium');
      }
    }
    // Completion C4 (R17RD provider classes): a LIVE provider without verified fencing/idempotency (P3/P4) cannot have its
    // duplicate or late effects controlled by AIF alone, so high-impact operations need a human decision.
    const adapterFor = this.adapters.get(spec.adapter);
    if (adapterFor && adapterFor.mode === 'live' && (spec.kind === 'financial' || spec.kind === 'destructive')) {
      const pp = providerPolicy(this.effectiveProviderClass(adapterFor), true);
      if (!pp.allowAutomatic) tighten('REQUIRE_APPROVAL', 'PROVIDER_CLASS_INSUFFICIENT', pp.note, 'medium');
    }

    const facts = { destinationDomain: destDomain || undefined, tool: p.tool, kind: spec.kind, agent: agent.id, user: session.userId, env: agent.environment, resource, amount, sensitivity: spec.sensitivity, tainted, injectionSuspected, destinationExternal, hasPii: dlp.hasPii, hasSecrets: dlp.hasSecrets, args: p.args };
    const pr = evaluatePolicy(p.rules, facts, org.defaults[spec.kind]);
    if (pr.effect !== 'ALLOW') tighten(pr.effect, 'POLICY', pr.reason, pr.effect === 'BLOCK' ? 'high' : 'low');
    else reasons.push(pr.reason);

    const rk = assessRisk({ kind: spec.kind, sensitivity: spec.sensitivity, amount, tainted, injectionSuspected, hasPii: dlp.hasPii, hasSecrets: dlp.hasSecrets, destinationExternal });
    const mapped = org.riskMapping[rk.level];
    if (mapped !== 'ALLOW') tighten(mapped, 'RISK_' + rk.level, `Risk ${rk.level} (score ${rk.score}) maps to ${mapped}` + (rk.level === 'CRITICAL' ? '; no emergency workflow is configured' : ''), 'low');

    if (decision === 'ALLOW' && this.o.intentJudge) {
      const j = await outside(() => this.o.intentJudge!({ instruction: session.instruction, tool: p.tool, args: p.args }));
      if (!j.consistent) tighten('REQUIRE_APPROVAL', 'INTENT_MISMATCH', `Semantic check: ${j.reason}`, 'medium');
    }

    // C11: a reopened session runs the operations it was reopened for, each with its own approval, and nothing else (not even a read)
    const resumed = session.taintSources.filter((x) => x.startsWith(RESUMED));
    if (resumed.length) tighten('REQUIRE_APPROVAL', 'SESSION_RESUMED', 'The session had ended and was reopened only for an approved operation', 'low');
    let approval: Approval | undefined;
    // AUD-8: an ordinary agent does not know AIF's approval id. The identical call (same agent, session, tool, arguments, policy) finds its own approval; each is used once.
    const same = { orgId: agent.orgId, agentId: agent.id, sessionId: session.id, tool: p.tool, args: p.args, policyVersion: p.policyVersion, after: turn?.after };
    const approvalId = p.approvalId ?? (decision === 'REQUIRE_APPROVAL' && !p.simulation ? this.approvals.list(agent.orgId, 'APPROVED').find((a) => a.agentId === agent.id && a.sessionId === session.id && a.dedupeKey === hashOf(same) && a.expiresAt > now)?.id : undefined);
    if (decision === 'REQUIRE_APPROVAL' && approvalId) {
      const v = this.approvals.validate(agent.orgId, approvalId, same, now);
      if (v.ok) { approval = v.approval; decision = 'ALLOW'; reasons.push(`Human approval ${v.approval.id} by ${v.approval.decidedBy} covers this exact operation`); }
      else { findings.push({ code: v.code, severity: v.severity, detail: v.detail }); reasons.push(`Approval not accepted: ${v.detail}`); }
    }
    if (resumed.length && !(approval && resumed.includes(RESUMED + approval.id))) { approval = undefined; tighten('BLOCK', 'SESSION_RESUMED_ONLY', 'This session was reopened for another, already approved operation; open a new session for anything else', 'low'); }
    return done({ risk: rk.level, riskScore: rk.score, riskFactors: rk.factors, matchedRules: pr.matched, spec, amount, resource, approval, facts, requestId: oph ? rid : undefined, opHash: oph, destinationDomains: domains, vouch: approval ? undefined : vouch, earlier: turn?.earlier, more: turn?.more, after: turn?.after });
  }

  /** What this call would be among the others of the same operation. Undefined for tools that have none (most writes, every read). */
  private turnOf(orgId: string, spec: ToolSpec, args: Record<string, unknown>, argsHash: string, now: number): (Turn & { opKey: string; filed: string[] }) | undefined {
    if (!isOperation(spec)) return undefined;
    const none = (code: string, detail: string) => ({ stop: { code, detail }, occurrence: 1, attempt: 1, earlier: [], more: 0, opKey: '', filed: [] });
    if (isPayment(spec)) {
      const unnamed = contractProblem(spec); if (unnamed) return none('PAYMENT_IDENTITY_MISSING', `Configuration error: ${unnamed}. Until then it pays nothing`);
      const empty = identityProblem(spec, args); if (empty) return none('PAYMENT_IDENTITY_INCOMPLETE', empty);
      const gap = this.executions.gaps(orgId).find((g) => g.closedAt === undefined);
      if (gap) return none('PAYMENT_HISTORY_GAP', `AIF may have forgotten payments made after ${new Date(gap.knownUntil).toISOString()} (gap ${gap.id}). An administrator must compare with the provider, record what is missing and close the gap with evidence; no approval replaces that`);
      for (const t of this.registry.tools(orgId)) if (isPayment(t) && !this.executions.filed(orgId, t.name, contractOf(t))) this.fileOperations(orgId, t);      // the same invoice may have been paid with another tool
    } else if (!this.executions.filed(orgId, spec.name, contractOf(spec))) this.fileOperations(orgId, spec);
    const amount = spec.amountField ? args[spec.amountField] as number : undefined, { opKey, filed, asked: named } = keysOf(spec, args, argsHash), asked = isPayment(spec) ? [...named, ...unclearAsked(spec, this.registry.tools(orgId), amount)] : named, rank = new Map<string, number>(); asked.forEach((x, i) => rank.has(x.key) || rank.set(x.key, i));
    const hits = new Map<string, Hit & { n: number }>();
    for (const { key, record } of this.executions.operationsUnder(orgId, [...rank.keys()])) {
      const n = rank.get(key)!, h = hits.get(record.executionId), t = this.registry.tool(orgId, record.tool);
      if (asked[n].lens === 'unclear' && t && !filedUnder(t, record).includes(key)) continue;      // it was taken over before its tool was registered; under the contract of today it is known what it was
      if (!h || n < h.n) hits.set(record.executionId, { record, lens: record.tool !== spec.name && asked[n].lens === 'same' ? 'reference' : asked[n].lens, n });
    }
    const ad = this.adapters.get(spec.adapter), cls = ad ? this.effectiveProviderClass(ad) : 'P4';
    return { ...nextTurn([...hits.values()].sort((a, b) => a.record.openedAt - b.record.openedAt), { detailsHash: argsHash, amount, currency: currencyOf(spec, args), now, keyLifetimeMs: ad && ad.mode !== 'live' ? Infinity : cls === 'P1' || cls === 'P2' ? ad?.keyLifetimeMs ?? DEFAULT_KEY_LIFETIME_MS : 0 }), opKey, filed };   // as for PROVIDER_CLASS_INSUFFICIENT: what is not live moves nothing
  }
  /** Makes every earlier record of the tool findable under what identifies an operation today. The old ways of finding it stay. */
  private fileOperations(orgId: string, t: ToolSpec): void {
    if (isOperation(t)) this.backend.tx(() => { if (!this.executions.filed(orgId, t.name, contractOf(t))) this.executions.file(orgId, t.name, contractOf(t), (r) => filedUnder(t, r)); });
  }
  /** Kept under earlier rules, shown under those of today: the organization's words and patterns are hidden. */
  private asToday<T>(orgId: string, v: T): T { return redactTerms(v, termsOf(this.dlpPolicyOf(orgId))).value as T; }
  private keep(orgId: string, args: Record<string, unknown>): Record<string, unknown> { return redactTerms(keptArgs(args), termsOf(this.dlpPolicyOf(orgId))).value as Record<string, unknown>; }

  /** Narrow on purpose: only while nothing untrusted was actually SEEN, and only while the person who wrote it down may still open sessions. */
  private vouched(c: StoredContract | null | undefined, sessionId: string, spec: ToolSpec, args: Record<string, unknown>, t: AgentTaint, now: number): VouchedCall | undefined {
    if (!c?.contract.vouched || t.injectionSuspected || !t.unseenOnly) return undefined;
    try { this.registry.assertCan(c.updatedBy, c.orgId, 'session:open'); } catch { return undefined; } if (this.backend.auth?.credential?.(c.updatedBy)?.disabledAt !== undefined) return undefined;
    return vouchFor(c.contract, this.backend.intents.usage(sessionId), { tool: spec.name, kind: spec.kind, args }, now);
  }

  /**
   * C12: limits per tool (grant.maxPerMinute, grant.maxCount) and per kind of action (limits.perMinuteByKind). They count AUTHORIZED
   * operations, so a held or refused request does not use them up. A bulk size that cannot be read is refused, not guessed.
   */
  private toolLimit(agent: AgentRecord, spec: ToolSpec, args: Record<string, unknown>, now: number): { code: string; detail: string } | undefined {
    const g = agent.grants[spec.name] ?? {}; const n = (k: string) => this.backend.counters.count(agent.id, 'sig', k, now - 60_000);
    if (g.maxCount !== undefined) {
      const v = spec.countField ? args[spec.countField] : undefined; const c = Array.isArray(v) ? v.length : typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined;
      if (c === undefined || c > g.maxCount) return { code: 'BULK_LIMIT', detail: `'${spec.name}' would affect ${c ?? 'an unknown number of'} records; this agent may affect at most ${g.maxCount} at once` };
    }
    if (g.maxPerMinute !== undefined && n('#tool|' + spec.name) >= g.maxPerMinute) return { code: 'TOOL_RATE_LIMITED', detail: `This agent may run '${spec.name}' at most ${g.maxPerMinute} times a minute` };
    const k = agent.limits.perMinuteByKind?.[spec.kind];
    return k !== undefined && n('#kind|' + spec.kind) >= k ? { code: 'KIND_RATE_LIMITED', detail: `This agent may run at most ${k} '${spec.kind}' actions a minute` } : undefined;
  }

  private rejectOversize(agent: AgentRecord, req: ProtectedRequest, policyVersion: number): Inspection {
    return { decision: 'BLOCK', blockedBy: ['REQUEST_TOO_LARGE'], heldBy: [], risk: 'HIGH', riskScore: -1, riskFactors: ['not classified'], reasons: ['Request exceeds the maximum size'], findings: [{ code: 'REQUEST_TOO_LARGE', severity: 'medium', detail: 'Request exceeds the maximum size' }], matchedRules: [], agent, session: this.registry.sessions.get(req.sessionId), argsHash: 'oversize', policyVersion, agentEpoch: agent.epoch, taintCount: 0, injection: false };
  }

  private async commit(req: ProtectedRequest, insp: Inspection, correlationId: string): Promise<Outcome & { execToken?: string }> {
    const { agent, session, spec } = insp; const orgId = agent.orgId;
    // 1. everything asynchronous happens BEFORE the commit step...
    let impact: ImpactReport | undefined;
    if (spec && session && (insp.decision === 'REQUIRE_APPROVAL' || insp.approval))
      impact = await outside(() => assessImpact(spec, req.args, insp.amount, this.adapters.get(spec.adapter)));      // the owner's adapter may ask its system
    // 2. ...so that the commit itself (claims + state changes + audit) is ONE synchronous step with no await inside.
    const r = await this.backend.txDurable(() => {                                                     // S3: group commit (durable before return)
      const c = this.commitSync(req, insp, correlationId, impact); if (!c.notify) return c;
      const accepted = this.desk.accept(orgId, c.approvalId!, { approval: c.notify, kind: spec?.kind }, correlationId), no = accepted.outcome.notice;      // R05: the notice is written down together with the approval
      if (no.decision === 'REFUSED') this.audit.append(orgId, 'notification.refused', correlationId, { agentId: agent.id, approvalId: c.notify.id, event: 'approval.requested', code: no.code, schema: no.schema, note: 'nothing was sent; the approval is unchanged' }, this.now());
      return { ...c, accepted };
    });
    // 3. notification is best-effort and honest: its result is recorded, never assumed. Only the boundary turns the approval into something that leaves AIF.
    const a = r.notify; if (a && 'accepted' in r && r.accepted)
      await this.desk.send(r.accepted, (n) => { this.audit.append(orgId, 'approval.requested', correlationId, { agentId: agent.id, approvalId: a.id, tool: a.tool, notifier: n.notifier, notifierMode: n.notifierMode, delivered: n.delivered, state: n.state, detail: n.detail, notice: n.notice, expiresAt: a.expiresAt, impact: a.summary.impact }, this.now()); });
    return { decision: insp.decision, status: r.status, correlationId, risk: insp.risk, reasons: insp.reasons, findings: insp.findings, approvalId: r.approvalId, execToken: r.execToken,
      explanation: explain({ decision: insp.decision, agent: agent.name, tool: req.tool, risk: insp.risk, reasons: insp.reasons, findings: insp.findings }) };
  }

  /**
   * The ONE place where an authorization is committed. It contains no `await`, so no other request can run between
   * any of its checks and any of its mutations. All checks come first; the approval compare-and-set is the first
   * mutation, and everything after it cannot fail. Either the whole claim succeeds or NOTHING changes.
   * (Single-process guarantee. A shared store must implement this same check-then-mutate unit as one transaction.)
   */
  private claim(r: { insp: Inspection; spec: ToolSpec; session: SessionRecord; args: Record<string, unknown>; idemKey?: string; correlationId: string; now: number }):
    { ok: true; execId: string } | { ok: false; code: string; detail: string; severity: Severity } {
    const { insp, spec, session, now } = r; const agent = insp.agent; const orgId = agent.orgId;
    const fail = (code: string, detail: string, severity: Severity = 'medium') => ({ ok: false as const, code, detail, severity });
    const fresh = this.registry.agents.get(agent.id); const org = this.registry.orgs.get(orgId);
    if (!fresh || fresh.status !== 'active' || fresh.epoch !== insp.agentEpoch || !org || org.suspended)
      return fail('AGENT_CHANGED', 'Agent or organization state changed while the request was being evaluated; denied', 'high');
    if (!this.creds.inForce(insp.call?.credentialId, session.id)) return fail('CREDENTIAL_NOT_IN_FORCE', 'The credential was revoked or expired while the request was being evaluated; denied', 'high');
    const s = this.registry.sessions.get(session.id);
    const t = s ? this.registry.agentTaint(s) : undefined;                               // AUD-4: also what its other sessions read meanwhile
    if (!s || !t || t.marks !== insp.taintCount || t.injectionSuspected !== insp.injection)
      return fail('SESSION_STATE_CHANGED', 'Session provenance changed while the request was being evaluated; resubmit to be re-evaluated');
    if (spec.kind !== 'read') {
      const b = this.executions.blocking(orgId, agent.id, spec.name, insp.argsHash);
      if (b) return fail(b.state === 'UNKNOWN' ? 'UNRESOLVED_EXECUTION' : 'IN_FLIGHT_DUPLICATE', b.state === 'UNKNOWN'
        ? 'An identical operation has an unresolved outcome; an administrator must reconcile it first'
        : 'An identical operation is already authorized or executing; wait for its outcome instead of retrying');
    }
    const today = this.registry.tool(orgId, spec.name); if (!today || contractOf(today) !== contractOf(spec)) return fail('OPERATION_CHANGED', 'What identifies this operation was changed while the request was being evaluated; submit it again');
    const turn = this.turnOf(orgId, spec, r.args, insp.argsHash, now);
    if (turn?.stop) return fail(turn.stop.code, turn.stop.detail);
    if (r.idemKey) {
      const prior = this.containment.idemLookup(orgId, agent.id, r.idemKey);
      if (prior !== undefined) return fail(prior === insp.argsHash ? 'DUPLICATE_OPERATION' : 'IDEMPOTENCY_KEY_REUSE', 'This operation (or its idempotency key) was already authorized; duplicate prevented');
    }
    if (turn && turn.after !== insp.after) return fail('OPERATION_CHANGED', 'The same operation was carried out or settled while the request was being evaluated; submit it again');
    if (insp.amount !== undefined && agent.limits.dailySpend !== undefined && this.containment.spentToday(agent.id, now) + insp.amount > agent.limits.dailySpend)
      return fail('DAILY_SPEND_LIMIT', `Would exceed the agent's daily spending limit of ${agent.limits.dailySpend}`, 'high');
    // Completion C3: cumulative contract limits are re-checked INSIDE the commit transaction (two concurrent requests cannot both fit)
    const contract = this.backend.intents.getContract(session.id);
    if (contract && !insp.approval && spec.kind !== 'read') {
      const ck = checkAction(contract.contract, this.backend.intents.usage(session.id), { tool: spec.name, kind: spec.kind, resource: insp.resource, destinationDomains: insp.destinationDomains ?? [], amount: insp.amount });
      if (ck.deviations.length) return fail(ck.deviations[0].code, ck.deviations[0].detail, 'high');
    }
    const lim = this.toolLimit(fresh, spec, r.args, now); if (lim) return fail(lim.code, lim.detail);   // C12: re-checked in the commit transaction
    if (insp.vouch && vouchKey(this.vouched(contract, session.id, spec, r.args, t, now) ?? { tool: '', args: {}, uses: 0, until: 0, reason: '' }) !== vouchKey(insp.vouch))   // the count is taken in the same transaction: never one use too many
      return fail('VOUCH_NOT_VALID', 'This call was written down in advance, but its uses or its time are over now; submit it again for a person to decide');
    if (insp.approval && !this.approvals.consume(insp.approval.id, orgId))              // compare-and-set: the first (and only failable) mutation
      return fail('APPROVAL_REUSED', 'approval was already used', 'high');
    // ---- from here on nothing can fail ----
    const execId = randomId('jti');
    if (fresh.grants[spec.name]?.maxPerMinute !== undefined) this.backend.counters.record(agent.id, 'sig', '#tool|' + spec.name, now);
    if (fresh.limits.perMinuteByKind?.[spec.kind] !== undefined) this.backend.counters.record(agent.id, 'sig', '#kind|' + spec.kind, now);
    if (spec.kind !== 'read' || !spec.argumentsStayInside) { const { [spec.destinationField ?? '']: _to, ...rest } = r.args; const ps = piecesOf(rest); if (ps.length) this.backend.outgoing.add(orgId, agent.id, sealPieces(this.key, orgId, agent.id, ps), now); }
    if (r.idemKey) this.containment.idemRecord(orgId, agent.id, r.idemKey, insp.argsHash);
    if (spec.kind !== 'read') this.backend.intents.recordUsage(session.id, spec.name, insp.amount);
    if (insp.vouch) { const k = vouchKey(insp.vouch); this.backend.intents.recordUsage(session.id, k, undefined); this.audit.append(orgId, 'provenance.vouch_used', r.correlationId, { agentId: agent.id, sessionId: session.id, tool: spec.name, argsHash: insp.argsHash, by: contract!.updatedBy, contractVersion: contract!.version, reason: insp.vouch.reason, use: this.backend.intents.usage(session.id).vouched?.[k], of: insp.vouch.uses, until: new Date(insp.vouch.until).toISOString() }, now); }
    // reserve() re-applies the limit in the same step as the increment (a conditional UPDATE in SQL). The pre-check above makes a
    // failure impossible; if the invariant is ever violated we throw, and the transaction rolls EVERYTHING back (approval included).
    if (insp.amount !== undefined && !this.containment.reserve(agent.id, insp.amount, now, agent.limits.dailySpend)) throw new Error('spend reservation invariant violated');
    this.executions.open({ id: execId, orgId, agentId: agent.id, sessionId: session.id, tool: spec.name, argsHash: insp.argsHash, sideEffecting: spec.kind !== 'read', amount: insp.amount, idemKey: r.idemKey, approvalId: insp.approval?.id, correlationId: r.correlationId, authorizedAt: now, expiresAt: now + this.o.execTokenTtlMs },
      turn && { keys: turn.filed, opKey: turn.opKey, occurrence: turn.occurrence, attempt: turn.attempt, providerKey: turn.providerKey ?? providerKeyFor({ orgId, tool: spec.name, ...turn }), detailsHash: insp.argsHash, currency: currencyOf(spec, r.args), args: this.keep(orgId, r.args), workspace: insp.call?.workspace, requestId: insp.requestId, contractVersion: contract?.version });
    if (turn) insp.operation = { key: turn.opKey, occurrence: turn.occurrence, attempt: turn.attempt };
    return { ok: true, execId };
  }

  private commitSync(req: ProtectedRequest, insp: Inspection, correlationId: string, impact: ImpactReport | undefined): { execToken?: string; approvalId?: string; status: Outcome['status']; notify?: Approval } {
    const now = this.now(); const { agent, session, spec } = insp; const orgId = agent.orgId;
    this.containment.recordCall(agent.id, req.tool + ':' + insp.argsHash, now);
    let execToken: string | undefined; let approvalId: string | undefined = insp.approval?.id;
    let status: Outcome['status']; let notify: Approval | undefined; let execId: string | undefined;

    if (insp.decision === 'ALLOW' && spec && session) {
      const cl = this.claim({ insp, spec, session, args: req.args, idemKey: spec.requiresIdempotencyKey ? req.idempotencyKey : undefined, correlationId, now });
      if (cl.ok) execId = cl.execId;
      else {   // lost a race (or state changed): NOTHING was claimed, so downgrade and fall through
        insp.findings.push({ code: cl.code, severity: cl.severity, detail: cl.detail }); insp.reasons.push(cl.detail);
        insp.decision = cl.code === 'APPROVAL_REUSED' ? 'REQUIRE_APPROVAL' : 'BLOCK';
        insp.approval = undefined; approvalId = undefined;
      }
    }
    if (insp.decision === 'ALLOW' && spec && session && execId) {
      const claims: ExecClaims = { v: 1, jti: execId, org: orgId, agent: agent.id, session: session.id, tool: spec.name, aud: spec.adapter, argsHash: insp.argsHash, epoch: insp.agentEpoch, polv: insp.policyVersion, apr: insp.approval?.id, amt: insp.amount, idem: typeof req.idempotencyKey === 'string' ? req.idempotencyKey.slice(0, 200) : undefined, rk: insp.risk, iat: now, exp: now + this.o.execTokenTtlMs, rid: insp.requestId, oph: insp.opHash, crd: insp.call?.credentialId, cv: this.backend.intents.getContract(session.id)?.version, hp: session.userId };
      execToken = this.kr.signToken(claims); status = 'AUTHORIZED';
    } else if (insp.decision === 'REQUIRE_APPROVAL' && spec && session) {
      const a = this.approvals.create({ orgId, agentId: agent.id, sessionId: session.id, requestedBy: session.userId, tool: spec.name, args: req.args, policyVersion: insp.policyVersion, after: insp.after, summary: { risk: insp.risk, reasons: [...(insp.earlier ?? []).map((e) => describeEarlier(this.asToday(orgId, e))), ...(insp.more ? [`${insp.more} more earlier ones are not shown here; see the list of operations`] : []), ...insp.reasons], impact, ...(insp.earlier?.length ? { earlier: insp.earlier.map((e) => this.asToday(orgId, e)), after: insp.after } : {}) } }, now, this.o.approvalTtlMs);
      approvalId = a.id; status = 'PENDING_APPROVAL'; notify = a;
    } else status = 'DENIED';

    const top = insp.findings.reduce<Finding | undefined>((m, f) => (!m || SEV[f.severity] > SEV[m.severity] ? f : m), undefined);
    if (top && SEV[top.severity] >= SEV.high) {
      this.raiseIncident(orgId, top.code, top.severity, agent.id, session?.id, correlationId, top.detail);
      const n = this.containment.recordViolation(agent.id, now);
      const fresh = this.registry.agents.get(agent.id);
      if (fresh && fresh.status === 'active' && n >= this.o.breakerThreshold)
        this.raiseIncident(orgId, 'CIRCUIT_BREAKER', 'critical', agent.id, session?.id, correlationId, `${n} security violations within the breaker window`);
    }

    const bev = { tool: req.tool, amount: insp.amount, destination: insp.facts?.destinationDomain as string | undefined };
    if (spec) {
      for (const an of this.baselines.check(agent.id, bev, now)) {
        this.audit.append(orgId, 'anomaly.detected', correlationId, { agentId: agent.id, tool: req.tool, code: an.code, severity: an.severity, detail: an.detail, evidence: an.evidence, note: 'alert only; did not alter the authorization decision' }, now);
        if (SEV[an.severity] >= SEV.medium) this.raiseIncident(orgId, 'ANOMALY_' + an.code, an.severity, agent.id, session?.id, correlationId, an.detail);
      }
    }
    this.baselines.observe(agent.id, bev, insp.decision === 'ALLOW' ? 'allowed' : insp.decision === 'BLOCK' ? 'blocked' : 'other', now);
    const words = termsOf(this.dlpPolicyOf(orgId)), hide = (v: unknown) => redactTerms(v, words).value;     // the audit keeps the hash of the arguments, not the organization's own secret words
    this.audit.append(orgId, 'decision', correlationId, {
      agentId: agent.id, userId: session?.userId, sessionId: session?.id, credentialId: insp.call?.credentialId, tool: req.tool, resource: hide(insp.resource), args: insp.argsHash === 'oversize' ? '[omitted: oversize request]' : hide(req.args), argsHash: insp.argsHash,
      provenance: { instructionHash: session ? hashOf(session.instruction) : undefined, tainted: session?.tainted, taintSources: session?.taintSources, injectionSuspected: session?.injectionSuspected, influence: 'inferred (session-level taint, not observed causation)' },
      policyVersion: insp.policyVersion, matchedRules: insp.matchedRules, risk: insp.risk, riskScore: insp.riskScore, riskFactors: insp.riskFactors,
      decision: insp.decision, reasons: insp.reasons, findings: insp.findings, approvalId, status,
      requestId: insp.requestId, opHash: insp.opHash, operation: insp.operation, intentContract: session ? this.backend.intents.getContract(session.id)?.contractHash : undefined,
    }, now);
    return { execToken, approvalId, status, notify };
  }

  private raiseIncident(orgId: string, code: string, severity: Severity, agentId: string | undefined, sessionId: string | undefined, correlationId: string, summary: string): Incident {
    const inc: Incident = { id: randomId('inc', 6), orgId, category: CATEGORY[code] ?? 'Abnormal agent behavior', severity, agentId, sessionId, correlationId, summary, containment: [], status: 'OPEN', createdAt: this.now() };
    const agent = agentId ? this.registry.agents.get(agentId) : undefined;
    if (agent && agent.status === 'active' && this.o.autoSuspendSeverities.includes(severity)) {
      this.suspendInternal(agent);
      inc.containment.push('agent suspended', 'execution tokens invalidated', 'pending approvals cancelled'); inc.status = 'CONTAINED';
    }
    this.backend.incidents.add(inc);
    this.audit.append(orgId, 'incident.raised', correlationId, { incidentId: inc.id, category: inc.category, severity, agentId, summary, containment: inc.containment }, this.now());
    return inc;
  }
  private suspendInternal(agent: AgentRecord): void { this.registry.setAgentStatus(agent.id, 'suspended', true); this.creds.end({ agentId: agent.id }, 'agent suspended'); this.approvals.revokeOpen(agent.orgId, agent.id); }

  /**
   * Fail closed BEFORE anything else (and before any write) when the backend cannot prove the database is current
   * (restored/copied older database, missing/corrupt anchor, unanchored history). Nothing can be audited in that state:
   * the database refuses writes until recovery; the refusal is returned to the caller.
   */
  private restoreBlock(correlationId: string, tool?: unknown): Outcome | undefined {
    let r: { blocked: boolean; status: string; detail: string } | undefined;
    try { r = this.backend.restoreState?.(); } catch (e) { r = { blocked: true, status: 'UNKNOWN', detail: String((e as Error)?.message) }; }
    if (!r?.blocked) return undefined;
    return { ...this.deny(correlationId, 'RESTORE_RECOVERY_REQUIRED', `Database freshness cannot be established (${r.status}): ${r.detail}. Enforcement is refused until an operator completes restore recovery.`, 'critical', String(tool ?? 'unknown')), status: 'FAILED_CLOSED' };
  }
  private deny(correlationId: string, code: string, detail: string, severity: Severity = 'high', tool = 'unknown', risk: Risk = 'HIGH'): Outcome {
    const f: Finding = { code, severity, detail };
    return { decision: 'BLOCK', status: 'DENIED', correlationId, risk, reasons: [detail], findings: [f], explanation: explain({ decision: 'BLOCK', agent: 'unknown', tool, risk, reasons: [detail], findings: [f] }) };
  }
  private failClosed(correlationId: string, req: ProtectedRequest, e: unknown, orgId?: string): Outcome & { execToken?: undefined } {
    try { this.audit.append(orgId ?? '_unauthenticated', 'fail_closed', correlationId, { tool: String(req?.tool), error: String((e as Error)?.message) }, this.now()); } catch { /* audit unavailable: still deny */ }
    return { ...this.deny(correlationId, 'FAIL_CLOSED', 'Internal error while enforcing policy; request denied (fail closed)', 'high', String(req?.tool)), status: 'FAILED_CLOSED' };
  }
}
