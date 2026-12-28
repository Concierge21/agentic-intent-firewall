import type { NoticeState, SettledState } from './notification-boundary.ts';
import type { Evidence, HistoryGap, OperationRecord, OperationState, Reconciliation } from './operations.ts';
/** What the engine states about an operation when it is authorized; the rest comes from the execution. `keys`: under which it can be found. */
export type NewOperation = Omit<OperationRecord, 'executionId' | 'orgId' | 'tool' | 'agentId' | 'sessionId' | 'amount' | 'approvalId' | 'state' | 'openedAt' | 'updatedAt' | 'origin' | 'evidence' | 'answer'> & { keys: readonly string[] };
import type { AuditEntry } from './audit.ts';
import type { Approval, ApprovalCheck, ApprovalStatus, BindingInput } from './approvals.ts';
import type { ExecutionRecord, BeginResult } from './executions.ts';
import type { PolicyVersion } from './policy.ts';
import type { IntentJournalPort } from './eij.ts';
import type { SessionUsage, StoredContract } from './intent.ts';
import type { AgentRecord, ExecState, Incident, OrgRecord, Permission, Role, SessionRecord, ToolSpec, UserRecord } from './types.ts';

/**
 * Storage ports. The Firewall depends ONLY on these interfaces.
 * Adapters: in-memory (default, zero dependencies, state lost on exit) and SQLite (src/sqlite, durable).
 * No PostgreSQL adapter exists.
 */
export interface MapLike<T> { get(id: string): T | undefined; has(id: string): boolean }

export interface AgentTaint { tainted: boolean; injectionSuspected: boolean; marks: number; from: string[]; /** nothing untrusted was SEEN; the agent only could have read something */ unseenOnly: boolean }
export interface DirectoryPort {
  orgs: MapLike<OrgRecord>; users: MapLike<UserRecord>; agents: MapLike<AgentRecord>; sessions: MapLike<SessionRecord>;
  createOrg(id: string, name: string, opts?: Partial<Pick<OrgRecord, 'trustedDomains' | 'defaults' | 'riskMapping'>>): OrgRecord;
  addUser(orgId: string, id: string, role: Role): UserRecord;
  assertCan(userId: string, orgId: string, perm: Permission): UserRecord;
  registerTool(orgId: string, spec: ToolSpec): ToolSpec;
  tools(orgId: string): ToolSpec[];
  tool(orgId: string, name: string): ToolSpec | undefined;
  registerAgent(orgId: string, p: { name: string; grants: AgentRecord['grants']; limits?: AgentRecord['limits']; environment?: string }): { agent: AgentRecord; apiKey: string };
  rotateKey(agent: AgentRecord): string;
  authenticate(apiKey: string): AgentRecord | null;
  openSession(p: { orgId: string; agentId: string; userId: string; instruction: string; scopeTools?: string[]; ttlMs: number }, now: number): SessionRecord;
  setAgentStatus(agentId: string, status: AgentRecord['status'], bumpEpoch: boolean): void;
  setKeyIssuedAt(agentId: string, ts: number): void;
  setOrgSuspended(orgId: string, on: boolean): void;
  taintSession(sessionId: string, source: string, injection: boolean): void;
  /** C11: gives an ended session time again and adds `mark` to its history, in one step. Never shortens it. */
  resumeSession(orgId: string, sessionId: string, mark: string, until: number): void;
  /** AUD-4: taint of all sessions of this agent that were open at the same time as `s` (itself included). What one session read, the agent knows. */
  agentTaint(s: SessionRecord): AgentTaint;
  /** Ends a session now. */
  endSession(orgId: string, sessionId: string, now: number): void;
  /** Ends every open session of an agent; answers how many. */
  endSessionsOf(orgId: string, agentId: string, now: number): number;
  /** Batch 7.3 (read-only): every agent registered in `orgId`, any status. Never another organization's. */
  listAgents(orgId: string): AgentRecord[];
}

export interface PolicyPort {
  current(orgId: string): PolicyVersion;
  publish(orgId: string, rules: unknown, changedBy: string, note: string, now: number): PolicyVersion;
  history(orgId: string): PolicyVersion[];
  verify(orgId: string): boolean;
}

export interface ApprovalPort {
  create(b: BindingInput & { requestedBy: string; summary: Approval['summary'] }, now: number, ttlMs: number): Approval;
  get(orgId: string, id: string): Approval | undefined;
  list(orgId: string, status?: ApprovalStatus): Approval[];
  decide(approvalId: string, approver: UserRecord, decision: 'APPROVED' | 'REJECTED', reason: string, now: number): Approval;
  validate(orgId: string, id: string, cur: BindingInput, now: number): ApprovalCheck;
  /** Atomic compare-and-set APPROVED -> CONSUMED. Exactly one caller - in any process - can ever get `true`. */
  consume(id: string, orgId?: string): boolean;
  revoke(orgId: string, id: string): boolean;
  revokeOpen(orgId: string, agentId?: string): number;
}

export interface AuditPort {
  append(orgId: string, type: string, correlationId: string, data: Record<string, unknown>, now: number): AuditEntry;
  verify(orgId: string): { ok: boolean; checked: number; brokenAt?: number; reason?: string };
  head(orgId: string): { seq: number; hash: string; sig: string } | null;
  query(orgId: string, f?: { type?: string; agentId?: string; tool?: string; decision?: string; from?: number; to?: number; correlationId?: string }): AuditEntry[];
  exportJsonl(orgId: string): string;
  /** TEST ONLY. Returns entries for tamper simulation; on non-memory backends mutations are NOT persisted. */
  _unsafeChain(orgId: string): AuditEntry[];
}

/** Execution ledger + replay guard. Every state change is a compare-and-set on the record's state. */
export interface LedgerPort {
  /** With `operation`: throws when the same operation is already open. The record then moves together with the execution. */
  open(r: Omit<ExecutionRecord, 'state' | 'history' | 'startedAt' | 'finishedAt' | 'detail'>, operation?: NewOperation): void;
  /** Everything filed under one of these keys that left AIF or still may, oldest first (no NOT_SENT). One record may come under several keys. */
  operationsUnder(orgId: string, keys: readonly string[]): Array<{ key: string; record: OperationRecord }>;
  operationOf(executionId: string): OperationRecord | undefined;
  /** newest first */
  listOperations(orgId: string, f: { tool?: string; state?: OperationState; limit: number }): OperationRecord[];
  /** One that AIF did not start itself: written down by a person, or known only from the history outside the database. False: it is there already. */
  addOperation(r: OperationRecord, keys: readonly string[]): boolean;
  /** Without its execution: that one is final, or no longer known. Compare-and-set along OPERATION_MOVES. */
  moveOperation(executionId: string, to: OperationState, now: number): boolean;
  operationAnswered(executionId: string, answer: string): void;
  addEvidence(executionId: string, e: Reconciliation): void;
  evidenceOf(executionId: string): Reconciliation[];
  /** Have all records of this tool been filed under this contract? Only the last one counts: what is paid under another one in between has to be filed again. */
  filed(orgId: string, tool: string, contract: string): boolean;
  file(orgId: string, tool: string, contract: string, keysFor: (r: OperationRecord) => readonly string[]): number;
  openGap(g: HistoryGap): void;
  gaps(orgId: string): HistoryGap[];
  closeGap(orgId: string, id: string, by: string, evidence: Evidence & { note: string }, now: number): boolean;
  has(id: string): boolean;
  get(id: string): ExecutionRecord | undefined;
  list(orgId: string, state?: ExecState): ExecutionRecord[];
  /** THE authority to call an adapter: PENDING -> EXECUTING, granted to exactly one caller across ALL processes. */
  begin(id: string, now: number): BeginResult;
  /** nothingSent: the adapter was certainly never called (it matters for the operation, not for the execution) */
  transition(id: string, to: ExecState, from: ExecState[], now: number, detail?: string, nothingSent?: boolean): boolean;
  blocking(orgId: string, agentId: string, tool: string, argsHash: string): ExecutionRecord | undefined;
  hasExpiredPending(now: number): boolean;
  expirePending(now: number): ExecutionRecord[];
  recoverStale(olderThan: number, now: number): ExecutionRecord[];
  prune(now: number, retentionMs: number): number;
}

/** Spend reservations and idempotency keys (durable in the SQLite backend). */
export interface SpendIdemPort {
  spentToday(agentId: string, now: number): number;
  /** Reserve atomically; with `limit`, the check and the increment are ONE step. false => nothing changed. */
  reserve(agentId: string, amount: number, now: number, limit?: number): boolean;
  release(agentId: string, amount: number, now: number): void;
  idemLookup(orgId: string, agentId: string, key: string): string | undefined;
  idemRecord(orgId: string, agentId: string, key: string, argsHash: string): void;
}

/** Session 2 (P-15): per-organization DLP policy, versioned (compare-and-set) and never deleted. */
export interface DlpPolicyPort {
  get(orgId: string): { version: number; policy: import('./dlp.ts').DlpPolicy; updatedBy: string; updatedAt: number } | undefined;
  put(orgId: string, policy: import('./dlp.ts').DlpPolicy, expectedVersion: number, by: string, at: number): boolean;
}

/** AUD-8: what an agent has sent in small pieces, sealed; the store never sees the text (src/outgoing.ts). */
export interface OutgoingPort { add(orgId: string, agentId: string, sealed: string, at: number): void; /** newest `max`, oldest first */ recent(orgId: string, agentId: string, since: number, max: number): string[]; prune(before: number): void }

/** A notice on its way out (src/notice-desk.ts). `body` is the finished, checked notice; nothing of the approval is here but its number. */
export interface StoredNotice {
  id: string; orgId: string; approvalId: string; correlationId: string; channel: string; /** keyed hash of the receiver; '' when the channel does not say where it goes */ destination: string;
  body: string; mac: string; state: NoticeState; /** how often a channel was given it */ rounds: number; leaseUntil: number; code?: string; createdAt: number; updatedAt: number;
}
export interface NoticePort {
  add(n: StoredNotice): void; get(orgId: string, id: string): StoredNotice | undefined; /** newest first */ list(orgId: string, max: number): StoredNotice[];
  /** Compare-and-set: of all callers in all processes one gets `true`. A notice whose claim is not over can be claimed only while it is PENDING. */
  claim(id: string, owner: string, now: number, leaseUntil: number, maxRounds: number): boolean;
  /** Only for the one who holds the claim. */ settle(id: string, owner: string, state: SettledState, code: string, now: number): boolean;
  /** Ends an unfinished one nobody holds; `leaseUntil` as it was read. */ end(id: string, leaseUntil: number, state: 'FAILED' | 'UNKNOWN', code: string, now: number): boolean;
  postpone(id: string, until: number): void;
  /** unfinished, and nobody holds it any more */ lapsed(now: number, max: number): StoredNotice[]; nextLease(): number | undefined;
  /** settled ones only */ prune(before: number): void;
}

/** Session 2 (P-26): sliding-window event counters for rate, loop and circuit-breaker decisions. */
export interface CounterPort {
  /** Number of events with at > since. */
  count(agentId: string, kind: 'call' | 'sig' | 'violation', key: string, since: number): number;
  record(agentId: string, kind: 'call' | 'sig' | 'violation', key: string, at: number): void;
  prune(before: number): void;
}

/** Completion C3/C4: session intent contracts, cumulative session usage, and the Execution Intent Journal. */
export interface IntentPort {
  journal: IntentJournalPort;
  getContract(sessionId: string): StoredContract | undefined;
  /** Compare-and-set on version (0 = create). False if the stored version differs. */
  putContract(c: StoredContract, expectedVersion: number): boolean;
  usage(sessionId: string): SessionUsage;
  recordUsage(sessionId: string, tool: string, amount: number | undefined): void;
}

export interface IncidentPort { add(i: Incident): void; list(orgId: string): Incident[] }

/* ---- Batch 3: administrator authentication state (tables admin_tokens = migration 4, admin_credentials + auth_throttle = migration 5) ---- */
export interface AdminCredential { userId: string; orgId: string; passwordHash: string; createdAt: number; updatedAt: number; disabledAt?: number; disabledBy?: string }
export interface AdminTokenRecord {
  id: string; orgId: string; userId: string; tokenHash: string; label: string;
  createdAt: number; expiresAt: number; revokedAt?: number; revokedBy?: string; lastUsedAt?: number;
}
/** Second factor of one administrator. `secret` set = in use; `pending` = offered but not confirmed yet. Both are encrypted, recovery codes are hashes. */
export interface SecondFactor { userId: string; orgId: string; secret?: string; pending?: string; pendingAt?: number; lastStep: number; recovery: string[] }
export interface ThrottleScope { scope: string; max: number }
export type ThrottleResult = { ok: true } | { ok: false; scope: string; retryAfterMs: number };
/**
 * Durable in the SQLite backend (shared by every process on the database); in-memory otherwise.
 * Stores only HASHES: Argon2id PHC strings for passwords, HMAC-SHA256 hex for tokens. Never a raw password or token.
 */
export interface AuthPort {
  credential(userId: string): AdminCredential | undefined;
  /** Creates or replaces the password hash of a user of `orgId`. Refuses (CONFLICT) a disabled credential, NOT_FOUND for a user of another org. */
  setPassword(orgId: string, userId: string, passwordHash: string, now: number): void;
  /** Permanent. Returns false when there is no active credential. */
  disableCredential(orgId: string, userId: string, by: string, now: number): boolean;
  issueToken(t: Omit<AdminTokenRecord, 'revokedAt' | 'revokedBy' | 'lastUsedAt'>): void;
  /** The token ONLY if unrevoked, unexpired at `now` and (with idleMs) used within idleMs: the conditions are part of the query. */
  activeToken(id: string, now: number, idleMs?: number): AdminTokenRecord | undefined;
  getToken(orgId: string, id: string): AdminTokenRecord | undefined;
  /** Records last use (at most once per minIntervalMs, to keep reads cheap). */
  touchToken(id: string, now: number, minIntervalMs: number): void;
  revokeToken(orgId: string, id: string, by: string, now: number): boolean;
  revokeUserTokens(orgId: string, userId: string, by: string, now: number): number;
  listTokens(orgId: string, userId?: string): AdminTokenRecord[];
  /** ONE atomic step: charges one attempt to EVERY scope, or (if any scope is exhausted in its window) to none. */
  throttleTake(scopes: ThrottleScope[], windowMs: number, now: number): ThrottleResult;
  /** After a successful login: the account's counter restarts; a source's counter gets the charged attempt back. */
  throttleClear(scope: string, now: number): void;
  throttleRefund(scope: string, now: number): void;
  throttlePrune(now: number, windowMs: number): number;
  secondFactor(userId: string): SecondFactor | undefined;
  /** Replaces the whole record. NOT_FOUND for a user of another organization. */
  putSecondFactor(orgId: string, userId: string, f: Omit<SecondFactor, 'userId' | 'orgId'>, now: number): void;
  /** Compare-and-set: true for exactly ONE caller per time step, and never for an earlier step. */
  useCodeStep(userId: string, secret: string, step: number, now: number): boolean;
  /** Compare-and-set: true for exactly ONE caller per recovery code. */
  useRecoveryCode(userId: string, hash: string, now: number): boolean;
}

/* ---- short-lived agent credentials (migration 11) ---- */
export interface AgentTicket { id: string; orgId: string; agentId: string; sessionId: string; secretHash: string; epoch: number; createdBy: string; createdAt: number; expiresAt: number; usedAt?: number; droppedAt?: number; credentialId?: string }
export interface AgentCredentialRecord {
  id: string; /** all renewals of one enrollment */ family: string; gen: number; orgId: string; agentId: string; sessionId: string; userId: string;
  /** where it was issued, as AIF itself saw it: one agent room, one listed computer, or this process */ workspace: string;
  publicKey: string; tools: string[]; /** hash of policy, contract, grants, limits and scope at issue */ context: string; epoch: number;
  issuedAt: number; expiresAt: number; supersededAt?: number; nextId?: string; revokedAt?: number; revokedFor?: string;
}
export interface CredentialWhere { family?: string; sessionId?: string; agentId?: string; orgId?: string }
/** Holds no secret: hashes of tickets and public keys. Shared by every process on the database. */
export interface CredentialPort {
  putTicket(t: AgentTicket): void; ticket(id: string): AgentTicket | undefined;
  /** Compare-and-set: true for exactly ONE caller. */
  useTicket(id: string, now: number): boolean; ticketGave(id: string, credentialId: string): void; dropTickets(w: CredentialWhere, now: number): void;
  put(c: AgentCredentialRecord): void; get(id: string): AgentCredentialRecord | undefined;
  /** Compare-and-set: true for exactly ONE renewal. */
  supersede(id: string, nextId: string, now: number): boolean; revoke(w: CredentialWhere, reason: string, now: number): number; live(w: CredentialWhere, now: number): AgentCredentialRecord[];
  /** true for the first use of this number by this credential, in any process. */
  useProof(credentialId: string, nonce: string, now: number): boolean;
  /** Latest time this organization has seen; it only grows, except for setTime (an administrator's decision). */
  seen(orgId: string): number; sawTime(orgId: string, now: number): void; setTime(orgId: string, now: number): void; prune(now: number): void;
}

export interface Backend {
  kind: 'memory' | 'sqlite';
  /** A read-only backend can inspect (verify audit, provenance, scorecards) but cannot enforce: every enforcement call fails closed. */
  readOnly?: boolean;
  registry: DirectoryPort; policies: PolicyPort; approvals: ApprovalPort; audit: AuditPort;
  ledger: LedgerPort; spend: SpendIdemPort; incidents: IncidentPort;
  intents: IntentPort; counters: CounterPort; dlpPolicies: DlpPolicyPort; credentials: CredentialPort; outgoing: OutgoingPort; notices: NoticePort;
  /** Administrator authentication state (Batch 3). Optional so that hand-built test backends stay valid; the HTTP server refuses a backend without it. */
  auth?: AuthPort;
  /**
   * Runs `fn` as ONE atomic unit. SQLite: a BEGIN IMMEDIATE transaction (nested calls become savepoints; any exception
   * rolls back everything). Memory: just runs `fn` (synchronous, so atomic w.r.t. the event loop, but NO rollback).
   * `fn` must be synchronous: a transaction must never span an `await`.
   */
  tx<T>(fn: () => T): T;
  /**
   * Session 3 (criterion 13): group commit. Runs fn in its own savepoint inside a shared transaction with every other fn
   * queued in the same event-loop turn, and resolves ONLY after that transaction has durably committed. Same isolation as
   * running the fns one after another; same durability as tx(); one fsync set per batch instead of per call.
   */
  txDurable<T>(fn: () => T): Promise<T>;
  close(): void;
  /** Rollback guard (SQLite file backends). `blocked` = the database cannot be proven current: every enforcement call fails closed. */
  restoreState?(): { blocked: boolean; status: string; detail: string };
}
