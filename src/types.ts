export type Decision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
export type Risk = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Trust = 'OWNER' | 'TRUSTED_SYSTEM' | 'UNTRUSTED_EXTERNAL';
export type ToolKind = 'read' | 'write' | 'financial' | 'destructive' | 'export' | 'disclose' | 'network';
export type Effect = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'READ_ONLY';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type Role = 'SUPER_ADMIN' | 'ORG_ADMIN' | 'SECURITY_ENGINEER' | 'SECURITY_ANALYST' | 'APPROVER' | 'AUDITOR';
export type Permission =
  | 'agent:manage' | 'agent:suspend' | 'policy:write' | 'policy:read' | 'approval:decide'
  | 'audit:read' | 'incident:read' | 'killswitch' | 'org:manage' | 'integration:manage' | 'simulate'
  | 'execution:read' | 'execution:resolve'
  /** Batch 3: open an agent session on behalf of the authenticated user and register content entering it (owner application). */
  | 'session:open';

export type Op = 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'in' | 'notIn' | 'exists';
export interface Condition { field: string; op: Op; value?: unknown }
export interface PolicyRule { id: string; description: string; effect: Effect; priority: number; enabled: boolean; conditions: Condition[] }

export interface ToolSpec {
  name: string;
  kind: ToolKind;
  adapter: string;
  sensitivity?: 'public' | 'internal' | 'confidential' | 'restricted';
  params: Record<string, 'string' | 'number' | 'boolean' | 'object' | 'array'>;
  required?: string[];
  amountField?: string;
  destinationField?: string;
  urlFields?: string[];
  resourceField?: string;
  /** Label for the trust of data this tool RETURNS. Tools returning third-party content must be UNTRUSTED_EXTERNAL. */
  outputTrust?: Trust;
  /** AUD-7: a trusted system still stores what strangers wrote (a customer's note). Sentences in its answers count as untrusted, except in the fields named here ('*': all). */
  trustedText?: string[];
  requiresIdempotencyKey?: boolean;
  /** Declared by the tool catalog: can the effect be undone? Left undefined when unknown (impact report then says so). */
  reversible?: boolean;
  /** Name of an arg holding an array (length) or number that is the count of affected resources. */
  countField?: string;
  /** Completion C2 (criterion 8): redaction of the result before it reaches the agent. Default 'mask'. 'none' must be a
   *  deliberate registration choice (audited with the tool registration). */
  resultRedaction?: 'mask' | 'none';
  /** AUD-3: only for reads. The arguments go to a system of your own and nowhere else (a customer database, not a web search). Unless this is said,
   *  the arguments of a read are treated as data that leaves: no credentials, no organization terms, personal data as for outgoing actions. */
  argumentsStayInside?: boolean;
  /** AUD-5: fields that look like an address, but are only data (a link in a note). Nothing is sent there. */
  notDestinations?: string[];
  /** AUD-5: the one place this tool always sends to, when no argument names it. Must be on the organization's list like any other. */
  fixedDestination?: string;
  /** Which arguments say that two calls mean the SAME business event (src/operations.ts, docs/platform/IDEMPOTENCY.md). A financial tool cannot be
   *  registered or used without it. `identity`: who is paid and under which reference. `reference`: which of these is the invoice, order or case number,
   *  or 'none' when there is none. `currency`: a parameter, or a fixed code. `group`: compare only with payment tools of this group (normally: with all).
   *  `similar: 'ask'`: also ask a person when the same receiver gets the same amount under another reference. Finished ones are never forgotten. */
  operation?: { identity: string[]; reference?: string[] | 'none'; currency?: string; group?: string; similar?: 'ask' };
}

export interface OrgRecord {
  id: string; name: string; suspended: boolean;
  trustedDomains: string[];
  defaults: Record<ToolKind, Effect>;
  riskMapping: Record<Risk, Decision>;
}
export interface UserRecord { id: string; orgId: string; role: Role }
export interface AgentRecord {
  id: string; orgId: string; name: string; keyHash: string;
  status: 'active' | 'suspended' | 'revoked';
  /** Bumped on suspend/revoke/rotate: invalidates every outstanding execution token. */
  epoch: number;
  /** maxPerMinute and maxCount (affected records, from the tool's countField): C12 limits per tool */
  grants: Record<string, { maxAmount?: number; maxPerMinute?: number; maxCount?: number }>;
  limits: { perMinute?: number; dailySpend?: number; perMinuteByKind?: Partial<Record<ToolKind, number>> };
  environment: string;
  keyIssuedAt?: number;
}
export interface SessionRecord {
  id: string; orgId: string; agentId: string; userId: string;
  instruction: string; scopeTools?: string[];
  tainted: boolean; injectionSuspected: boolean; taintSources: string[];
  createdAt: number; expiresAt: number;
}

export interface Finding { code: string; severity: Severity; detail: string }
export interface Incident {
  id: string; orgId: string; category: string; severity: Severity; agentId?: string; sessionId?: string;
  correlationId: string; summary: string; containment: string[]; status: 'OPEN' | 'CONTAINED'; createdAt: number;
}

/**
 * Lifecycle of one authorized execution.
 *   PENDING    authorized (token issued, spend/idempotency reserved); the adapter has NOT been called
 *   EXECUTING  the token was atomically consumed and the adapter call is in flight
 *   SUCCEEDED  the adapter reported success (definitive)
 *   FAILED     definitively did NOT happen (never started, or the adapter proved it rejected the request)
 *   UNKNOWN    the outcome cannot be established (timeout, ambiguous error). NEVER treated as "did not happen".
 */
export type ExecState = 'PENDING' | 'EXECUTING' | 'SUCCEEDED' | 'FAILED' | 'UNKNOWN';
export interface Outcome {
  decision: Decision;
  status: 'EXECUTED' | 'DENIED' | 'PENDING_APPROVAL' | 'FAILED_CLOSED' | 'AUTHORIZED';
  correlationId: string;
  risk: Risk;
  explanation: string;
  reasons: string[];
  findings: Finding[];
  approvalId?: string;
  result?: unknown;
  /** Present once an execution was attempted. UNKNOWN means the operation may or may not have happened. */
  executionState?: ExecState;
}

export class AifError extends Error {
  code: string;
  constructor(code: string, message: string) { super(message); this.code = code; this.name = 'AifError'; }
}
/** The mark of a session whose agent can read things AIF never sees. */
export const UNSEEN = 'outside AIF: files, pages and messages this agent reads by itself';
