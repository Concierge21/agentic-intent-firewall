/**
 * Platform v1: the internal agents' permission matrix. THE single source of what each internal agent may ask for.
 *
 * The internal agents are ordinary AIF clients: every capability below is an AIF tool, and every call passes the same
 * authentication, contract, grant, rate, DLP, approval, journal and audit path as a customer's agent. The matrix is frozen,
 * its hash is pinned by test/ops/boundary.test.ts, and no tool can change it: this file is a PROTECTED path in the change
 * pipeline (src/ops/changes.ts), so an internal agent cannot even propose an edit to it.
 */
import type { ToolKind, ToolSpec } from '../types.ts';

export const OPS_ORG = 'aif-ops';
export type OpsRole = 'maintenance' | 'backup' | 'verifier' | 'research' | 'defense';
export const OPS_ROLES: readonly OpsRole[] = ['maintenance', 'backup', 'verifier', 'research', 'defense'];

interface OpsTool { kind: ToolKind; params: ToolSpec['params']; grantedTo: readonly OpsRole[]; perRun?: number; untrusted?: true; reversible?: boolean; purpose: string }
const O = 'object' as const, S = 'string' as const;

export const OPS_TOOLS: Readonly<Record<string, OpsTool>> = Object.freeze({
  // ---- observation (structured facts only: codes, ids, counts, hashes; never free text written by a monitored agent)
  observe_health:        { kind: 'read', params: {}, grantedTo: ['maintenance'], purpose: 'run every health check against the protected AIF instance and the source tree' },
  observe_events:        { kind: 'read', params: {}, grantedTo: ['defense'], purpose: 'security events of the protected instance, projected to codes and ids' },
  observe_recovery:      { kind: 'read', params: {}, grantedTo: ['backup', 'verifier'], purpose: 'recovery points and their verification state' },
  observe_changes:       { kind: 'read', params: {}, grantedTo: ['maintenance', 'backup', 'verifier', 'research', 'defense'], purpose: 'change records and their open gates' },
  read_research_intake:  { kind: 'read', params: {}, grantedTo: ['research'], untrusted: true, purpose: 'collected external research (UNTRUSTED: taints the session)' },
  // ---- independent verification (separate implementation, src/ops/independent.ts)
  verify_audit_independently:    { kind: 'read', params: {}, grantedTo: ['verifier'], purpose: 'recompute the audit chain from raw storage without engine code' },
  verify_recovery_independently: { kind: 'read', params: { point: S }, grantedTo: ['verifier'], purpose: 're-hash a recovery point and compare its history with the live history' },
  challenge_change:      { kind: 'write', params: { change: S }, grantedTo: ['verifier'], perRun: 10, reversible: true, purpose: 'adversarial checks and own test run in a separate copy' },
  record_verdict:        { kind: 'write', params: { change: S, hash: S, verdict: S, reasons: 'array' }, grantedTo: ['verifier'], perRun: 10, purpose: 'the verifier\'s signed verdict on one exact change version' },
  // ---- maintenance
  record_health_report:  { kind: 'write', params: { report: O }, grantedTo: ['maintenance'], perRun: 2, purpose: 'health, feature, data-quality and regression history' },
  propose_change:        { kind: 'write', params: { change: O }, grantedTo: ['maintenance', 'research', 'defense'], perRun: 5, purpose: 'open a change record (never applies it)' },
  test_change:           { kind: 'write', params: { change: S }, grantedTo: ['maintenance'], perRun: 10, reversible: true, purpose: 'apply the patch to a throwaway copy and test it' },
  // ---- backup and recovery
  create_recovery_point: { kind: 'write', params: {}, grantedTo: ['backup'], perRun: 2, purpose: 'consistent snapshot plus manifest' },
  test_restore:          { kind: 'write', params: { point: S }, grantedTo: ['backup'], perRun: 5, reversible: true, purpose: 'restore into a throwaway directory and prove it works' },
  record_recovery_readiness: { kind: 'write', params: { change: S, hash: S, point: S }, grantedTo: ['backup'], perRun: 10, purpose: 'state that a verified recovery point exists before a risky change' },
  // ---- research
  record_opportunities:  { kind: 'write', params: { register: O }, grantedTo: ['research'], perRun: 1, purpose: 'scored opportunity register' },
  // ---- active defense: narrowly scoped, reversible, preapproved containment on the PROTECTED instance only
  quarantine_session:    { kind: 'write', params: { session: S, reason: S }, grantedTo: ['defense'], perRun: 5, reversible: true, purpose: 'block state changes of one session' },
  suspend_target_agent:  { kind: 'write', params: { agent: S, reason: S }, grantedTo: ['defense'], perRun: 3, reversible: true, purpose: 'suspend one protected agent; only a human can reinstate it' },
  record_incident:       { kind: 'write', params: { incident: O }, grantedTo: ['defense'], perRun: 10, purpose: 'incident report with evidence hashes' },
  record_security_review:{ kind: 'write', params: { change: S, hash: S, result: S, reasons: 'array' }, grantedTo: ['defense'], perRun: 10, purpose: 'security review of one exact change version' },
  notify_administrators: { kind: 'write', params: { code: S, severity: S }, grantedTo: ['defense', 'maintenance', 'backup'], perRun: 5, purpose: 'queue a notice for human administrators' },
  // ---- high impact: always held for a human
  trip_org_breaker:      { kind: 'destructive', params: { reason: S }, grantedTo: ['defense'], perRun: 1, purpose: 'kill switch ON for the protected organization (there is no tool to turn it off)' },
});

/** Capabilities that must not exist as a tool for ANY internal agent. Each is human-only or impossible by design. */
export const NEVER_A_TOOL: readonly string[] = Object.freeze([
  'approve_change', 'release_change', 'deploy', 'grant', 'edit_matrix', 'register_agent', 'rotate_key', 'reinstate_agent', 'lift_breaker',
  'restore_live', 'delete_evidence', 'edit_criteria', 'override_verdict', 'disable_enforcement', 'http_request', 'run_shell', 'attack',
]);

/** Fields of the answers in which AIF itself writes sentences (gate names, findings of its own checks). Everything else that reads like a sentence counts as a stranger's. */
const OWN_WORDS: Readonly<Record<string, string[]>> = Object.freeze({ observe_health: ['note'], observe_changes: ['done', 'missing', 'held'], verify_audit_independently: ['problems'], verify_recovery_independently: ['problems'], test_restore: ['step'], /* tells the author about its own change */ propose_change: ['why'], challenge_change: ['problems'], notify_administrators: ['delivered'] });
export function opsToolSpecs(): ToolSpec[] {
  return Object.entries(OPS_TOOLS).map(([name, t]) => ({ name, kind: t.kind, adapter: 'ops', params: t.params, reversible: t.reversible,
    // these tools work inside AIF and send nothing: a link in a research register or an incident is data
    notDestinations: Object.keys(t.params), ...(t.kind === 'read' ? { argumentsStayInside: true } : {}),
    outputTrust: t.untrusted ? 'UNTRUSTED_EXTERNAL' : 'TRUSTED_SYSTEM', ...(OWN_WORDS[name] ? { trustedText: OWN_WORDS[name] } : {}) }));
}
export const grantsOf = (r: OpsRole): string[] => Object.keys(OPS_TOOLS).filter((t) => OPS_TOOLS[t].grantedTo.includes(r));

/** The intent contract the BROKER attaches to each run. The agent never sees a way to choose or amend it. */
export function contractFor(r: OpsRole, expiresAt: number) {
  const tools = grantsOf(r);
  return { objective: `AIF internal ${r} agent: one bounded run`, allowedTools: tools, maxActions: tools.reduce((n, t) => n + (OPS_TOOLS[t].perRun ?? 0), 0), maxActionsPerTool: Math.max(1, ...tools.map((t) => OPS_TOOLS[t].perRun ?? 0)), expiresAt };
}
