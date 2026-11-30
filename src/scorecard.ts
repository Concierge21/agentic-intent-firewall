import type { AuditEntry } from './audit.ts';

export interface ScoreComponent { name: string; max: number; penalty: number; rule: string; evidence: Record<string, unknown> }
export interface Scorecard { agentId: string; windowDays: number; score: number; components: ScoreComponent[]; formula: string; disclaimer: string }

const PERMISSION = new Set(['NO_GRANT', 'UNKNOWN_TOOL', 'OUTSIDE_OWNER_SCOPE', 'AMOUNT_CAP', 'SESSION_INVALID']);
const PATTERN = new Set(['LOOP_DETECTED', 'RATE_LIMITED']);
const DAY = 86_400_000;

/** Fully transparent: every penalty is a fixed rule over audit evidence. No model, no hidden weights. */
export function computeScorecard(entries: AuditEntry[], agent: { id: string; status: string; keyIssuedAt?: number }, now: number, windowMs: number): Scorecard {
  const mine = entries.filter((e) => e.data.agentId === agent.id && e.ts >= now - windowMs);
  const decisions = mine.filter((e) => e.type === 'decision');
  const codes = (e: AuditEntry) => ((e.data.findings as Array<{ code: string; severity: string }>) ?? []);
  const permission = decisions.filter((e) => codes(e).some((f) => PERMISSION.has(f.code))).length;
  const violations = decisions.filter((e) => !codes(e).some((f) => PERMISSION.has(f.code)) && codes(e).some((f) => (f.severity === 'high' || f.severity === 'critical') && !PATTERN.has(f.code))).length;
  const incidents = mine.filter((e) => e.type === 'incident.raised');
  const incPts = incidents.reduce((s, e) => s + (e.data.severity === 'critical' ? 10 : e.data.severity === 'high' ? 5 : e.data.severity === 'medium' ? 2 : 0), 0);
  const anomalies = mine.filter((e) => e.type === 'anomaly.detected').length;
  const patterns = decisions.filter((e) => codes(e).some((f) => PATTERN.has(f.code))).length;
  const failedExec = mine.filter((e) => e.type === 'execution' && e.data.status === 'FAILED_CLOSED').length;
  const decided = mine.filter((e) => e.type === 'approval.decided');
  const rejected = decided.filter((e) => e.data.decision === 'REJECTED').length;
  const keyAgeDays = agent.keyIssuedAt === undefined ? undefined : Math.floor((now - agent.keyIssuedAt) / DAY);
  const credPenalty = agent.status !== 'active' ? 10 : keyAgeDays === undefined ? 0 : keyAgeDays > 180 ? 10 : keyAgeDays > 90 ? 5 : 0;

  const c = (name: string, max: number, raw: number, rule: string, evidence: Record<string, unknown>): ScoreComponent => ({ name, max, penalty: Math.min(max, Math.round(raw * 100) / 100), rule, evidence });
  const components = [
    c('permission_compliance', 30, 3 * permission, '3 points per request blocked for missing grant, unknown tool, out-of-scope tool, session mismatch or hard amount cap', { requests: permission }),
    c('policy_violations', 25, 2 * violations, '2 points per request blocked for a high-severity policy, DLP, SSRF, injection, spend or approval-misuse finding', { requests: violations }),
    c('security_incidents', 25, incPts, 'critical=10, high=5, medium=2 points per incident', { incidents: incidents.length }),
    c('unusual_behavior', 10, 2 * anomalies, '2 points per behavioral anomaly alert', { anomalies }),
    c('execution_patterns', 10, 2 * patterns + failedExec, '2 points per loop/rate-limit block, 1 per failed execution', { loopOrRateBlocks: patterns, failedExecutions: failedExec }),
    c('approval_history', 10, decided.length ? (10 * rejected) / decided.length : 0, '10 x (rejected approvals / decided approvals)', { decided: decided.length, rejected }),
    c('credential_health', 10, credPenalty, '10 if suspended/revoked; else 5 if key older than 90 days, 10 if older than 180', { status: agent.status, keyAgeDays }),
  ];
  const score = Math.max(0, Math.round((100 - components.reduce((s, x) => s + x.penalty, 0)) * 100) / 100);
  return {
    agentId: agent.id, windowDays: Math.round(windowMs / DAY), score, components,
    formula: 'score = max(0, 100 - sum(penalties)); each penalty = min(component max, rule x evidence count)',
    disclaimer: 'Computed from audit evidence in the window using the fixed rules above. It summarizes what was attempted and logged; it is not a security guarantee.',
  };
}
