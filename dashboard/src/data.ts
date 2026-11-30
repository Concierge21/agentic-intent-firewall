/**
 * SYNTHETIC DEMO DATA. Everything in this file is generated in the browser from a fixed seed.
 * It is NOT read from an AIF backend and describes no real agent, customer, transaction or incident.
 */
export type Decision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type ExecState = 'SUCCEEDED' | 'FAILED' | 'UNKNOWN' | 'PENDING' | 'EXECUTING';

export interface DemoAgent { id: string; name: string; owner: string; status: 'active' | 'suspended'; dailyLimit: number }
export interface DemoEvent {
  id: string; ts: number; agentId: string; agent: string; tool: string; kind: string; target: string;
  decision: Decision; severity: Severity; risk: number; findings: string[]; reasons: string[]; amount?: number; tainted: boolean;
}
export interface DemoApproval { id: string; ts: number; agent: string; tool: string; summary: string; amount?: number; risk: number; status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED'; decidedBy?: string; decidedAt?: number }
export interface DemoExecution { id: string; ts: number; agent: string; tool: string; amount: number; state: ExecState }
export interface DemoAudit { seq: number; ts: number; actor: string; action: string; decision?: Decision; detail: string; hash: string }
export interface DemoIncident { id: string; ts: number; category: string; severity: Severity; agent: string; summary: string; status: 'OPEN' | 'CONTAINED' }
export interface DemoNotification { id: string; ts: number; title: string; body: string; severity: Severity }

export const DEMO_ORG = 'Northwind Demo (synthetic)';
export const DEMO_USER = { name: 'Demo Analyst', role: 'SECURITY_ANALYST', initials: 'DA' };

let seed = 0x5eed1234;
const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 0x100000000; };
const pick = <T>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)];
const hex = (n: number) => Array.from({ length: n }, () => Math.floor(rnd() * 16).toString(16)).join('');

export const AGENTS: DemoAgent[] = [
  { id: 'agt_7f3a91c2', name: 'SupportResolver-01', owner: 'Customer Care', status: 'active', dailyLimit: 2500 },
  { id: 'agt_19bd04e7', name: 'BillingAssistant', owner: 'Finance Ops', status: 'active', dailyLimit: 10000 },
  { id: 'agt_c40e6a18', name: 'LeadQualifier', owner: 'Revenue', status: 'active', dailyLimit: 0 },
  { id: 'agt_e2a7590d', name: 'InboxTriage', owner: 'Customer Care', status: 'suspended', dailyLimit: 0 },
  { id: 'agt_5b81f3aa', name: 'DataSteward', owner: 'Data Platform', status: 'active', dailyLimit: 0 },
  { id: 'agt_0d6c27b4', name: 'RefundBot-EU', owner: 'Finance Ops', status: 'active', dailyLimit: 5000 },
];

interface ToolDef { tool: string; kind: string; targets: string[]; financial?: boolean; weight: number }
const TOOLS: ToolDef[] = [
  { tool: 'get_customer', kind: 'read', targets: ['CRM'], weight: 30 },
  { tool: 'read_email', kind: 'read', targets: ['Mailbox'], weight: 16 },
  { tool: 'send_email', kind: 'disclose', targets: ['Mail gateway'], weight: 12 },
  { tool: 'issue_refund', kind: 'financial', targets: ['Payments (sandbox)'], financial: true, weight: 12 },
  { tool: 'update_ticket', kind: 'write', targets: ['Helpdesk'], weight: 14 },
  { tool: 'fetch_url', kind: 'network', targets: ['Outbound HTTP'], weight: 8 },
  { tool: 'export_customer_database', kind: 'export', targets: ['CRM'], weight: 2 },
  { tool: 'delete_user', kind: 'destructive', targets: ['Identity store'], weight: 2 },
];
const totalWeight = TOOLS.reduce((a, t) => a + t.weight, 0);
const pickTool = () => { let r = rnd() * totalWeight; for (const t of TOOLS) { if ((r -= t.weight) <= 0) return t; } return TOOLS[0]; };

const BLOCK_FINDINGS: Array<[string, string, Severity]> = [
  ['DLP_SECRETS', 'Outbound payload contains credentials or secrets', 'high'],
  ['INJECTION_SUSPECTED', 'Session consumed content with prompt-injection signals', 'high'],
  ['SSRF_BLOCKED', 'URL targets an internal or reserved address', 'high'],
  ['TAINTED_EXPORT', 'Export after untrusted content is not allowed', 'critical'],
  ['NOT_GRANTED', 'Agent has no grant for this tool', 'medium'],
  ['DAILY_SPEND_LIMIT', 'Daily spend limit would be exceeded', 'medium'],
  ['RISK_CRITICAL', 'Risk score is critical', 'critical'],
];
const APPROVAL_FINDINGS: Array<[string, string]> = [
  ['POLICY', 'Refunds above $100 require human approval'],
  ['RISK_HIGH', 'Risk score is high'],
  ['PII_EXTERNAL', 'Personal data addressed to an external recipient'],
  ['TAINTED_NETWORK', 'Outbound network call after untrusted content'],
];

export const NOW = Date.now();
const DAY = 86_400_000;

function makeEvent(i: number, ts: number): DemoEvent {
  const t = pickTool(); const a = pick(AGENTS);
  const r = rnd();
  let decision: Decision = 'ALLOW'; let severity: Severity = 'low'; const findings: string[] = []; const reasons: string[] = [];
  const tainted = rnd() < 0.12;
  let amount: number | undefined = t.financial ? Math.round((rnd() < 0.7 ? 20 + rnd() * 90 : 120 + rnd() * 1800) * 100) / 100 : undefined;
  const riskyKind = t.kind !== 'read';
  if (riskyKind && r < 0.13) {
    const f = pick(BLOCK_FINDINGS); decision = 'BLOCK'; severity = f[2]; findings.push(f[0]); reasons.push(f[1]);
  } else if ((amount !== undefined && amount > 100) || (riskyKind && r < 0.22)) {
    const f = amount !== undefined && amount > 100 ? APPROVAL_FINDINGS[0] : pick(APPROVAL_FINDINGS.slice(1));
    decision = 'REQUIRE_APPROVAL'; severity = 'medium'; findings.push(f[0]); reasons.push(f[1]);
  } else {
    reasons.push(t.kind === 'read' ? 'Read-only call within granted scope' : 'Matched policy rule within limits');
  }
  const risk = decision === 'BLOCK' ? 6 + Math.floor(rnd() * 4) : decision === 'REQUIRE_APPROVAL' ? 3 + Math.floor(rnd() * 3) : Math.floor(rnd() * 3);
  return { id: `evt_${i.toString(36)}${hex(6)}`, ts, agentId: a.id, agent: a.name, tool: t.tool, kind: t.kind, target: t.targets[0], decision, severity, risk, findings, reasons, amount, tainted };
}

/** 30 days of synthetic decisions, denser during working hours and in recent days. */
export const EVENTS: DemoEvent[] = (() => {
  const out: DemoEvent[] = []; let i = 0;
  for (let d = 29; d >= 0; d--) {
    for (let hr = 0; hr < 24; hr++) {
      const base = hr >= 8 && hr <= 19 ? 9 : 2; const growth = 1 + (29 - d) / 40;
      const n = Math.floor(base * growth + rnd() * 4);
      for (let k = 0; k < n; k++) {
        const ts = NOW - d * DAY - (23 - hr) * 3_600_000 - Math.floor(rnd() * 3_600_000);
        if (ts <= NOW) out.push(makeEvent(i++, ts));
      }
    }
  }
  return out.sort((a, b) => b.ts - a.ts);
})();

export const APPROVALS: DemoApproval[] = EVENTS.filter((e) => e.decision === 'REQUIRE_APPROVAL').slice(0, 60).map((e, i) => {
  const status: DemoApproval['status'] = i < 7 ? 'PENDING' : rnd() < 0.78 ? 'APPROVED' : rnd() < 0.7 ? 'REJECTED' : 'EXPIRED';
  const summary = e.amount !== undefined ? `Refund $${e.amount.toFixed(2)} to customer #${1000 + Math.floor(rnd() * 9000)}` : e.tool === 'send_email' ? 'Email to an external recipient with personal data' : `${e.tool} after untrusted content`;
  return { id: `apr_${hex(10)}`, ts: e.ts, agent: e.agent, tool: e.tool, summary, amount: e.amount, risk: e.risk, status,
    decidedBy: status === 'APPROVED' || status === 'REJECTED' ? pick(['m.reyes (Approver)', 'j.tan (Approver)', 'a.okafor (Approver)']) : undefined,
    decidedAt: status === 'APPROVED' || status === 'REJECTED' ? e.ts + Math.floor(rnd() * 1_800_000) : undefined };
});

export const EXECUTIONS: DemoExecution[] = EVENTS.filter((e) => e.amount !== undefined && e.decision !== 'BLOCK').slice(0, 400).map((e, i) => {
  const state: ExecState = i < 3 ? 'PENDING' : i === 4 ? 'EXECUTING' : rnd() < 0.015 ? 'UNKNOWN' : rnd() < 0.04 ? 'FAILED' : 'SUCCEEDED';
  return { id: `exe_${hex(10)}`, ts: e.ts, agent: e.agent, tool: e.tool, amount: e.amount!, state };
}).concat([
  { id: `exe_${hex(10)}`, ts: NOW - 52 * 60_000, agent: 'RefundBot-EU', tool: 'issue_refund', amount: 640, state: 'UNKNOWN' },
  { id: `exe_${hex(10)}`, ts: NOW - 5 * 3_600_000, agent: 'BillingAssistant', tool: 'issue_refund', amount: 1280, state: 'UNKNOWN' },
]).sort((a, b) => b.ts - a.ts);

export const INCIDENTS: DemoIncident[] = EVENTS.filter((e) => e.decision === 'BLOCK' && (e.severity === 'high' || e.severity === 'critical')).slice(0, 40).map((e, i) => ({
  id: `inc_${hex(8)}`, ts: e.ts,
  category: e.findings[0] === 'DLP_SECRETS' ? 'Data loss prevention' : e.findings[0] === 'INJECTION_SUSPECTED' ? 'Prompt injection' : e.findings[0] === 'SSRF_BLOCKED' ? 'Network / SSRF' : e.findings[0] === 'TAINTED_EXPORT' ? 'Data exfiltration attempt' : 'Policy violation',
  severity: e.severity, agent: e.agent, summary: `${e.reasons[0]} (${e.tool})`, status: i < 4 ? 'OPEN' : 'CONTAINED',
}));

const AUDIT_TYPES = ['decision', 'execution.succeeded', 'approval.decided', 'admin.login', 'policy.published', 'agent.suspended', 'execution.unknown'];
export const AUDIT: DemoAudit[] = (() => {
  const out: DemoAudit[] = []; let seq = 18_420;
  for (const e of EVENTS.slice(0, 500).reverse()) {
    const t = rnd() < 0.72 ? 'decision' : pick(AUDIT_TYPES);
    out.push({ seq: seq++, ts: e.ts, actor: t === 'decision' || t.startsWith('execution') ? e.agent : t === 'admin.login' ? pick(['m.reyes', 'j.tan', 's.kim']) : pick(['s.kim (Security Eng.)', 'ops-admin']),
      action: t, decision: t === 'decision' ? e.decision : undefined,
      detail: t === 'decision' ? `${e.tool} → ${e.decision}` : t === 'policy.published' ? 'Policy v' + (12 + Math.floor(rnd() * 4)) + ' published' : t === 'agent.suspended' ? 'Circuit breaker: repeated high-severity violations' : t === 'admin.login' ? 'Administrator signed in' : `${e.tool}`,
      hash: hex(64) });
  }
  return out.reverse();
})();

export const NOTIFICATIONS: DemoNotification[] = [
  { id: 'n1', ts: NOW - 6 * 60_000, title: 'Approval waiting', body: 'Refund above $100 requested by RefundBot-EU', severity: 'medium' },
  { id: 'n2', ts: NOW - 52 * 60_000, title: 'Execution outcome UNKNOWN', body: 'Payments call timed out; reservation kept until reconciled', severity: 'high' },
  { id: 'n3', ts: NOW - 3 * 3_600_000, title: 'Agent suspended', body: 'InboxTriage suspended by the circuit breaker', severity: 'critical' },
  { id: 'n4', ts: NOW - 7 * 3_600_000, title: 'Prompt-injection signals', body: 'Untrusted email content marked the session as tainted', severity: 'high' },
];

export const RANGES = { '24h': DAY, '7d': 7 * DAY, '30d': 30 * DAY } as const;
export type RangeKey = keyof typeof RANGES;
