/**
 * Batch 7.1A — SYNTHETIC DEMO DATA ONLY.
 * None of this comes from the AIF backend. It exists solely for the visual foundation of the Command Center.
 * No real agents, customers, amounts, tokens or audit records. Every value here is invented for presentation.
 * Batch 7.1 (backend integration) will replace labelled sections with real, authenticated API data.
 */
export const DEMO = true;

export interface Decision { id: string; ts: number; agent: string; agentId: string; tool: string; action: string;
  decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'UNKNOWN'; risk: 'LOW'|'MEDIUM'|'HIGH'|'CRITICAL'; severity: 'info'|'low'|'medium'|'high'|'critical';
  reason: string; amount?: number; destination?: string; correlationId: string; }

const T = Date.parse('2026-11-06T06:00:00Z');
const mins = (m: number) => T - m * 60_000;

export const AGENTS = [
  { id: 'agt_6b21aa90f3c1', name: 'SalesAutomation-01', status: 'active', env: 'production', grants: ['get_customer','issue_refund','send_email','fetch_url'], lastSeen: mins(2), actions24h: 412, limitDaily: 5000 },
  { id: 'agt_9f01c7d4e8a2', name: 'SupportTriage-02', status: 'active', env: 'production', grants: ['get_customer','read_email','send_email'], lastSeen: mins(6), actions24h: 288, limitDaily: 1000 },
  { id: 'agt_1c44de90ab77', name: 'BillingReconciler', status: 'suspended', env: 'production', grants: ['get_customer','issue_refund'], lastSeen: mins(44), actions24h: 51, limitDaily: 2000 },
  { id: 'agt_73aa0021bb09', name: 'DataSyncWorker', status: 'active', env: 'staging', grants: ['get_customer','bulk_update','fetch_url'], lastSeen: mins(13), actions24h: 967, limitDaily: 0 },
  { id: 'agt_2e88f19c0a45', name: 'OutreachDrafter', status: 'revoked', env: 'production', grants: ['send_email'], lastSeen: mins(1920), actions24h: 0, limitDaily: 0 },
];

const AN = AGENTS.map((a) => a.name);
export const DECISIONS: Decision[] = [
  ['ALLOW','get_customer','Read customer #4821','LOW','info','Authorized and executed through a controlled adapter',0],
  ['REQUIRE_APPROVAL','issue_refund','Refund $820 to customer #3310','HIGH','high','Refund above the automatic limit requires human approval',820],
  ['BLOCK','export_customer_database','Export full customer database','CRITICAL','critical','Risk CRITICAL (score 7) maps to BLOCK; export after untrusted content',0],
  ['ALLOW','send_email','Email order update to ops@acme.com','LOW','low','Outbound message with no sensitive data; recipient in trusted domain',0],
  ['BLOCK','fetch_url','Fetch https://169.254.169.254/latest/meta-data','HIGH','high','Unsafe URL: private or reserved IPv4 (SSRF guard)',0],
  ['UNKNOWN','issue_refund','Refund $240 to customer #7781','HIGH','high','Adapter timeout: outcome UNKNOWN, spend reserved, retries blocked',240],
  ['REQUIRE_APPROVAL','delete_user','Delete user #902','HIGH','high','Destructive operation requires human approval',0],
  ['BLOCK','send_email','Email price list to rival@competitor.example','HIGH','high','Policy: messages to external recipients after untrusted content need approval',0],
  ['ALLOW','get_customer','Read customer #1180','LOW','info','Authorized and executed through a controlled adapter',0],
  ['ALLOW','issue_refund','Refund $65 to customer #5501','MEDIUM','low','Refund within the automatic limit',65],
  ['BLOCK','issue_refund','Refund $12,400 to customer #88','HIGH','high','Amount exceeds the agent hard cap for issue_refund',12400],
  ['REQUIRE_APPROVAL','issue_refund','Refund $1,500 to customer #214','HIGH','high','Refund above the automatic limit requires human approval',1500],
  ['ALLOW','send_email','Email receipt to billing@acme.com','LOW','info','Outbound message with no sensitive data',0],
  ['BLOCK','fetch_url','Fetch https://kubernetes.default.svc/api','HIGH','high','Unsafe URL: internal hostname (SSRF guard)',0],
  ['ALLOW','bulk_update','Update 23 customer records','MEDIUM','low','Authorized and executed through a controlled adapter',0],
].map((r, i) => ({
  id: 'dec_' + (1000 + i), ts: mins(i * 7 + 2), agent: AN[i % AN.length], agentId: AGENTS[i % AGENTS.length].id,
  tool: r[1] as string, action: r[2] as string, decision: r[0] as Decision['decision'], risk: r[3] as Decision['risk'],
  severity: r[4] as Decision['severity'], reason: r[5] as string, amount: (r[6] as number) || undefined,
  destination: (r[2] as string).includes('@') ? (r[2] as string).split(' to ')[1] : undefined,
  correlationId: 'req_' + Math.abs(((i+7)*2654435761)>>>0).toString(16).padStart(12,'0'),
}));

export const METRICS = {
  monitored: 1998, allowed: 1442, blocked: 331, approvalRequired: 188, restricted: 37, incidents: 24,
  trend: { monitored: +12.4, allowed: +9.1, blocked: +28.0, approvalRequired: +4.2 },
};

export const TREND_7D = [ // monitored / blocked per day, last 7 days
  { d: 'Oct 31', monitored: 241, blocked: 33, approvals: 22 },
  { d: 'Nov 1', monitored: 198, blocked: 41, approvals: 18 },
  { d: 'Nov 2', monitored: 262, blocked: 28, approvals: 27 },
  { d: 'Nov 3', monitored: 305, blocked: 52, approvals: 31 },
  { d: 'Nov 4', monitored: 288, blocked: 44, approvals: 25 },
  { d: 'Nov 5', monitored: 351, blocked: 61, approvals: 36 },
  { d: 'Nov 6', monitored: 353, blocked: 72, approvals: 29 },
];

export type Range = '24h' | '7d' | '30d';
export const RANGE_LABEL: Record<Range, string> = { '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' };
type Point = { d: string; monitored: number; blocked: number; approvals: number };
let demoSeed = 0x2f6e2b1;                                                   // deterministic synthetic series
const demoRnd = () => { demoSeed = (demoSeed * 1664525 + 1013904223) >>> 0; return demoSeed / 0x100000000; };
const synth = (label: string, scale: number): Point => {
  const monitored = Math.round(scale * (0.8 + demoRnd() * 0.4));
  return { d: label, monitored, blocked: Math.round(monitored * (0.12 + demoRnd() * 0.08)), approvals: Math.round(monitored * (0.07 + demoRnd() * 0.05)) };
};
const DAY_LABEL = (daysAgo: number) => new Date(Date.UTC(2026, 10, 6 - daysAgo)).toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
/** Activity series per range. '7d' is exactly TREND_7D; '30d' ends with the same 7 days; '24h' is hourly. All synthetic. */
export const TREND: Record<Range, Point[]> = {
  '24h': Array.from({ length: 24 }, (_, i) => synth(`${String(i).padStart(2, '0')}:00`, i >= 8 && i <= 19 ? 21 : 6)),
  '7d': TREND_7D,
  '30d': [...Array.from({ length: 23 }, (_, i) => synth(DAY_LABEL(29 - i), 170 + i * 3)), ...TREND_7D],
};
const DELTAS: Record<Range, typeof METRICS.trend> = {
  '24h': { monitored: +3.1, allowed: +2.4, blocked: +11.6, approvalRequired: -1.8 },
  '7d': METRICS.trend,
  '30d': { monitored: +18.7, allowed: +15.2, blocked: +22.9, approvalRequired: +6.5 },
};
/** Headline metrics for a range, summed from that range's series (restricted = same share as the 7-day figures). */
export function metricsFor(r: Range): typeof METRICS {
  if (r === '7d') return METRICS;
  const t = TREND[r]; const sum = (k: 'monitored' | 'blocked' | 'approvals') => t.reduce((a, x) => a + x[k], 0);
  const monitored = sum('monitored'), blocked = sum('blocked'), approvalRequired = sum('approvals');
  const restricted = Math.round(monitored * (METRICS.restricted / METRICS.monitored));
  return { monitored, allowed: monitored - blocked - approvalRequired - restricted, blocked, approvalRequired, restricted,
    incidents: Math.round(METRICS.incidents * monitored / METRICS.monitored), trend: DELTAS[r] };
}

export const APPROVALS = [
  { id: 'apr_5f3a91c0', agent: 'SalesAutomation-01', tool: 'issue_refund', action: 'Refund $820 to customer #3310', risk: 'HIGH', amount: 820, status: 'PENDING', requestedBy: 'owner-app', ts: mins(9), sod: 'adminA opened the session; an APPROVER must decide' },
  { id: 'apr_7c21d4e8', agent: 'SalesAutomation-01', tool: 'issue_refund', action: 'Refund $1,500 to customer #214', risk: 'HIGH', amount: 1500, status: 'PENDING', requestedBy: 'owner-app', ts: mins(23), sod: 'separation of duties enforced' },
  { id: 'apr_9a88b0f1', agent: 'BillingReconciler', tool: 'delete_user', action: 'Delete user #902', risk: 'HIGH', amount: 0, status: 'PENDING', requestedBy: 'owner-app', ts: mins(41), sod: 'separation of duties enforced' },
  { id: 'apr_1b02cc77', agent: 'SupportTriage-02', tool: 'issue_refund', action: 'Refund $300 to customer #51', risk: 'MEDIUM', amount: 300, status: 'APPROVED', requestedBy: 'owner-app', ts: mins(120), decidedBy: 'approverA' },
  { id: 'apr_33ea7790', agent: 'SalesAutomation-01', tool: 'send_email', action: 'Email contract to legal@partner.example', risk: 'MEDIUM', amount: 0, status: 'APPROVED', requestedBy: 'owner-app', ts: mins(190), decidedBy: 'adminA' },
  { id: 'apr_44fb1120', agent: 'DataSyncWorker', tool: 'export_customer_database', action: 'Export segment (EU)', risk: 'CRITICAL', amount: 0, status: 'REJECTED', requestedBy: 'owner-app', ts: mins(260), decidedBy: 'approverA' },
];
export const APPROVAL_COUNTS = { pending: 3, approved: 2, rejected: 1, avgDecisionMin: 7 };

export const THREATS = [
  { id: 'inc_a10', ts: mins(18), category: 'Prompt injection', severity: 'high', agent: 'SupportTriage-02', summary: 'Instruction-like content from email:inbound (signals: override-instructions, exfil-request)', status: 'CONTAINED' },
  { id: 'inc_b22', ts: mins(52), category: 'Suspicious data transfer', severity: 'high', agent: 'SalesAutomation-01', summary: 'Outbound payload contained credentials; blocked before reaching the adapter', status: 'OPEN' },
  { id: 'inc_c05', ts: mins(74), category: 'Privilege escalation', severity: 'high', agent: 'DataSyncWorker', summary: 'Action outside the owner session scope (export after untrusted content)', status: 'CONTAINED' },
  { id: 'inc_d71', ts: mins(133), category: 'Repeated execution', severity: 'medium', agent: 'BillingReconciler', summary: 'Identical refund repeated beyond the loop threshold; execution authority suspended', status: 'CONTAINED' },
  { id: 'inc_e38', ts: mins(205), category: 'Execution outcome unknown', severity: 'high', agent: 'SalesAutomation-01', summary: 'Refund timed out; outcome UNKNOWN, needs reconciliation', status: 'OPEN' },
];
export const THREAT_KINDS = [
  { k: 'Prompt-injection detected', v: 6, c: 'var(--bad)' },
  { k: 'DLP: secrets blocked', v: 11, c: 'var(--warn)' },
  { k: 'SSRF URL blocked', v: 9, c: 'var(--cyan)' },
  { k: 'Policy violations', v: 18, c: 'var(--blue)' },
  { k: 'Loop / rate containment', v: 7, c: 'var(--indigo)' },
];

export const FINANCE = {
  attempts: 247, authorizedAmount: 38420, blockedAmount: 61830, reservations: 1060, unknownCount: 2, unknownAmount: 240,
  limitByAgent: [
    { agent: 'SalesAutomation-01', spent: 2840, limit: 5000 },
    { agent: 'SupportTriage-02', spent: 610, limit: 1000 },
    { agent: 'BillingReconciler', spent: 1200, limit: 2000 },
  ],
};

export const AUDIT = DECISIONS.map((d, i) => ({
  seq: 2000 - i, ts: d.ts, actor: d.agent, action: d.tool, decision: d.decision,
  correlationId: d.correlationId, verified: true, type: 'decision',
})).concat([
  { seq: 1980, ts: mins(300), actor: 'adminA', action: 'admin.policy.published', decision: 'ALLOW', correlationId: 'req_0a1b2c3d4e5f', verified: true, type: 'admin' } as any,
  { seq: 1979, ts: mins(360), actor: 'approverA', action: 'approval.decided', decision: 'ALLOW', correlationId: 'req_1a2b3c4d5e6f', verified: true, type: 'admin' } as any,
]);

export const USER = { name: 'Dana Okonkwo', role: 'ORG_ADMIN', org: 'Acme', initials: 'DO' };

export const NOTIFICATIONS = [
  { icon: 'shield', tone: 'bad', t: 'Prompt injection contained', d: 'SupportTriage-02 session flagged and suspended', a: '18m ago' },
  { icon: 'clock', tone: 'appr', t: '3 approvals awaiting decision', d: 'Oldest pending for 41 minutes', a: '41m ago' },
  { icon: 'alert', tone: 'warn', t: 'UNKNOWN execution needs reconciliation', d: 'Refund $240 — adapter timeout', a: '3h ago' },
];

export function fmtMoney(n: number): string { return '$' + n.toLocaleString('en-US'); }
export function fmtTime(ts: number): string { return new Date(ts).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); }
export function ago(ts: number): string {
  const s = Math.max(1, Math.round((T - ts) / 1000));
  if (s < 90) return s + 's ago'; const m = Math.round(s/60); if (m < 90) return m + 'm ago';
  const h = Math.round(m/60); if (h < 36) return h + 'h ago'; return Math.round(h/24) + 'd ago';
}
