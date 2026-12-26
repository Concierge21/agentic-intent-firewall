import fs from 'node:fs';
import path from 'node:path';
import { SimulatedAdapter, defaultRules } from '../src/index.ts';
import { Firewall } from './support/agent-client.ts';
import type { ToolSpec } from '../src/index.ts';
import type { Role } from '../src/types.ts';

export const T0 = 1_760_000_000_000;
export const SECRET = 'test-signing-key-0123456789abcdef';
export const fakeSecret = () => 'sk_live_' + 'Ab12'.repeat(6);          // built at runtime: never a literal secret in the repo

export const TOOLS: ToolSpec[] = [
  { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'read_email', kind: 'read', adapter: 'mail', params: { id: 'number' }, outputTrust: 'UNTRUSTED_EXTERNAL' },
  { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM', operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' } },
  { name: 'export_customer_database', kind: 'export', adapter: 'crm', params: {}, fixedDestination: 'acme.com', sensitivity: 'restricted', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'delete_user', kind: 'destructive', adapter: 'crm', params: { user_id: 'number' }, sensitivity: 'confidential', resourceField: 'user_id', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'send_email', kind: 'disclose', adapter: 'mail', params: { to: 'string', subject: 'string', body: 'string' }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'bulk_update', kind: 'write', adapter: 'crm', params: { ids: 'array' }, countField: 'ids', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'fetch_url', kind: 'network', adapter: 'net', params: { url: 'string' }, urlFields: ['url'] },
];

/** What somebody looked at in the provider's records. "Not done" counts only when it was looked at 5 minutes after the attempt or later. */
export const proof = (checkedAt: number) => ({ source: 'provider-dashboard' as const, reference: 'ledger page 7', checkedAt });
export const LATER = 300_001;
/** For tests of the HTTP API and of processes, whose test program is itself the agent: the development exception, for every agent, without end. */
export const ANYWHERE = { exception: { agents: { includes: () => true, join: () => 'all test agents' } as unknown as string[], until: 8e15, reason: 'the test program plays the agent', readsNothingElse: true } };
/** The same as a private file, for tests that start a real AIF program. */
export function exceptionFile(dir: string, agents: string[]): string { const f = path.join(dir, `exception-${process.hrtime.bigint()}.json`); fs.writeFileSync(f, JSON.stringify({ agents, until: new Date(Date.now() + 3_600_000).toISOString(), reason: 'the test program plays the agent', readsNothingElse: true }), { mode: 0o600 }); return f; }
export function world(opts: { limits?: { perMinute?: number; dailySpend?: number }; adapters?: boolean; intentJudge?: any; fw?: Record<string, unknown>; contract?: false | Record<string, unknown>; ownerRole?: Role } = {}) {
  const clock = { t: T0 };
  const fw = new Firewall({ signingKey: SECRET, now: () => clock.t, intentJudge: opts.intentJudge, ...opts.fw } as any);
  const crm = new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada' }), export_customer_database: () => ({ rows: 3 }), delete_user: () => ({ deleted: true }) });
  const mail = new SimulatedAdapter('mail', { read_email: () => ({ body: 'Hello, please confirm my order.' }), send_email: () => ({ sent: true }) });
  const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) });
  const net = new SimulatedAdapter('net');
  if (opts.adapters !== false) [crm, mail, pay, net].forEach((a) => fw.registerAdapter(a));
  // Session 2: provider classes come from an operator attestation. The fixture attests the 'pay' and 'crm' STUBS as P2 so the
  // live test doubles of the 7.4 suite keep testing timeout/UNKNOWN semantics. A stub attestation is not a provider evaluation.
  fw.attestProviderClass('pay', 'P2', 'test fixture: stub double, not a provider evaluation');
  fw.attestProviderClass('crm', 'P2', 'test fixture: stub double, not a provider evaluation');

  for (const [org, name] of [['orgA', 'Acme'], ['orgB', 'Bravo']]) fw.registry.createOrg(org, name, { trustedDomains: ['acme.com'] });
  const A = { admin: 'adminA', approver: 'approverA', approver2: 'approver2A', analyst: 'analystA', auditor: 'auditorA', owner: 'ownerA' };
  fw.registry.addUser('orgA', A.admin, 'ORG_ADMIN'); fw.registry.addUser('orgA', A.approver, 'APPROVER');
  fw.registry.addUser('orgA', A.approver2, 'APPROVER'); fw.registry.addUser('orgA', A.analyst, 'SECURITY_ANALYST');
  fw.registry.addUser('orgA', A.auditor, 'AUDITOR');
  fw.registry.addUser('orgA', A.owner, opts.ownerRole ?? 'SECURITY_ENGINEER');         // Session 2: a session's principal must be a real user of the org
  fw.registry.addUser('orgB', 'adminB', 'ORG_ADMIN'); fw.registry.addUser('orgB', 'approverB', 'APPROVER');

  for (const t of TOOLS) fw.registerTool(A.admin, 'orgA', t);
  fw.registerTool('adminB', 'orgB', TOOLS[0]);
  fw.publishPolicy(A.admin, 'orgA', defaultRules(), 'baseline');

  const grants = Object.fromEntries(TOOLS.map((t) => [t.name, t.name === 'issue_refund' ? { maxAmount: 1000 } : {}]));
  const { agentId, apiKey } = fw.registerAgent(A.admin, 'orgA', { name: 'SalesAutomation-01', grants, limits: opts.limits });
  // Session 2: state-changing actions need an intent contract and a requestId. The fixture contract is the owner's explicit
  // "anything the grants allow" contract; tests of contract enforcement pass their own (or contract: false).
  const FIXTURE_CONTRACT = { objective: 'Help customers with orders and refunds (test fixture contract)', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] };
  const session = (scopeTools?: string[], contract: false | Record<string, unknown> | undefined = opts.contract) =>
    fw.openSession({ orgId: 'orgA', agentId, userId: A.owner, instruction: 'Help customers with orders and refunds', scopeTools, intentContract: contract === false ? undefined : (contract ?? FIXTURE_CONTRACT) });
  let n = 0; let rq = 0;
  const call = (sessionId: string, tool: string, args: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
    fw.submit({ apiKey, sessionId, tool, args, requestId: `rq-fixture-${++rq}`, ...extra });
  const refund = (sessionId: string, amount: number, key = `k${++n}`, extra: Record<string, unknown> = {}) =>
    call(sessionId, 'issue_refund', { customer_id: 7, amount }, { idempotencyKey: key, ...extra });
  return { fw, clock, A, agentId, apiKey, session, call, refund, crm, mail, pay, net };
}
