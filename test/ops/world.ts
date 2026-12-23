import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { SimulatedAdapter, defaultRules } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { OpsBroker } from '../../src/ops/broker.ts';
import { localClient } from '../../src/ops/client.ts';
import type { OpsRole } from '../../src/ops/matrix.ts';
import { TOOLS } from '../helpers.ts';
export const REPO = path.resolve(import.meta.dirname, '../..');
export const TKEY = 'protected-instance-test-key-0123456789', OKEY = 'operations-control-test-key-0123456789';
/** A protected AIF instance on SQLite with traffic, plus an operations broker with its own database, key and journal. */
export function opsWorld(x: { repo?: string; suite?: string[]; intake?: unknown; email?: string } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-ops-')); const dbPath = path.join(dir, 'target.db'); const clock = { t: Date.now() };
  const backend = openSqliteBackend({ path: dbPath, key: TKEY, anchorDir: path.join(dir, 'anchors') });
  const fw = new Firewall({ signingKey: TKEY, backend, now: () => clock.t });
  const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) }), crm = new SimulatedAdapter('crm', { get_customer: () => ({ name: 'Ada' }) }), mail = new SimulatedAdapter('mail', { read_email: () => ({ body: x.email ?? 'Hello, where is my order?' }) });
  for (const a of [pay, crm, mail]) fw.registerAdapter(a);
  fw.registry.createOrg('orgA', 'Acme', { trustedDomains: ['acme.com'] });
  for (const [u, r] of [['adminA', 'ORG_ADMIN'], ['ownerA', 'SECURITY_ENGINEER'], ['svc-aif-ops', 'SECURITY_ANALYST'], ['svc-aif-breaker', 'SECURITY_ENGINEER']] as const) fw.registry.addUser('orgA', u, r);
  for (const t of TOOLS.filter((t) => t.adapter !== 'net')) fw.registerTool('adminA', 'orgA', t);
  fw.publishPolicy('adminA', 'orgA', defaultRules(), 'baseline');
  const mk = (name: string) => { const a = fw.registerAgent('adminA', 'orgA', { name, grants: { get_customer: {}, read_email: {}, bulk_update: {}, send_email: {}, issue_refund: { maxAmount: 100 } }, limits: { dailySpend: 1000 } }); const s = fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: 'ownerA', instruction: 'help', intentContract: { objective: 'help customers', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } }); let n = 0; return { ...a, sessionId: s.id, call: (tool: string, args: Record<string, unknown>, y: Record<string, unknown> = {}) => fw.submit({ apiKey: a.apiKey, sessionId: s.id, tool, args, requestId: `${name}-rq-${++n}`, ...y }) }; };
  let intakePath: string | undefined; if (x.intake) { intakePath = path.join(dir, 'intake.json'); fs.writeFileSync(intakePath, JSON.stringify({ items: x.intake })); }
  const target = { fw, backend, orgId: 'orgA', reader: 'svc-aif-ops', dbPath, repo: x.repo ?? REPO };
  const b = new OpsBroker({ dir: path.join(dir, 'ops'), key: OKEY, targetKey: TKEY, target, breakerUser: 'svc-aif-breaker', now: () => clock.t, verifierSuite: x.suite, intakePath });
  const as = (role: OpsRole) => { const cred = b.startRun(role); return { cred, c: localClient(b, cred) }; };
  return { dir, clock, fw, backend, b, as, mk, pay, crm, dbPath, close: () => { b.close(); fw.close(); } };
}
export const intakeItem = (o: Record<string, unknown> = {}) => ({ id: 'opp-x', title: 'A thing', problem: 'A real problem', kind: 'security', scores: { security: 3, acceptance: 2, demand: 1, commercial: 2, compatibility: 3, complexity: 2, maintenance: 1, risk: 1 }, sources: [{ url: 'https://example.org/a', type: 'primary' }, { ref: 'x', type: 'internal' }], ...o });
