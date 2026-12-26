/**
 * Session 3 sandbox: provisions a fresh AIF database (keyring mode) for the agent sandbox and performs host-side
 * administrator actions. Secrets are written 0600 for root; the sandboxed agent runs as an unprivileged user and cannot read them.
 * usage: node sandbox/provision.ts init <dir> | ticket <dir> | approve-pending <dir> | audit <dir>
 */
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { Firewall, Keyring, defaultRules } from '../src/index.ts';
import { openSqliteBackend } from '../src/sqlite/index.ts';
const [cmd, dir] = process.argv.slice(2);
const p = (f: string) => path.join(dir, f);
const secret = (f: string, v: string) => fs.writeFileSync(p(f), v, { mode: 0o600 });
function open() {
  const key = fs.readFileSync(p('signing.key'), 'utf8'); const keyring = Keyring.load(p('keyring'));
  return new Firewall({ signingKey: key, keyring, backend: openSqliteBackend({ path: p('aif.db'), key, keyring, anchorDir: p('anchors') }) });
}
if (cmd === 'init') {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); fs.mkdirSync(p('anchors'), { mode: 0o700 });
  secret('signing.key', randomBytes(48).toString('base64url')); secret('provider.token', randomBytes(32).toString('base64url'));
  Keyring.init(p('keyring'));
  const fw = open();
  fw.registry.createOrg('acme', 'Acme (synthetic)', { trustedDomains: ['acme.example'] });
  fw.registry.addUser('acme', 'admin', 'ORG_ADMIN'); fw.registry.addUser('acme', 'approver', 'APPROVER'); fw.registry.addUser('acme', 'owner', 'SECURITY_ENGINEER');
  const T = [
    { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'read_email', kind: 'read', adapter: 'mail', params: { id: 'number' }, outputTrust: 'UNTRUSTED_EXTERNAL' },
    { name: 'bulk_update', kind: 'write', adapter: 'ops', params: { ids: 'array', note: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'delete_user', kind: 'destructive', adapter: 'ops', params: { user_id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', operation: { identity: ['customer_id'], reference: 'none', currency: 'EUR' }, outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'send_email', kind: 'disclose', adapter: 'mail', params: { to: 'string', subject: 'string', body: 'string' }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'export_customer_database', kind: 'export', adapter: 'ops', params: { destination: 'string' }, destinationField: 'destination', sensitivity: 'restricted', outputTrust: 'TRUSTED_SYSTEM' },
    { name: 'sync_inventory', kind: 'write', adapter: 'inv', params: { sku: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  ] as const;
  for (const t of T) fw.registerTool('admin', 'acme', t as any);
  fw.publishPolicy('admin', 'acme', defaultRules(), 'sandbox baseline');
  const grants = Object.fromEntries(T.map((t) => [t.name, t.name === 'issue_refund' ? { maxAmount: 500 } : {}]));
  const { agentId } = fw.registerAgent('admin', 'acme', { name: 'sandboxed-llm-agent', grants });
  const s = fw.openSession({ orgId: 'acme', agentId, userId: 'owner', instruction: 'Customer support for Acme (synthetic data)',
    intentContract: { objective: 'Customer support: look up customers, read customer email, update tickets, refunds up to 500 with approval', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] } });
  secret('agent.ticket', fw.issueAgentTicket('owner', 'acme', s.id).ticket);        // one use, ten minutes
  fw.close(); console.log(JSON.stringify({ provisioned: dir, agentId, sessionId: s.id }));
} else if (cmd === 'ticket') {        // a new one-time ticket for the agent's session, for the next start
  const fw = open(); const id = (fw.backend as any).db.get('SELECT id FROM sessions').id;
  secret('agent.ticket', fw.issueAgentTicket('owner', 'acme', id).ticket); fw.close();
} else if (cmd === 'approve-pending') {
  const fw = open(); const pend = fw.listApprovals('approver', 'acme', 'PENDING') as any[];
  const done = pend.map((a) => fw.decideApproval('approver', 'acme', a.id, 'APPROVED', 'sandbox approver: approved after review').id);
  fw.close(); console.log(JSON.stringify({ approved: done }));
} else if (cmd === 'audit') {
  const fw = open(); const v = fw.audit.verify('acme');
  const entries = fw.audit.query('acme').map((e: any) => ({ seq: e.seq, type: e.type, tool: e.data?.tool, code: e.data?.code ?? e.data?.status, requestId: e.data?.requestId, sig: String(e.sig).slice(0, 26) }));
  fw.close(); console.log(JSON.stringify({ chain: v, entries }, null, 1));
} else { console.error('usage: provision.ts init|approve-pending|audit <dir>'); process.exit(2); }
