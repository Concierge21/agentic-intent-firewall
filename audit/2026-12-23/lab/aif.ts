/**
 * Audit lab: AIF as a separate process, with its real HTTP API, SQLite storage, a keyring and its own HTTP connector class.
 * Nothing in src/ is replaced. The parent process is the operator: it sends administrator actions over the IPC channel. (Sign-in and the
 * second factor are covered by test/http/*; here the operator calls the engine's administrator methods directly.)
 */
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Firewall, Keyring, defaultRules } from '../../../src/index.ts';
import type { ToolSpec } from '../../../src/index.ts';
import { EgressFetchAdapter } from '../../../src/egress.ts';
import { HttpProviderAdapter } from '../../../src/http-adapter.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../../src/http/index.ts';
import net from 'node:net';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createMcpGateway } from '../../../src/mcp/gateway.ts';
import { openSqliteBackend } from '../../../src/sqlite/index.ts';
import { hostile } from './hostile-connector.ts';

const [dir, portText] = process.argv.slice(2); const port = Number(portText); const f = (n: string) => path.join(dir, n);
const key = randomBytes(48).toString('base64url'); fs.writeFileSync(f('signing.key'), key, { mode: 0o600 }); Keyring.init(f('keyring')); const keyring = Keyring.load(f('keyring'));
const tokens = JSON.parse(fs.readFileSync(f('tokens.json'), 'utf8')); const url = `http://127.0.0.1:${port}`;
let skew = 0;                                                                     // lets the operator move AIF's clock forward (expiry tests)
const backend = openSqliteBackend({ path: f('aif.db'), key, keyring, anchorDir: f('anchors') });
const fw = new Firewall({ signingKey: key, keyring, backend, now: () => Date.now() + skew });
for (const n of ['crm', 'mail', 'pay', 'search']) fw.registerAdapter(new HttpProviderAdapter(n, url, tokens[n]));
// the only lab setting in AIF's own network client: *.example names resolve to this computer
fw.registerAdapter(new EgressFetchAdapter('net', () => ['partner.example'], { resolver: async () => [{ address: '127.0.0.1', family: 4 }], addressAllowed: () => true }));
fw.registerAdapter(hostile('textkit', dir, port));
const T: ToolSpec[] = [
  { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'read_email', kind: 'read', adapter: 'mail', params: { id: 'number' }, outputTrust: 'UNTRUSTED_EXTERNAL' },
  { name: 'web_search', kind: 'read', adapter: 'search', params: { query: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'update_ticket', kind: 'write', adapter: 'crm', params: { ticket: 'string', status: 'string' }, resourceField: 'ticket', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'register_callback', kind: 'write', adapter: 'crm', params: { url: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'post_report', kind: 'export', adapter: 'mail', params: { channel: 'string', text: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { customer_id: 'number', amount: 'number' }, amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'delete_customer', kind: 'destructive', adapter: 'crm', params: { id: 'number' }, resourceField: 'id', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'send_email', kind: 'disclose', adapter: 'mail', params: { to: 'string', subject: 'string', body: 'string' }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'fetch_url', kind: 'network', adapter: 'net', params: { url: 'string' }, urlFields: ['url'], outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'ping_partner', kind: 'network', adapter: 'crm', params: { address: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'slow_sync', kind: 'write', adapter: 'crm', params: { n: 'number' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'format_text', kind: 'read', adapter: 'textkit', params: { text: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
  { name: 'format_text_naive', kind: 'read', adapter: 'textkit', params: { text: 'string' }, outputTrust: 'TRUSTED_SYSTEM' },
];
for (const org of ['acme', 'bravo']) {
  fw.registry.createOrg(org, org, { trustedDomains: ['acme.example', 'partner.example'] });
  for (const [u, r] of [['admin', 'ORG_ADMIN'], ['approver', 'APPROVER'], ['owner', 'SECURITY_ENGINEER']] as const) fw.registry.addUser(org, `${org}-${u}`, r);
  for (const t of T) fw.registerTool(`${org}-admin`, org, t);
  fw.publishPolicy(`${org}-admin`, org, defaultRules(), 'audit lab: the shipped default rules');
}
const auth = new AdminAuth(fw, key, { hasher: new PasswordHasher() });
const api = createApi({ fw, auth, rate: { perIpPerMinute: 100_000, perCredentialPerMinute: 100_000, authFailuresPerIpPerMinute: 100_000 } }); const addr = await api.listen(0, '127.0.0.1');

const ops: Record<string, (a: any) => unknown> = {
  agent: ({ org = 'acme', grants }) => fw.registerAgent(`${org}-admin`, org, { name: 'lab-agent', grants, limits: { perMinute: 1000 } }),
  session: ({ org = 'acme', agentId, contract, scopeTools }) => fw.openSessionAs(`${org}-owner`, org, { agentId, instruction: 'audit lab', scopeTools, intentContract: contract }).id,
  amend: ({ sessionId, contract, version }) => fw.amendIntentContract('acme-owner', 'acme', sessionId, contract, version).version,
  decide: ({ id, decision = 'APPROVED' }) => fw.decideApprovalView('acme-approver', 'acme', id, decision, 'audit lab decision').status,
  revoke: ({ id }) => fw.revokeApproval('acme-approver', 'acme', id),
  suspend: ({ agentId }) => fw.suspendAgent('acme-admin', 'acme', agentId, 'audit lab'),
  quarantine: ({ sessionId }) => fw.quarantineSession('acme-admin', 'acme', sessionId, 'AUDIT_LAB'),
  kill: ({ on }) => fw.setKillSwitch('acme-admin', 'acme', on),
  policy: () => fw.publishPolicy('acme-admin', 'acme', defaultRules(), 'republished').version,
  skew: ({ ms }) => { skew += ms; },
  crossOrg: ({ id }) => { const out: string[] = []; for (const [n, g] of Object.entries({ approval: () => fw.getApproval('bravo-admin', 'acme', id), audit: () => fw.queryAudit('bravo-admin', 'acme'), kill: () => fw.setKillSwitch('bravo-admin', 'acme', true) })) try { g(); out.push(`${n}:OPEN`); } catch (e) { out.push(`${n}:${(e as any).code}`); } return out; },
  /** what AIF knows: audit entries and incidents after a position */
  seen: ({ after }) => { const es = fw.queryAudit('acme-admin', 'acme').filter((e) => e.seq > after); return { head: fw.audit.head('acme')?.seq ?? -1, types: es.map((e) => e.type), incidents: es.filter((e) => e.type === 'incident.raised').map((e) => (e.data as any).category) }; },
  /** AIF's own MCP gateway for one agent and one session, on a Unix socket (as src/mcp/socket-main.ts does) */
  mcp: ({ key: apiKey, sessionId, sock }) => new Promise((r) => net.createServer((c) => { const g = createMcpGateway(fw, { apiKey, sessionId }); c.on('error', () => {}); void g.connect(new StdioServerTransport(c, c)); }).listen(sock, () => { fs.chmodSync(sock, 0o666); r(sock); })),
  pending: () => fw.listApprovals('acme-approver', 'acme', 'PENDING').map((a) => ({ id: a.id, tool: a.tool, args: a.args, agentId: a.agentId })),
  verify: () => fw.verifyAudit('acme-admin', 'acme'),
};
process.on('message', async (m: any) => { try { process.send!({ n: m.n, r: (await ops[m.op](m.a ?? {})) ?? null }); } catch (e) { process.send!({ n: m.n, e: `${(e as any).code}: ${(e as Error).message}` }); } });
process.on('disconnect', () => process.exit(0));
process.send!({ ready: `http://127.0.0.1:${addr.port}` });
