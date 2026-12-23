/** Test only. Runs INSIDE the boundary (keeper.runInside): makes an organization, two agents and their sessions, and acts as the administrator. Prints one JSON line. */
import fs from 'node:fs';
import path from 'node:path';
import { Firewall, Keyring, defaultRules } from '../../src/index.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
const e = process.env, key = fs.readFileSync(e.AIF_SIGNING_KEY_FILE!, 'utf8'), keyring = Keyring.load(e.AIF_KEYRING_DIR!); const [cmd, a, b] = process.argv.slice(2); const run = path.dirname(e.AIF_ENGINE_SOCKET!);
const fw = new Firewall({ signingKey: key, keyring, backend: openSqliteBackend({ path: e.AIF_DB_PATH!, key, keyring, anchorDir: e.AIF_ANCHOR_DIR! }) }); let out: object = {};
const ticket = (s: string, name: string) => fs.writeFileSync(path.join(run, `${name}.ticket`), fw.issueAgentTicket('owner', 'acme', s).ticket, { mode: 0o600 });
const session = (agentId: string) => fw.openSession({ orgId: 'acme', agentId, userId: 'owner', instruction: 'Customer support (synthetic)', intentContract: { objective: 'Look up customers', allowedKinds: ['read'] } }).id;
if (cmd === 'init') {
  fw.registry.createOrg('acme', 'Acme (synthetic)', { trustedDomains: ['acme.example'] }); fw.registry.addUser('acme', 'admin', 'ORG_ADMIN'); fw.registry.addUser('acme', 'owner', 'SECURITY_ENGINEER');
  fw.registerTool('admin', 'acme', { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' } as any); fw.publishPolicy('admin', 'acme', defaultRules(), 'baseline');
  const made = ['one', 'two'].map((n) => { const { agentId } = fw.registerAgent('admin', 'acme', { name: n, grants: { get_customer: {} } }); const s = session(agentId); ticket(s, n); return { agentId, sessionId: s }; }); out = { one: made[0], two: made[1] };
} else if (cmd === 'ticket') ticket(a, b); else if (cmd === 'session') out = { sessionId: session(a) };
else if (cmd === 'suspend') fw.suspendAgent('admin', 'acme', a, 'test'); else if (cmd === 'reinstate') fw.reinstateAgent('admin', 'acme', a); else if (cmd === 'kill-switch') fw.setKillSwitch('admin', 'acme', a === 'on');
else if (cmd === 'quarantine') fw.quarantineSession('admin', 'acme', a, 'test');
else if (cmd === 'audit') out = { chain: fw.audit.verify('acme'), types: fw.audit.query('acme').map((x: any) => x.type), executed: fw.audit.query('acme').filter((x: any) => /execut/.test(x.type)).length };
else throw new Error('unknown'); fw.close(); console.log(JSON.stringify(out));
