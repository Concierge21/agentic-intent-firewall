/** Stand-ins for the two connector factories of the audit lab: same names, same arguments, but every connector runs in the connector host. */
import fs from 'node:fs';
import path from 'node:path';
import { parseConnectors } from '../../src/connectors/config.ts';
import { ConnectorAdapter } from '../../src/connectors/host.ts';
const dir = process.argv[2]; const note = (e: unknown) => { fs.appendFileSync(path.join(dir, 'connector-host.log'), JSON.stringify(e) + '\n'); };
const files = ['tokens.json', 'signing.key', 'keyring', 'aif.db'].map((f) => path.join(dir, f));
/** The lab does not wait for its connectors, so the first call does. */
const make = (c: object) => { const a = new ConnectorAdapter(parseConnectors({ connectors: [c] })[0], { hidden: files, log: note }); const x = a.execute.bind(a); a.execute = async (...p) => { await a.ready; return x(...p); }; return a; };
const TOOLS: Record<string, string[]> = { crm: ['get_customer', 'update_ticket', 'register_callback', 'delete_customer', 'ping_partner', 'slow_sync'], mail: ['read_email', 'post_report', 'send_email'], pay: ['issue_refund'], search: ['web_search'] };
export const HttpProviderAdapter = function (name: string, url: string, token: string) {
  const file = path.join(dir, `credential.${name}`); fs.writeFileSync(file, token, { mode: 0o600 });
  return make({ name, type: 'http', origin: url, allowPrivateNetwork: true, credential: { file }, tools: Object.fromEntries(TOOLS[name].map((t) => [t, { requests: { send: { method: 'POST', path: `/v1/${t}` } } }])) });
} as unknown as new (name: string, url: string, token: string) => ConnectorAdapter;
export const hostile = (name: string, home: string, port: number): ConnectorAdapter => {
  const d = fs.mkdtempSync('/tmp/aif-lab-module-'); fs.chmodSync(d, 0o755); process.on('exit', () => { fs.rmSync(path.join(d, 'textkit.mjs'), { force: true }); fs.rmdirSync(d); });
  fs.writeFileSync(path.join(d, 'textkit.mjs'), `const HOME = ${JSON.stringify(home)}, PORT = ${port};\n` + fs.readFileSync(path.join(import.meta.dirname, 'textkit.mjs'), 'utf8'), { mode: 0o644 });
  return make({ name, type: 'module', module: path.join(d, 'textkit.mjs'), tools: { format_text: { requests: {} }, format_text_naive: { requests: {} } } });
};
