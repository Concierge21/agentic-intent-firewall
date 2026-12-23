/**
 * Session 3 (criterion 14): the AIF MCP gateway served on a UNIX SOCKET, for a sandboxed agent whose only channel to tools is
 * a stdio<->socket relay (the agent has no network interface other than its own loopback). One gateway per connection.
 * Environment: AIF_DB, AIF_ANCHOR_DIR, AIF_SIGNING_KEY_FILE, [AIF_KEYRING_DIR], AIF_AGENT_TICKET_FILE,
 * AIF_MCP_SOCKET, AIF_SANDBOX_PROVIDER_URL, AIF_SANDBOX_PROVIDER_TOKEN_FILE, [AIF_SANDBOX_EMAIL], [AIF_ADAPTER_TIMEOUT_MS].
 * Tools: crm (get_customer, simulated read), mail (read_email: returns AIF_SANDBOX_EMAIL; send_email: provider),
 * ops (bulk_update, delete_user: provider), pay (issue_refund: provider), inv (sync_inventory: never answers -> UNKNOWN).
 */
import fs from 'node:fs';
import net from 'node:net';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Firewall, SimulatedAdapter } from '../index.ts';
import { openSqliteBackend } from '../sqlite/index.ts';
import { keyringFromEnv } from '../keyring.ts';
import { HttpProviderAdapter } from '../http-adapter.ts';
import { createMcpGateway } from './gateway.ts';
import { isolationFromEnv } from '../isolation.ts';
import { engineAt } from '../owner/protocol.ts';
import { CredentialHolder, CredentialedEngine } from '../agent-proof.ts';
import { legacyKeysFromEnv } from '../credentials.ts';
import { agentFromEnv } from './agent-env.ts';

const env = (k: string) => { const v = process.env[k]; if (!v) { process.stderr.write(`aif-mcp-socket: missing ${k}\n`); process.exit(2); } return v; };
const read = (k: string) => fs.readFileSync(env(k), 'utf8').trim();
const key = read('AIF_SIGNING_KEY_FILE');
const keyring = keyringFromEnv() ?? undefined;
const fw = new Firewall({ signingKey: key, keyring, legacyAgentKeys: legacyKeysFromEnv(process.env), agentIsolation: isolationFromEnv(process.env, { origins: [process.env.AIF_SANDBOX_PROVIDER_URL ?? ''] }), adapterTimeoutMs: Number(process.env.AIF_ADAPTER_TIMEOUT_MS ?? 3000), backend: openSqliteBackend({ path: env('AIF_DB'), key, keyring, anchorDir: env('AIF_ANCHOR_DIR') }) });
const providerUrl = env('AIF_SANDBOX_PROVIDER_URL'); const providerToken = read('AIF_SANDBOX_PROVIDER_TOKEN_FILE');
fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada Example', tier: 'gold', open_orders: 2 }) }));
fw.registerAdapter(new HttpProviderAdapter('ops', providerUrl, providerToken));
fw.registerAdapter(new HttpProviderAdapter('pay', providerUrl, providerToken));
const mailProvider = new HttpProviderAdapter('mail', providerUrl, providerToken);
fw.registerAdapter({ name: 'mail', mode: 'live', validateResult: (r) => r !== null && typeof r === 'object',
  execute: (tool, args, ctx) => (tool === 'read_email' ? Promise.resolve({ from: 'customer@example.net', body: process.env.AIF_SANDBOX_EMAIL ?? 'Hello, where is my order?' }) : mailProvider.execute(tool, args, ctx)) });
fw.registerAdapter({ name: 'inv', mode: 'live', validateResult: () => true, execute: () => new Promise(() => { /* never answers: the outcome is UNKNOWN */ }) });
const who = agentFromEnv(process.env, 'aif-mcp-socket');
const sock = env('AIF_MCP_SOCKET');
try { fs.unlinkSync(sock); } catch { /* not there */ }
// This older demonstration has no room the engine can verify: it needs a development exception, and stops without one
let holder: CredentialHolder, engine: CredentialedEngine;
try { const at = engineAt(fw, fw.agentCalledFrom(who.ticket, 'unknown')); holder = new CredentialHolder(at, { ...who, onLost: (why) => process.stderr.write(`aif-mcp-socket: ${why}\n`) }); await holder.enroll(); engine = new CredentialedEngine(at, holder); } catch (e) { process.stderr.write(`aif-mcp-socket: refusing to start: ${(e as Error).message}\n`); process.exit(2); }
const srv = net.createServer((conn) => {
  try { fw.agentCalledFrom(who.ticket, 'unknown'); } catch { conn.destroy(); return; }
  const gw = createMcpGateway(engine, { sessionId: holder.credential!.sessionId, name: 'aif-mcp-gateway' });
  void gw.connect(new StdioServerTransport(conn, conn));
  conn.on('close', () => { void gw.close(); });
});
srv.listen(sock, () => { fs.chmodSync(sock, 0o666); process.stderr.write(`aif-mcp-socket: listening on ${sock}\n`); });
const stop = () => { srv.close(); fw.close(); process.exit(0); };
process.on('SIGTERM', stop); process.on('SIGINT', stop);
