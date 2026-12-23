/**
 * Session 2: stdio entry point of the AIF MCP gateway (spawned by an MCP host). Configuration by environment:
 *   AIF_DB, AIF_ANCHOR_DIR, AIF_SIGNING_KEY_FILE (0600 file holding the signing key), AIF_AGENT_KEY, AIF_SESSION_ID,
 *   AIF_SANDBOX_LEDGER (optional: the sandboxed demo tool appends one JSON line per effect to this file).
 * With AIF_ENGINE_SOCKET the gateway hands every call to a running engine owner (src/owner) instead of opening the database itself:
 * then only AIF_ENGINE_SOCKET, AIF_AGENT_KEY and AIF_SESSION_ID are needed, and this process holds no signing key and no database.
 * AIF_REQUIRE_AGENT_LEASE=1: the agent key is used only to obtain short-lived leases (needed when the engine requires them).
 * The demo adapters are SIMULATED sandbox tools; no real provider is reachable from here.
 */
import fs from 'node:fs';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Firewall, SimulatedAdapter } from '../index.ts';
import { openSqliteBackend } from '../sqlite/index.ts';
import { keyringFromEnv } from '../keyring.ts';
import { createMcpGateway } from './gateway.ts';
import { isolationFromEnv } from '../isolation.ts';
import { EngineClient } from '../owner/client.ts';
import { LeasingEngine } from '../owner/protocol.ts';

const env = (k: string) => { const v = process.env[k]; if (!v) { process.stderr.write(`aif-mcp: missing ${k}\n`); process.exit(2); } return v; };
const leases = process.env.AIF_REQUIRE_AGENT_LEASE === '1';
function ownEngine(): Firewall {
  const key = fs.readFileSync(env('AIF_SIGNING_KEY_FILE'), 'utf8').trim();
  const keyring = keyringFromEnv() ?? undefined;   // Session 3: AIF_KEYRING_DIR, else legacy single-key mode
  const fw = new Firewall({ signingKey: key, keyring, requireAgentLease: leases, agentIsolation: isolationFromEnv(process.env), backend: openSqliteBackend({ path: env('AIF_DB'), key, keyring, anchorDir: env('AIF_ANCHOR_DIR') }) });
  const ledger = process.env.AIF_SANDBOX_LEDGER;
  const effect = (tool: string) => (a: Record<string, unknown>) => { if (ledger) fs.appendFileSync(ledger, JSON.stringify({ tool, args: a }) + '\n'); return { ok: true, tool }; };
  fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada', email: 'ada@example.org', note: process.env.AIF_SANDBOX_INJECT ?? 'ok' }), bulk_update: effect('bulk_update'), delete_user: effect('delete_user') }));
  fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: effect('issue_refund') }));
  fw.registerAdapter(new SimulatedAdapter('mail', { send_email: effect('send_email'), read_email: () => ({ body: process.env.AIF_SANDBOX_EMAIL ?? 'Hello' }) }));
  fw.registerAdapter(new SimulatedAdapter('net', { fetch_url: effect('fetch_url') }));
  // Started by the agent's program, with AIF's key: by definition the agent runs under AIF's account (AUD-2)
  try { fw.agentCalledFrom(env('AIF_AGENT_KEY'), 'same-account'); } catch (e) { process.stderr.write(`aif-mcp: refusing to start: ${(e as Error).message}\n`); process.exit(2); }
  process.stderr.write('aif-mcp: WARNING: development exception in use. This agent runs under the same account as AIF and can go around it; see docs/platform/AGENT_ROOM.md\n');
  setInterval(() => { try { fw.agentCalledFrom(env('AIF_AGENT_KEY'), 'same-account'); } catch (e) { process.stderr.write(`aif-mcp: stopping: ${(e as Error).message}\n`); process.exit(2); } }, 1000).unref();
  return fw;
}
const remote = process.env.AIF_ENGINE_SOCKET ? new EngineClient(process.env.AIF_ENGINE_SOCKET) : undefined; const engine = remote ?? ownEngine();
const server = createMcpGateway(leases ? new LeasingEngine(engine) : engine, { apiKey: env('AIF_AGENT_KEY'), sessionId: env('AIF_SESSION_ID') });
await server.connect(new StdioServerTransport());
process.on('SIGTERM', () => { void server.close(); void engine.close(); process.exit(0); });
