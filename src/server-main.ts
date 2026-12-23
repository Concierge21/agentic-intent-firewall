#!/usr/bin/env node
/**
 * Runs the AIF HTTP API on the SQLite backend.
 *   AIF_DB_PATH            database file (required)
 *   AIF_ANCHOR_DIR         rollback-anchor directory, outside the database directory (required)
 *   AIF_SIGNING_KEY_FILE   signing key file, mode 0600 (preferred) - or AIF_SIGNING_KEY
 *   AIF_HTTP_HOST          default 127.0.0.1 (loopback: put a TLS-terminating reverse proxy in front; see HANDOFF)
 *   AIF_HTTP_PORT          default 8787
 *   AIF_TRUST_PROXY        comma-separated proxy peer addresses whose X-Forwarded-For is used (default: none)
 *   AIF_CORS_ORIGINS       comma-separated exact origins (default: none)
 *   AIF_HSTS=1             send Strict-Transport-Security (only if every client reaches the API over HTTPS)
 *   AIF_REQUIRE_SECOND_FACTOR=0  each account decides about its second factor (default: approving and widening authority need an account with one)
 *   AIF_REQUIRE_AGENT_LEASE=1  the long-lived agent key only buys leases; every other agent call needs a lease (default: both accepted)
 *   AIF_REMOTE_AGENTS      comma-separated addresses of other computers whose agents you vouch for (default: none; agents work in agent rooms)
 *   AIF_DEVELOPMENT_EXCEPTION_FILE  lets named agents work without isolation for up to 24 hours, only while nothing real is connected
 *   AIF_DB_SYNC            FULL (default) | NORMAL
 *   AIF_ENGINE_SOCKET      optional: also serve agent requests to other local processes on this Unix socket (src/owner);
 *                          its directory must be owned by this user, mode 0700
 * Agents are accepted only when this program was started by the keeper: node src/boundary/main.ts start <boundary.json> (docs/platform/BOUNDARY.md).
 * No adapter is registered by this program: every tool reports INTEGRATION_UNAVAILABLE until an embedding application
 * registers real adapters (Batch 5). It never simulates a successful external action.
 */
import path from 'node:path';
import { loadSigningKey } from './config.ts';
import { Firewall } from './gateway.ts';
import { openSqliteBackend } from './sqlite/index.ts';
import { Keyring, keyringFromEnv } from './keyring.ts';
import { AdminAuth, PasswordHasher, createApi } from './http/index.ts';
import { serveEngine } from './owner/server.ts';
import { startConnectors } from './connectors/host.ts';
import { loadConnectors } from './connectors/config.ts';
import { describeIsolation, isolationFromEnv } from './isolation.ts';
import { legacyKeysFromEnv } from './credentials.ts';
import type { IsolationPolicy } from './isolation.ts';
import { requireOwnAccount } from './account.ts';
import type { AccountPosture } from './account.ts';
import { enterBoundary } from './boundary/engine.ts';
import type { EngineBoundary } from './boundary/engine.ts';

const env = process.env;
const need = (k: string) => { const v = env[k]; if (!v) { console.error(`error: set ${k}`); process.exit(1); } return v; };
const dbPath = need('AIF_DB_PATH'); const anchorDir = path.resolve(need('AIF_ANCHOR_DIR'));
if (path.dirname(path.resolve(dbPath)) === anchorDir) { console.error('error: AIF_ANCHOR_DIR must not be the database directory'); process.exit(1); }
let boundary: EngineBoundary | undefined; try { boundary = await enterBoundary(); } catch (e) { console.error(`error: refusing to start: ${(e as Error).message}`); process.exit(2); }      // before any key is read
let key: string; let backend: ReturnType<typeof openSqliteBackend>; let keyring: Keyring | undefined;
try {
  key = loadSigningKey();
  // Session 3: AIF_KEYRING_DIR selects purpose-separated, rotatable keys (src/keyring.ts). Without it the server runs in the
  // legacy single-key mode and says so on every start.
  keyring = keyringFromEnv() ?? undefined;
  if (!keyring) process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), warn: 'LEGACY_SINGLE_KEY: AIF_KEYRING_DIR is not set; one key signs tokens, audit and checkpoints and cannot be rotated' }) + '\n');
  else if (keyring.recovery.length) process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), keyringRecovery: keyring.recovery }) + '\n');
  backend = openSqliteBackend({ path: dbPath, key, keyring, anchorDir, synchronous: env.AIF_DB_SYNC === 'NORMAL' ? 'NORMAL' : 'FULL' });   // refuses a database that cannot be proven current
} catch (e) {
  // fail closed: no server. A restored / copied / unanchored database needs `node src/cli.ts restore|lockdown` first.
  console.error(`error: refusing to start: ${(e as Error).message}`); process.exit(2);
}
let isolation: IsolationPolicy, legacy: { until: number } | undefined, account: AccountPosture;
try {
  account = requireOwnAccount(env);
  legacy = legacyKeysFromEnv(env);
  const origins = env.AIF_CONNECTORS_FILE && env.AIF_DEVELOPMENT_EXCEPTION_FILE ? loadConnectors(path.resolve(env.AIF_CONNECTORS_FILE)).flatMap((c) => (c.origin ? [c.origin] : [])) : [];
  isolation = isolationFromEnv(env, { httpHost: env.AIF_HTTP_HOST ?? '127.0.0.1', origins }); if (boundary) isolation.protectedEngine = true;
} catch (e) { console.error(`error: refusing to start: ${(e as Error).message}`); process.exit(2); }
const fw = new Firewall({ signingKey: key, keyring, backend, legacyAgentKeys: legacy, agentCredentialTtlMs: env.AIF_AGENT_CREDENTIAL_TTL_MS ? Number(env.AIF_AGENT_CREDENTIAL_TTL_MS) : undefined, agentIsolation: isolation });
{ // Said at every start: how agents are kept apart, and every way in which it is weaker than the default
  const d = describeIsolation(isolation, Date.now()); const say = (o: object) => process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), ...o }) + '\n'); say({ agentIsolation: d, ...(boundary ? { boundary: { attacksHeld: boundary.attacks } } : {}) }); say({ ...(account.state === 'own' || boundary ? {} : { warn: `ACCOUNT_NOT_OWN: ${account.note}` }), ownAccount: { state: boundary ? 'inside the boundary' : account.state, otherPrograms: account.others } });
  if (legacy) say({ warn: `LEGACY_AGENT_KEYS: until ${new Date(legacy.until).toISOString()} an old long-lived agent key can still obtain a short-lived credential. Every use is recorded. Move the agents to tickets and remove AIF_LEGACY_AGENT_KEYS_UNTIL` });
  if (env.AIF_REQUIRE_AGENT_LEASE !== undefined) say({ note: 'AIF_REQUIRE_AGENT_LEASE has no effect any more: short-lived credentials are always required' });
  if (d.exception) say({ warn: `ISOLATION_WEAKENED: development exception until ${d.exception.until}: agents ${d.exception.agents.join(', ')} act without isolation. AIF does not protect against them` });
  if (!d.protectedEngine) say({ warn: 'ENGINE_NOT_PROTECTED: AIF does not run inside its boundary, so other programs of its account could read its keys. No agent is accepted; you can use AIF to watch and administer. ' + (process.platform === 'linux' ? 'Start it with src/boundary/main.ts (docs/platform/BOUNDARY.md)' : 'This system has no boundary that AIF can verify') });
}
// Connector host: the integrations named in the owner's connector file, each in a closed room without its credential. All start, or AIF does not.
const note = (e: Record<string, unknown>) => { process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), ...e }) + '\n'); };
const secret = [path.dirname(path.resolve(dbPath)), anchorDir, env.AIF_SIGNING_KEY_FILE, env.AIF_KEYRING_DIR, env.AIF_CONNECTORS_FILE].filter((x): x is string => !!x).map((x) => path.resolve(x));
let connectors: Awaited<ReturnType<typeof startConnectors>> | undefined;
if (env.AIF_CONNECTORS_FILE) try {
  connectors = await startConnectors(path.resolve(env.AIF_CONNECTORS_FILE), { log: note, secret });
  for (const a of connectors.adapters) fw.registerAdapter(a);
} catch (e) { console.error(`error: refusing to start: ${(e as Error).message}`); process.exit(2); }
const hasher = new PasswordHasher();                                   // OWASP minimum Argon2id parameters; no override from the environment
const secondFactor = env.AIF_REQUIRE_SECOND_FACTOR !== '0';            // only an exact 0 switches the duty off, and every start says so
if (!secondFactor) process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), warn: 'SECOND_FACTOR_OPTIONAL: AIF_REQUIRE_SECOND_FACTOR=0; an account without a second factor can approve with its password alone' }) + '\n');
const auth = new AdminAuth(fw, key, { hasher, requireSecondFactor: secondFactor });
const list = (s?: string) => (s ? s.split(',').map((x) => x.trim()).filter(Boolean) : []);
const api = createApi({ fw, auth, trustProxy: list(env.AIF_TRUST_PROXY), corsOrigins: list(env.AIF_CORS_ORIGINS), hsts: env.AIF_HSTS === '1',
  log: (e) => process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), ...e }) + '\n') });
const owner = env.AIF_ENGINE_SOCKET ? await serveEngine(fw, { socketPath: env.AIF_ENGINE_SOCKET, boundary, secret: [...secret, ...(connectors?.credentials ?? [])], keys: [env.AIF_SIGNING_KEY_FILE, env.AIF_KEYRING_DIR, ...(connectors?.credentials ?? [])].filter((x): x is string => !!x).map((x) => path.resolve(x)) }) : undefined;
const host = env.AIF_HTTP_HOST ?? '127.0.0.1'; const port = Number(env.AIF_HTTP_PORT ?? 8787);
const addr = await api.listen(port, host);
process.stderr.write(JSON.stringify({ event: 'listening', host: addr.address, port: addr.port, tls: false, note: 'terminate TLS at a reverse proxy' }) + '\n');
let stopping = false;
for (const sig of ['SIGTERM', 'SIGINT'] as const) process.on(sig, () => {
  if (stopping) return; stopping = true;
  process.stderr.write(JSON.stringify({ event: 'shutdown', signal: sig }) + '\n');
  Promise.all([api.close({ drainMs: 30_000 }), owner?.close({ drainMs: 30_000 })]).then(() => connectors?.close()).then(() => process.exit(0), () => process.exit(1));
});
