/**
 * A real AIF HTTP server process for the multi-process tests. Usage: node http-server-worker.ts '<json config>'
 *   { path, anchorDir, key, ledgerFile, payDelayMs?, payHang?, adapterTimeoutMs?, staleExecutionMs?, kdf?, perAccount? }
 * Opens the SHARED SQLite database through openSqliteBackend (rollback guard on), real clock, simulated adapters; the pay
 * adapter appends every call to `ledgerFile` (the "provider's" own record, independent of AIF's database).
 * Prints "LISTENING <port>" on stdout. SIGTERM -> graceful shutdown (drain, then exit 0).
 */
import fs from 'node:fs';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { ANYWHERE } from '../helpers.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { AdminAuth, PasswordHasher, createApi } from '../../src/http/index.ts';

const cfg = JSON.parse(process.argv[2]);
let backend;
try { backend = openSqliteBackend({ path: cfg.path, key: cfg.key, anchorDir: cfg.anchorDir, busyTimeoutMs: 20_000 }); }
catch (e) { process.stdout.write('REFUSED ' + JSON.stringify(String((e as Error).message).slice(0, 200)) + '\n'); process.exit(3); }
const fw = new Firewall({ signingKey: cfg.key, agentIsolation: ANYWHERE, backend, adapterTimeoutMs: cfg.adapterTimeoutMs ?? 10_000, staleExecutionMs: cfg.staleExecutionMs });
const pay = {
  name: 'pay', mode: 'live' as const, providerClass: 'P2' as const, validateResult: () => true,
  execute: async (_tool: string, args: any, ctx: any) => {
    fs.appendFileSync(cfg.ledgerFile, JSON.stringify({ pid: process.pid, executionId: ctx.executionId, amount: args.amount }) + '\n');
    if (cfg.payHang) await new Promise(() => {});
    if (cfg.payDelayMs) await new Promise((r) => setTimeout(r, cfg.payDelayMs));
    return { refunded: args.amount };
  },
};
fw.attestProviderClass('pay', 'P2', 'test fixture: stub double, not a provider evaluation');
fw.registerAdapter(pay as any);
for (const n of ['crm', 'mail', 'net']) fw.registerAdapter(new SimulatedAdapter(n, { get_customer: (a) => ({ id: a.id }) }));
const auth = new AdminAuth(fw, cfg.key, { requireSecondFactor: false /* these tests are about processes and races */, hasher: new PasswordHasher(cfg.kdf ?? { params: { m: 256, t: 1, p: 1 }, allowWeakForTests: true }), throttle: { perAccount: cfg.perAccount ?? 5, perSource: 100_000, windowMs: 900_000 } });
const api = createApi({ fw, auth, rate: { perIpPerMinute: 1e6, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6 } });
const addr = await api.listen(0, '127.0.0.1');
process.stdout.write(`LISTENING ${addr.port}\n`);
process.on('SIGTERM', () => { api.close({ drainMs: 15_000 }).then(() => process.exit(0), () => process.exit(1)); });
