/** An engine owner in its own process. The pay adapter durably records every call BEFORE it answers; amounts >= 900 never answer. */
import fs from 'node:fs';
import { SimulatedAdapter } from '../../src/index.ts';
import { Firewall } from '../support/agent-client.ts';
import { ANYWHERE } from '../helpers.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { serveEngine } from '../../src/owner/server.ts';
const cfg = JSON.parse(process.argv[2]);
const fw = new Firewall({ signingKey: cfg.key, agentIsolation: ANYWHERE, backend: openSqliteBackend({ path: cfg.path, key: cfg.key }), adapterTimeoutMs: 30_000, staleExecutionMs: 0 });
fw.attestProviderClass('pay', 'P2', 'test fixture: stub double, not a provider evaluation');
fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (_t: string, a: any) => { fs.appendFileSync(cfg.ledger, JSON.stringify(a) + '\n'); if (a.amount >= 900) await new Promise(() => {}); return { refunded: a.amount }; } } as any);
fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id, name: 'Ada' }) }));
await serveEngine(fw, { socketPath: cfg.socket });
process.stdout.write('READY\n'); setInterval(() => {}, 1000);
