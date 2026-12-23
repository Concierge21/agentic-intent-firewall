// Session 3 profiling: counts top-level (durable) SQLite transactions and time per request phase. Read-only instrumentation.
import { mkdtempSync } from 'node:fs'; import { tmpdir } from 'node:os'; import { join } from 'node:path';
const R = process.env.AIF_REPO!;
const { Db } = await import(R + '/src/sqlite/db.ts');
const { openSqliteBackend } = await import(R + '/src/sqlite/index.ts');
const { SimulatedAdapter } = await import(R + '/src/index.ts'); const { Firewall } = await import(R + '/test/support/agent-client.ts');
let top = 0, writes = 0; const where: Record<string, number> = {};
const orig = Db.prototype.tx;
Db.prototype.tx = function (fn: any) {
  if ((this as any).depth === 0) { top++; const st = new Error().stack!.split('\n').slice(2, 6).map((l) => l.trim().replace(/^at /, '').replace(/\(.*\/(src\/[^:]+):(\d+).*\)/, '$1:$2')).filter((l) => !l.includes('db.ts')).slice(0, 2).join(' < '); where[st] = (where[st] ?? 0) + 1; }
  return orig.call(this, fn);
};
const d = mkdtempSync(join(tmpdir(), 'aif-prof-')); const KEY = 'profiling-signing-key-0123456789abcdef';
const backend = openSqliteBackend({ path: join(d, 'aif.db'), key: KEY, anchorDir: mkdtempSync(join(tmpdir(), 'aif-anc-')) });
const fw = new Firewall({ signingKey: KEY, backend });
fw.registerAdapter(new SimulatedAdapter('crm', { bulk_update: () => ({ ok: true }), get_customer: (a: any) => ({ id: a.id }) }));
fw.registry.createOrg('o', 'O', {}); fw.registry.addUser('o', 'adm', 'ORG_ADMIN'); fw.registry.addUser('o', 'own', 'SECURITY_ENGINEER');
fw.registerTool('adm', 'o', { name: 'bulk_update', kind: 'write', adapter: 'crm', params: { ids: 'array' }, outputTrust: 'TRUSTED_SYSTEM' });
fw.registerTool('adm', 'o', { name: 'get_customer', kind: 'read', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' });
const { apiKey, agentId } = fw.registerAgent('adm', 'o', { name: 'a', grants: { bulk_update: {}, get_customer: {} } });
const s = fw.openSession({ orgId: 'o', agentId, userId: 'own', instruction: 'x', intentContract: { objective: 'profiling', outsideContentTrusted: 'measurement: the program is the agent and reads nothing else' } });
for (const [tool, mk] of [['get_customer', (i: number) => ({ id: i })], ['bulk_update', (i: number) => ({ ids: [i] })]] as const) {
  for (let i = 0; i < 3; i++) { await fw.submit({ apiKey, sessionId: s.id, tool, args: mk(1000 + i), requestId: `warm-${tool}-${i}` }); }
  top = 0; for (const k in where) delete where[k];
  const N = 25; const t0 = performance.now();
  for (let i = 0; i < N; i++) { const r = await fw.submit({ apiKey, sessionId: s.id, tool, args: mk(i), requestId: `rq-${tool}-${i}` }); if (r.status !== 'EXECUTED') throw new Error(r.status + r.reasons); }
  console.log(JSON.stringify({ tool, topLevelTxPerRequest: top / N, msPerRequest: +((performance.now() - t0) / N).toFixed(2), sites: Object.fromEntries(Object.entries(where).map(([k, v]) => [k, v / N]).sort((a: any, b: any) => b[1] - a[1])) }, null, 1));
}
fw.close();
