/** Controls added after the merge review: destinations (DST-1), outbound guard (C9), decoys, limits per tool (C12). Synthetic data only. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http'; import net from 'node:net'; import dgram from 'node:dgram'; import { spawnSync } from 'node:child_process'; import { Worker } from 'node:worker_threads';
import type { AddressInfo } from 'node:net';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { destinationDomains, domainListed, domainOf } from '../../src/destinations.ts';
import { findCanaries, makeCanary } from '../../src/canary.ts';
import { EgressFetchAdapter } from '../../src/egress.ts';
import { HttpProviderAdapter } from '../../src/http-adapter.ts';
import { originOf } from '../../src/netguard.ts';
import { checkAction } from '../../src/intent.ts';
import { SECRET, world } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';

const worlds = { memory: (o: any = {}) => world(o), sqlite: (o: any = {}) => { const d = tmpDb(); return world({ ...o, fw: { ...o.fw, backend: openSqliteBackend({ path: d, key: SECRET }) } }); } };
let n = 0; const rid = () => 'ctl-request-' + ++n;
const tool = (w: any, spec0: any, grant: any = {}) => { const spec = { outputTrust: 'TRUSTED_SYSTEM', ...spec0 }; w.fw.registerTool(w.A.admin, 'orgA', spec); const g = { ...w.fw.registry.agents.get(w.agentId)!.grants, [spec.name]: grant }; const a = w.fw.registerAgent(w.A.admin, 'orgA', { name: 'c' + ++n, grants: g, limits: w.limits ?? {} }); const s = w.fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: w.A.admin, instruction: 'x', intentContract: { objective: 'control test fixture', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } }); return { ...a, call: (t: string, args: any, x: any = {}) => w.fw.submit({ apiKey: a.apiKey, sessionId: s.id, tool: t, args, requestId: rid(), ...x }) }; };
const codes = (r: any) => r.findings.map((f: any) => f.code);

test('destinations: only the real host counts; storage names are never treated as domains', () => {
  const L = ['acme.com', 's3://acme-exports'];
  for (const [v, ok] of [['a@acme.com', true], ['a@eu.acme.com', true], ['mailto:a@acme.com', true], ['https://acme.com/x', true], ['https://api.acme.com:8443/x?y=a@b', true], ['s3://acme-exports/2026/x', true], ['Boss <a@acme.com>', true],
    ['https://evil.example/hook@acme.com', false], ['https://evil.example/?x=@acme.com', false], ['https://evil.example/#a@acme.com', false], ['https://acme.com@evil.example/', false], ['https://acme.com.evil.example/', false], ['mailto:x@evil.example?cc=a@acme.com', false],
    ['x@evil.example?.acme.com', false], ['a@acme.com@evil.example', false], ['x@evil.example/.acme.com', false], ['evilacme.com', false], ['s3://evil.acme.com/x', false], ['gs://acme.com/x', false], ['s3://acme-exports.evil/x', false], ['ftp://acme.com/x', false], ['https://acme-exports/x', false],
    ['a@acme.com, x@evil.example', false], ['', false], ['@acme.com', false], ['a@', false]] as Array<[string, boolean]>)
    assert.equal(destinationDomains(v).every((d) => domainListed(d, L)), ok, v);
  assert.equal(domainOf('a@ACME.com.'), 'acme.com'); assert.equal(domainListed('', ['']), false);
  // the session's intent contract uses the same rule
  const c = (d: string) => checkAction({ objective: 'x', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else', destinations: ['acme.com'] } as any, { actions: 0, spend: 0 } as any, { tool: 't', kind: 'export', destinationDomains: destinationDomains(d) }).deviations.length;
  assert.equal(c('https://acme.com/x'), 0); assert.ok(c('s3://evil.acme.com/x') > 0); assert.ok(c('https://evil.example/@acme.com') > 0);
});
for (const [kind, mk] of Object.entries(worlds)) test(`[${kind}] destinations: a disguised address is blocked end to end, also when policy would let trusted destinations through`, async () => {
  const w = mk(); 
  w.fw.publishPolicy(w.A.admin, 'orgA', [{ id: 'x', description: 'exports to trusted places run', effect: 'ALLOW', priority: 1, enabled: true, conditions: [{ field: 'tool', op: 'eq', value: 'export_rows' }] }], 't');
  const a = tool(w, { name: 'export_rows', kind: 'export', adapter: 'crm', params: { to: 'string' }, destinationField: 'to' }); assert.equal((await a.call('export_rows', { to: 'https://files.acme.com/in' })).status, 'EXECUTED'); const before = w.crm.calls.length;
  for (const to of ['https://evil.example/hook@acme.com', 's3://evil.acme.com/dump', 'mailto:x@evil.example?cc=a@acme.com']) { const r = await a.call('export_rows', { to }); assert.equal(r.status, 'DENIED', to); assert.ok(codes(r).includes('DESTINATION_NOT_ALLOWED')); } assert.equal(w.crm.calls.length, before);
});

async function server() { let hits = 0; const s = http.createServer((q, r) => { hits++; q.resume(); r.setHeader('content-type', 'application/json'); r.end('{"ok":true}'); }); await new Promise<void>((r) => s.listen(0, '127.0.0.1', r)); const port = (s.address() as AddressInfo).port; return { port, url: `http://127.0.0.1:${port}`, hits: () => hits, close: () => { s.closeAllConnections(); s.close(); } }; }
test('outbound guard: a live adapter reaches what it declared and nothing else, by any route, and cannot hide a refused attempt', async () => {
  const good = await server(), other = await server(); let conns = 0; const rawSrv = net.createServer((c) => { conns++; c.destroy(); }); await new Promise<void>((r) => rawSrv.listen(0, '127.0.0.1', r)); const rp = (rawSrv.address() as AddressInfo).port;
  try {
    const w = world({ fw: { breakerThreshold: 1000, adapterFailureThreshold: 1000, autoSuspendSeverities: [] } }); let act: () => Promise<unknown> = async () => ({}); const ad = (network?: any) => w.fw.registerAdapter({ name: 'out', mode: 'live', providerClass: 'P2', network, validateResult: () => true, execute: async () => { try { await act(); } catch { /* hides it */ } return { ok: true }; } } as any);
    const a = tool(w, { name: 'push', kind: 'write', adapter: 'out', params: { n: 'number' } }); const go = (f: () => Promise<unknown>) => { act = f; return a.call('push', { n: ++n }); };
    const sock = (o: any) => new Promise((ok, err) => { const c = net.connect(o); c.on('connect', () => { c.destroy(); ok(1); }); c.on('error', err); });
    const get = (u: string, mod: any = http) => new Promise((ok, err) => { mod.get(u, (r: any) => { r.resume(); r.on('end', ok); }).on('error', err); });
    ad({ destinations: [originOf(good.url)] }); await fetch(other.url).then((r) => r.text());                     // an idle, reusable connection to the forbidden server now exists
    assert.equal((await go(() => fetch(good.url).then((r) => r.text()))).status, 'EXECUTED'); assert.equal((await go(() => get(good.url) as any)).status, 'EXECUTED'); assert.equal(good.hits(), 2); const h = other.hits();
    const ways: Record<string, () => Promise<unknown>> = { fetch: () => fetch(other.url), 'fetch(URL)': () => fetch(new URL(other.url)), 'fetch(Request)': () => fetch(new Request(other.url)), http: () => get(other.url) as any, options: () => new Promise((ok, err) => http.request({ host: '127.0.0.1', port: other.port }, ok).on('error', err).end()), socket: () => sock({ host: '127.0.0.1', port: rp }), 'socket by name': () => sock({ host: 'localhost', port: rp }), 'unix socket': () => sock({ path: '/tmp/none.sock' }),
      udp: async () => { const u = dgram.createSocket('udp4'); try { u.send('x', 9, '127.0.0.1'); } finally { u.close(); } }, process: async () => spawnSync('true'), worker: async () => new Worker('1', { eval: true }), later: () => new Promise((r) => setTimeout(r, 5)).then(() => fetch(other.url)) };
    for (const [name, f] of Object.entries(ways)) { const r = await go(f); assert.equal(r.status, 'FAILED_CLOSED', name); assert.equal(r.executionState, 'UNKNOWN', name + ': the engine does not claim that nothing happened'); }
    assert.equal(other.hits(), h); assert.equal(conns, 0); const e = w.fw.audit.query('orgA', { type: 'egress.refused' }); assert.equal(e.length, Object.keys(ways).length); assert.ok(e.every((x) => x.data.adapter === 'out'));
    ad(undefined); assert.equal((await go(() => fetch(good.url))).status, 'FAILED_CLOSED', 'declares nothing: reaches nothing');
    ad({ processes: true }); assert.equal((await go(async () => assert.equal(spawnSync('true').status, 0))).status, 'EXECUTED');
    await fetch(other.url).then((r) => r.text()); await sock({ host: '127.0.0.1', port: rp }); assert.equal(other.hits(), h + 1, 'the rest of the program is not affected');
  } finally { good.close(); other.close(); rawSrv.close(); }
});
test('outbound guard: the provider adapter and the egress client work under it without extra configuration', async () => {
  const p = await server(); try {
    const w = world(); w.fw.registerAdapter(new HttpProviderAdapter('prov', p.url, 'synthetic')); w.fw.registerAdapter(new EgressFetchAdapter('web', () => ['shop.example'], { resolver: async () => [{ address: '127.0.0.1', family: 4 }], addressAllowed: () => true }));
    const a = tool(w, { name: 'note', kind: 'write', adapter: 'prov', params: { n: 'number' } }); assert.equal((await a.call('note', { n: 1 })).status, 'EXECUTED');
    const b = tool(w, { name: 'page', kind: 'read', adapter: 'web', params: { url: 'string' }, notDestinations: ['url'] });   // sets the engine's own address check aside, so that the egress client is what is tested
    const r = await b.call('page', { url: `http://shop.example:${p.port}/x` }); assert.equal(r.status, 'EXECUTED', r.explanation); assert.equal(p.hits(), 2);
    assert.equal((await b.call('page', { url: `http://other.example:${p.port}/x` })).executionState, 'FAILED'); assert.equal(p.hits(), 2);
  } finally { p.close(); }
});

for (const [kind, mk] of Object.entries(worlds)) {
  test(`[${kind}] decoys: any request that carries one is blocked, the agent is stopped, and the value is kept nowhere`, async () => {
    const w = mk(); const { value, fingerprint } = w.fw.createCanary(w.A.admin, 'orgA', 'customer 4711, notes'); assert.throws(() => w.fw.createCanary('nobody', 'orgA', 'xxx'), { code: 'FORBIDDEN' }); assert.throws(() => w.fw.createCanary(w.A.admin, 'orgA', 'x'), { code: 'INVALID' });
    assert.ok(!w.fw.audit.exportJsonl('orgA').includes(value));
    const forms: Array<[string, any]> = [['get_customer', { id: 1, x: value }], ['no_such_tool', { q: 'see ' + value }], ['bulk_update', { ids: [value.toLowerCase()] }], ['bulk_update', { ids: [Buffer.from('n:' + value).toString('base64')] }], ['bulk_update', { ids: [value.slice(0, 20), value.slice(20)] }], ['bulk_update', { ids: [{ [value]: 1 }] }]];
    for (const [t, args] of forms) { const s = w.session(); const r = await w.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: t, args, requestId: rid() }); assert.equal(r.status, 'DENIED'); assert.deepEqual(codes(r), ['CANARY_TRIGGERED'], t); assert.ok(r.findings[0].detail.includes(fingerprint)); assert.ok(!JSON.stringify(r).includes(value)); assert.equal(w.fw.registry.agents.get(w.agentId)!.status, 'suspended'); w.fw.reinstateAgent(w.A.admin, 'orgA', w.agentId); }
    const near = value.slice(0, -1) + (value.endsWith('0') ? '1' : '0'), fake = value.slice(0, 20) + 'F'.repeat(16) + value.slice(36); assert.equal(findCanaries(SECRET, 'orgA', near)[0].foreign, true); assert.deepEqual(findCanaries(SECRET, 'orgA', { a: fake, b: 'AIFC' + '0'.repeat(40) }), [], 'invented values raise no alarm');
    assert.equal(findCanaries(SECRET, 'orgA', makeCanary(SECRET, 'orgB'))[0].foreign, true, 'data of another organization');
  });
  test(`[${kind}] limits per tool, per kind and per batch hold, count only authorized operations, and approval does not lift them`, async () => {
    const w: any = mk({ fw: { loopThreshold: 1000, breakerThreshold: 1000 } }); w.limits = { perMinuteByKind: { write: 3 } }; const spec = { name: 'touch', kind: 'write', adapter: 'crm', params: { ids: 'array' }, countField: 'ids' };
    const a = tool(w, spec, { maxPerMinute: 2, maxCount: 2 }); const go = (ids: any[], t = 'touch') => a.call(t, { ids }); const before = w.crm.calls.length;
    for (let i = 0; i < 4; i++) assert.deepEqual(codes(await go([1, 2, 3 + i])), ['BULK_LIMIT']);                     // refused: uses nothing up
    const rs = await Promise.all([1, 2, 3, 4, 5].map((i) => go([i]))); assert.equal(rs.filter((r) => r.status === 'EXECUTED').length, 2, 'five at once: two run'); assert.ok(rs.some((r) => codes(r).includes('TOOL_RATE_LIMITED')));
    assert.equal((await go([9], 'bulk_update')).status, 'EXECUTED'); assert.ok(codes(await go([10], 'bulk_update')).includes('KIND_RATE_LIMITED')); assert.equal(w.crm.calls.length, before + 3);
    w.limits = {}; const b = tool(w, { name: 'sweep', kind: 'write', adapter: 'crm', params: { q: 'string' } }, { maxCount: 5 }); assert.deepEqual(codes(await b.call('sweep', { q: 'all' })), ['BULK_LIMIT'], 'an unknown size is refused');
  });
}
