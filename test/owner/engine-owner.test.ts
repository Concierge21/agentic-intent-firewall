// Engine owner (criterion 13): one process decides, others hand it requests. What must hold: the socket adds no way around a check,
// a lost connection is never reported as "nothing happened", and nothing executes twice, also when the owner is killed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import net from 'node:net'; import os from 'node:os'; import path from 'node:path';
import { spawn } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ANYWHERE, SECRET, world } from '../helpers.ts';
import { mpWorld } from '../sqlite/mp.ts';
import { EngineClient as Plain } from '../../src/owner/client.ts';
import { serveEngine } from '../../src/owner/server.ts';
import { SocketAgent as EngineClient } from '../support/socket-agent.ts';
import { defaultRules } from '../../src/index.ts';

/** The test program is the agent here. Rooms and the default refusal: test/agent-room. */
const unisolated = (o: Parameters<typeof world>[0] = {}) => world({ ...o, fw: { agentIsolation: ANYWHERE, ...o.fw } });
const dir = (mode = 0o700) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-own-')); fs.chmodSync(d, mode); return d; };
const until = async (f: () => boolean, ms = 10_000) => { const end = Date.now() + ms; while (!f()) { if (Date.now() > end) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 20)); } };
async function served(o: Record<string, unknown> = {}, w = unisolated()) {
  const own = await serveEngine(w.fw, { socketPath: path.join(dir(), 'e.sock'), ...o }); const c = new EngineClient(own.socketPath); const s = w.session();
  return { w, own, c, s, r: (tool: string, args: any, x: any = {}) => ({ apiKey: w.apiKey, sessionId: s.id, tool, args, ...x }), stop: async () => { await c.close(); await own.close({ drainMs: 50 }); } };
}
/** Sends raw text; resolves with everything received until the peer closes or `ms` passes. */
const raw = (sock: string, text: string, ms = 400) => new Promise<{ got: string; closed: boolean }>((ok) => { const c = net.connect(sock); let got = '', closed = false; c.on('data', (d) => (got += d)); c.on('error', () => {}); c.on('close', () => { closed = true; }); c.write(text); setTimeout(() => { c.destroy(); ok({ got, closed }); }, ms); });

test('a client that was handed one open connection never opens another: when it ends, everything it asks is refused', async () => {
  const d = path.join(dir(), 's.sock'); let n = 0; const srv = net.createServer((c) => { n++; c.once('data', () => c.destroy()); c.on('error', () => {}); }); await new Promise<void>((r) => srv.listen(d, r)); const s = net.connect(d); await new Promise((r) => s.once('connect', r));
  const c = new Plain(d, { socket: s, timeoutMs: 1000 }); await assert.rejects(c.agentOutboundPermit('x', 's'), { code: 'ENGINE_CONNECTION_LOST' }); for (let i = 0; i < 2; i++) await assert.rejects(c.agentOutboundPermit('x', 's'), { code: 'ENGINE_UNAVAILABLE' }); assert.equal(n, 1); await c.close(); srv.close();
});
test('owner: allowed, held and blocked requests give the same decisions as a direct call', async () => {
  const e = await served(); try {
    const read = await e.c.submit(e.r('get_customer', { id: 1 })); assert.equal(read.status, 'EXECUTED'); assert.equal((read.result as any).id, 1);
    assert.equal((await e.c.submit(e.r('issue_refund', { customer_id: 7, amount: 5 }, { idempotencyKey: 'a' }))).status, 'EXECUTED'); assert.equal(e.w.pay.calls.length, 1);
    const held = await e.c.submit(e.r('issue_refund', { customer_id: 7, amount: 500 }, { idempotencyKey: 'b' })); assert.equal(held.status, 'PENDING_APPROVAL');
    assert.equal((await e.c.submit(e.r('issue_refund', { customer_id: 7, amount: 5000 }, { idempotencyKey: 'c' }))).status, 'DENIED');
    assert.equal((await e.c.submit({ ...e.r('get_customer', { id: 1 }), apiKey: 'wrong' })).findings[0].code, 'UNAUTHENTICATED'); assert.equal(e.w.pay.calls.length, 1);
    assert.ok((await e.c.agentToolCatalog(e.w.apiKey, e.s.id)).some((t) => t.name === 'issue_refund')); await assert.rejects(async () => e.c.agentToolCatalog('wrong', e.s.id), (x: any) => typeof x.code === 'string');
  } finally { await e.stop(); }
});
test('owner: no other operation, no extra field and no malformed frame gets through', async () => {
  const e = await served(); try {
    const ask = (m: string, p: unknown) => raw(e.own.socketPath, JSON.stringify({ i: 1, m, p }) + '\n').then((x) => JSON.parse(x.got));
    for (const m of ['authorize', 'execute', 'setKillSwitch', 'constructor', '__proto__']) for (const p of [{}, e.r('get_customer', { id: 1 })]) assert.equal((await ask(m, p)).e?.code, 'INVALID', m);
    for (const f of ['onBehalfOf', 'delegation', 'trusted', '__proto__']) { const line = `{"i":1,"m":"submit","p":${JSON.stringify(e.r('get_customer', { id: 1 })).slice(0, -1)},"${f}":"x"}}\n`; assert.equal(JSON.parse((await raw(e.own.socketPath, line)).got).e.code, 'INVALID', f); }
    assert.equal((await ask('submit', { ...e.r('get_customer', []) })).e.code, 'INVALID'); assert.equal((await ask('submit', null)).e.code, 'INVALID');
    assert.deepEqual(await raw(e.own.socketPath, 'not json\n'), { got: '', closed: true }); assert.deepEqual(await raw(e.own.socketPath, '{"i":"1","m":"submit"}\n'), { got: '', closed: true });
    assert.equal((await raw(e.own.socketPath, 'x'.repeat(300 * 1024))).closed, true, 'an endless line is cut off, not buffered');
    assert.equal(e.w.crm.calls.length, 0); assert.equal((await e.c.submit(e.r('get_customer', { id: 2 }))).status, 'EXECUTED', 'other connections are unaffected');
  } finally { await e.stop(); }
});
test('owner: refuses a directory others can enter, and a second owner; a dead owner\'s socket file is replaced', async () => {
  const w = unisolated(); await assert.rejects(serveEngine(w.fw, { socketPath: path.join(dir(0o755), 'e.sock') }), /ENGINE_SOCKET_INSECURE/);
  const p = path.join(dir(), 'e.sock'); fs.writeFileSync(p, 'left behind'); const a = await serveEngine(w.fw, { socketPath: p }); assert.equal(fs.statSync(p).mode & 0o777, 0o600);
  await assert.rejects(serveEngine(w.fw, { socketPath: p }), /ENGINE_ALREADY_OWNED/); const c = new EngineClient(p); assert.equal((await c.submit({ apiKey: 'x', sessionId: 'x', tool: 'x', args: {} })).status, 'DENIED', 'the refused second owner did not disturb the first'); await c.close();
  await a.close(); const b = await serveEngine(w.fw, { socketPath: p }); await b.close();
});
test('owner: over the limit nothing is started and the caller is told so; an internal error leaks nothing', async () => {
  let open!: () => void; const gate = new Promise<void>((r) => (open = r)); let started = 0;
  const own = await serveEngine({ submit: async (q) => { started++; if (q.tool === 'boom') throw new Error('secret path /etc/aif'); await gate; return { status: 'EXECUTED' } as any; }, agentToolCatalog: () => [], agentCalledFrom: () => '' }, { socketPath: path.join(dir(), 'e.sock'), maxInflight: 2 });
  const c = new EngineClient(own.socketPath); const q = (tool: string) => c.submit({ apiKey: 'k', sessionId: 's', tool, args: {} });
  const boom = await q('boom'); assert.equal(boom.status, 'FAILED_CLOSED'); assert.ok(!JSON.stringify(boom).includes('/etc/aif'));
  const a = q('t'), b = q('t'); await until(() => started === 3); const x = await q('t'); assert.equal(x.findings[0].code, 'ENGINE_BUSY'); assert.equal(x.executionState, undefined); assert.equal(started, 3);
  open(); assert.equal((await a).status, 'EXECUTED'); assert.equal((await b).status, 'EXECUTED'); await c.close(); await own.close();
});
test('client: an unreachable engine fails closed as "nothing executed"; a timeout after sending is UNKNOWN', async () => {
  const c = new EngineClient(path.join(dir(), 'none.sock')); const r = await c.submit({ apiKey: 'k', sessionId: 's', tool: 't', args: {} }); assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(r.executionState, undefined); assert.match(r.explanation, /nothing was executed/);
  const own = await serveEngine({ submit: () => new Promise(() => {}), agentToolCatalog: () => [], agentCalledFrom: () => '' }, { socketPath: path.join(dir(), 'e.sock') }); const slow = new EngineClient(own.socketPath, { timeoutMs: 80 });
  const u = await slow.submit({ apiKey: 'k', sessionId: 's', tool: 't', args: {} }); assert.equal(u.status, 'FAILED_CLOSED'); assert.equal(u.executionState, 'UNKNOWN'); assert.match(u.explanation, /may or may not have happened/); await slow.close(); await own.close({ drainMs: 20 });
});
test('owner: many clients, one idempotency key and one daily limit: one payment, and the limit holds', async () => {
  const w = unisolated({ limits: { dailySpend: 50, perMinute: 1000 }, fw: { loopThreshold: 1000, breakerThreshold: 1000, autoSuspendSeverities: [] } }); const e = await served({}, w); const cs = Array.from({ length: 6 }, () => new EngineClient(e.own.socketPath)); try {
    await Promise.all(cs.map((c) => c.submit(e.r('issue_refund', { customer_id: 7, amount: 10 }, { idempotencyKey: 'same' })))); assert.equal(w.pay.calls.length, 1);
    await Promise.all(cs.flatMap((c, i) => [0, 1].map((j) => c.submit(e.r('issue_refund', { customer_id: 100 + i * 2 + j, amount: 10 }, { idempotencyKey: `k${i}-${j}` }))))); assert.equal(w.pay.calls.length, 5, '50 in total');
  } finally { await Promise.all(cs.map((c) => c.close())); await e.stop(); }
});
test('owner killed (SIGKILL) while a payment is in flight: the client hears UNKNOWN, and after a restart the same request never pays again', async () => {
  const w = mpWorld(); const s = w.session(); const d = dir(); const socket = path.join(d, 'e.sock'), ledger = path.join(d, 'ledger'); fs.writeFileSync(ledger, '');
  w.backend.close(); const paid = () => fs.readFileSync(ledger, 'utf8').split('\n').filter(Boolean).length;
  const boot = async () => { const p = spawn(process.execPath, ['--no-warnings', path.resolve(import.meta.dirname, '../workers/owner-worker.ts'), JSON.stringify({ path: w.path, key: SECRET, socket, ledger })], { stdio: ['ignore', 'pipe', 'inherit'] }); let out = ''; p.stdout.on('data', (x) => (out += x)); await until(() => out.includes('READY')); return p; };
  const appr = { customer_id: 7, amount: 950 }; const c = new EngineClient(socket); let p = await boot();
  try {
    const q = { apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: appr, requestId: 'rq-owner-kill', idempotencyKey: 'kill' };
    const held = await c.submit(q); assert.equal(held.status, 'PENDING_APPROVAL'); p.kill('SIGKILL'); await new Promise((r) => p.on('exit', r));
    const { Firewall } = await import('../support/agent-client.ts'); const { openSqliteBackend } = await import('../../src/sqlite/index.ts'); const adm = new Firewall({ signingKey: SECRET, backend: openSqliteBackend({ path: w.path, key: SECRET }) }); adm.decideApproval(w.A.approver, 'orgA', held.approvalId!, 'APPROVED', 'ok'); adm.close();
    p = await boot(); const flying = c.submit({ ...q, approvalId: held.approvalId }); await until(() => paid() === 1); p.kill('SIGKILL');
    const r = await flying; assert.equal(r.status, 'FAILED_CLOSED'); assert.equal(r.executionState, 'UNKNOWN');
    p = await boot(); for (const x of [{ ...q, approvalId: held.approvalId }, q]) { const again = await c.submit(x); assert.notEqual(again.status, 'EXECUTED'); } assert.equal(paid(), 1, 'paid once, never again');
    assert.equal((await c.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 1 } })).status, 'EXECUTED', 'the restarted engine works');
  } finally { p.kill('SIGKILL'); await c.close(); }
});
test('MCP gateway through the owner: works with no signing key and no database in its environment', async () => {
  const w = unisolated(); w.fw.publishPolicy(w.A.admin, 'orgA', defaultRules(), 'again'); const e = await served({}, w); const env = { PATH: process.env.PATH ?? '', AIF_ENGINE_SOCKET: e.own.socketPath, AIF_AGENT_TICKET: w.fw.issueAgentTicket('ownerA', 'orgA', e.s.id).ticket };
  const cl = new Client({ name: 't', version: '1' }); try {
    await cl.connect(new StdioClientTransport({ command: process.execPath, args: ['--no-warnings', path.resolve(import.meta.dirname, '../../src/mcp/server-main.ts')], env }));
    assert.ok((await cl.listTools()).tools.length > 3); const r: any = await cl.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5 } }); assert.ok(!r.isError, JSON.stringify(r)); assert.equal(w.pay.calls.length, 1);
    await cl.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5 } }); assert.equal(w.pay.calls.length, 1, 'an identical retry returns the stored outcome');
    const no: any = await cl.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5000 } }); assert.ok(no.isError);
  } finally { await cl.close(); await e.stop(); }
});

test('owner: a client that sends but never reads cannot fill the memory of the process that holds the keys, and is dropped', async () => {
  const big = 'x'.repeat(200_000); let started = 0;
  const own = await serveEngine({ submit: async () => { started++; return { status: 'EXECUTED', result: big } as any; }, agentToolCatalog: () => [], agentCalledFrom: () => '' }, { socketPath: path.join(dir(), 'e.sock'), stallMs: 600 });
  const bad = net.connect(own.socketPath); bad.on('error', () => {}); bad.pause(); const line = JSON.stringify({ i: 1, m: 'submit', p: { apiKey: 'k', sessionId: 's', tool: 't', args: {} } }) + '\n';
  for (let i = 0; i < 40; i++) { bad.write(line.repeat(50)); await new Promise((r) => setTimeout(r, 5)); }
  assert.ok(started > 0 && started <= 200, `${started} of 2000 requests were taken on`);
  const good = new EngineClient(own.socketPath); assert.equal((await good.submit({ apiKey: 'k', sessionId: 's', tool: 't', args: {} })).status, 'EXECUTED', 'others are served meanwhile');
  await until(() => own.stats().connections === 1); await good.close(); bad.destroy(); await own.close();
});
