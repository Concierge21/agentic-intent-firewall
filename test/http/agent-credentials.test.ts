/**
 * Finding C6, second step: short-lived agent credentials are the only way in. A one-time ticket buys a credential of a few minutes for ONE session;
 * every request is signed with a key that never leaves the agent's launcher. It ends by itself, and at once when the agent is suspended, rotated or
 * revoked. The long-lived key does nothing. (Takes over every case of the earlier lease tests.)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { Firewall } from '../../src/index.ts';
import { CredentialHolder, CredentialedEngine, HeldKey } from '../../src/agent-proof.ts';
import { HttpAgent } from '../../src/http/agent.ts';
import { sha256 } from '../../src/crypto.ts';
import { EngineClient } from '../../src/owner/client.ts';
import { serveEngine } from '../../src/owner/server.ts';
import { SECRET } from '../helpers.ts';
import type { Held } from '../support/agent-client.ts';
import { PW, apiWorld, codesOf, enrollOverHttp, plain, signed } from './harness.ts';
import type { AW } from './harness.ts';

const MIN = 60_000, NOLEGACY = { legacyAgentKeys: undefined };
let n = 0;
const ticket = (w: AW, sessionId: string) => w.fw.issueAgentTicket('ownerA', 'orgA', sessionId).ticket;
const enroll = async (w: AW, sessionId: string): Promise<Held> => { const { r, h } = await enrollOverHttp(w.base, ticket(w, sessionId)); assert.equal(r.status, 201, r.text); h!.skew = 0; return h!; };
/** One signed request, on the clock of the test. */
const ask = (w: AW, h: Held, method: string, p: string, body?: unknown, x: { skew?: number; sign?: [string, string, string]; token?: string } = {}) => {
  const text = body === undefined ? '' : JSON.stringify(body); const [m, q, t] = x.sign ?? [method, p, text];
  return plain(w.base, method, p, { token: x.token ?? signed(h, m, q, t, w.clock.t - Date.now() + (x.skew ?? 0)), body });
};
const read = (w: AW, h: Held, sessionId: string) => ask(w, h, 'POST', '/v1/agent/submit', { sessionId, tool: 'get_customer', args: { id: ++n } });
const ticketLike = () => `aife.tkt_${'0'.repeat(24)}.${'A'.repeat(43)}`;
const errorOf = (r: any) => r.json?.error?.code ?? codesOf(r)[0];

for (const backend of ['memory', 'sqlite'] as const) {
  test(`[${backend}] credential: works for its own session only, stops by itself, fits in an Authorization header, and no secret is in the audit or the log`, async () => {
    const w = await apiWorld({ backend, fw: NOLEGACY });
    try {
      const s1 = w.session().id, s2 = w.session().id; const t = ticket(w, s1); const { h } = await enrollOverHttp(w.base, t); const H = h!; H.skew = 0; assert.equal(H.c.expiresAt, w.clock.t + 5 * MIN);
      const one = signed(H, 'POST', '/v1/agent/submit', 'x'); assert.ok(one.length <= 512, String(one.length));
      assert.equal((await read(w, H, s1)).json.data.status, 'EXECUTED');
      const x = await read(w, H, s2); assert.equal(x.status, 403); assert.deepEqual(codesOf(x), ['CREDENTIAL_SESSION_MISMATCH']);
      const y = await ask(w, H, 'POST', '/v1/agent/authorize', { sessionId: s2, tool: 'get_customer', args: { id: 1 } }); assert.equal(y.status, 403); assert.deepEqual(codesOf(y), ['CREDENTIAL_SESSION_MISMATCH']);
      assert.equal((await ask(w, H, 'POST', `/v1/agent/sessions/${s1}/content`, { source: 'a', text: 'b' })).status, 200);
      assert.equal((await ask(w, H, 'POST', `/v1/agent/sessions/${s2}/content`, { source: 'a', text: 'b' })).status, 404);
      w.clock.t = H.c.expiresAt - 1; assert.equal((await read(w, H, s1)).status, 200);
      w.clock.t = H.c.expiresAt; const late = await read(w, H, s1); assert.equal(late.status, 403); assert.deepEqual(codesOf(late), ['CREDENTIAL_EXPIRED']);
      const iss = w.fw.audit.query('orgA', { type: 'agent.credential.issued' }); assert.equal(iss.length, 1); assert.equal(iss[0].data.credentialId, H.c.credentialId); assert.equal(iss[0].data.workspace, 'exception:same-account');
      const seen = w.fw.audit.exportJsonl('orgA') + JSON.stringify(w.logs); assert.ok(!seen.includes(t) && !seen.includes(t.split('.')[2]) && !seen.includes(one.slice(5, 60)));
      if (backend === 'sqlite') { const raw = JSON.stringify([w.backend!.db.all('SELECT * FROM agent_tickets'), w.backend!.db.all('SELECT * FROM agent_credentials')]); assert.ok(!raw.includes(t.split('.')[2]), 'the database holds a hash of the ticket'); }
    } finally { await w.close(); }
  });

  test(`[${backend}] credential: another session's execution token, execution, approval, request and tool list are out of reach`, async () => {
    const w = await apiWorld({ backend });
    try {
      const s1 = w.session().id, s2 = w.session().id; const L = await enroll(w, s1); let own = await enroll(w, s2);
      const a = await ask(w, own, 'POST', '/v1/agent/authorize', { sessionId: s2, tool: 'get_customer', args: { id: 5 } });
      const x = await ask(w, L, 'POST', '/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 5 } }); assert.equal(x.status, 403); assert.deepEqual(codesOf(x), ['CREDENTIAL_SESSION_MISMATCH']);
      assert.equal((await ask(w, own, 'POST', '/v1/agent/execute', { executionToken: a.json.data.executionToken, args: { id: 5 } })).status, 200, 'the right credential can still use it');
      const p = await ask(w, own, 'POST', '/v1/agent/submit', { sessionId: s2, tool: 'issue_refund', args: { customer_id: 7, amount: 700 }, idempotencyKey: 'other' }); const e = await ask(w, own, 'POST', '/v1/agent/submit', { sessionId: s2, tool: 'issue_refund', args: { customer_id: 7, amount: 20 }, idempotencyKey: 'paid', requestId: 'credential-request-1' }); assert.equal(e.json.data.status, 'EXECUTED', e.text);
      const ex = w.fw.executions.list('orgA').find((r: any) => r.idemKey === 'paid')!.id;
      for (const at of [`/v1/agent/approvals/${p.json.data.approvalId}`, `/v1/agent/executions/${ex}`, '/v1/agent/executions?idempotencyKey=paid', '/v1/agent/requests/credential-request-1']) {
        assert.equal((await ask(w, L, 'GET', at)).status, 404, at); assert.equal((await ask(w, own, 'GET', at)).status, 200, at); }
      own = await enroll(w, s2); const late = await ask(w, own, 'POST', '/v1/agent/authorize', { sessionId: s2, tool: 'get_customer', args: { id: 6 } }); const third = await enroll(w, s2);
      assert.deepEqual(codesOf(await ask(w, third, 'POST', '/v1/agent/execute', { executionToken: late.json.data.executionToken, args: { id: 6 } })), ['CREDENTIAL_SESSION_MISMATCH'], 'what an earlier holder authorized does not pass to the next one');
    } finally { await w.close(); }
  });

  test(`[${backend}] credential: suspend, rotate and revoke end it at once; a reinstated agent needs a new ticket`, async () => {
    const w = await apiWorld({ backend, fw: NOLEGACY });
    try {
      const s = w.session().id; let L = await enroll(w, s); const unused = ticket(w, s);
      w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); assert.deepEqual(codesOf(await read(w, L, s)), ['AGENT_SUSPENDED']);
      assert.throws(() => ticket(w, s), /suspended/, 'a suspended agent gets no ticket'); assert.equal((await enrollOverHttp(w.base, unused)).r.status, 401, 'and one from before is worthless');
      w.fw.reinstateAgent('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401, 'the old credential stays dead'); assert.equal((await enrollOverHttp(w.base, unused)).r.status, 401, 'the old ticket too');
      L = await enroll(w, s); w.fw.rotateAgentKey('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401);
      L = await enroll(w, s); const other = ticket(w, w.session().id); w.fw.setKillSwitch('adminA', 'orgA', true); assert.throws(() => ticket(w, s), /kill switch/); assert.equal((await enrollOverHttp(w.base, other)).r.status, 401);
      assert.deepEqual(codesOf(await read(w, L, s)), ['ORG_SUSPENDED']); w.fw.setKillSwitch('adminA', 'orgA', false); assert.deepEqual(codesOf(await read(w, L, s)), ['CREDENTIAL_REVOKED'], 'lifting the kill switch brings nothing back');
      L = await enroll(w, s); w.fw.revokeAgent('adminA', 'orgA', w.agentId); assert.equal((await read(w, L, s)).status, 401);
    } finally { await w.close(); }
  });

  test(`[${backend}] credential: forged, altered, copied and confused proofs are refused; each counts once and for one request`, async () => {
    const w = await apiWorld({ backend, fw: NOLEGACY });
    try {
      const s = w.session().id; const L = await enroll(w, s), body = { sessionId: s, tool: 'get_customer', args: { id: 9 } }, text = JSON.stringify(body), P = '/v1/agent/submit'; const good = () => signed(L, 'POST', P, text, w.clock.t - Date.now()); const [p, b, mac] = good().split('.'); const inner = JSON.parse(Buffer.from(b, 'base64url').toString());
      const re = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url'); const exec = (await ask(w, L, 'POST', '/v1/agent/authorize', { sessionId: s, tool: 'get_customer', args: { id: 9 } })).json.data.executionToken; const before = w.crm.calls.length;
      for (const bad of [`${p}.${re({ ...inner, t: inner.t + 1 })}.${mac}`, `${p}.${re({ ...inner, c: 'crd_' + '0'.repeat(24) })}.${mac}`, `${p}.${b}.${'A'.repeat(mac.length)}`, `${p}.${b}`, 'aifc.', 'aifc.' + exec, good().replace('aifc.', 'aifk.'), good().replace('aifc.', 'aife.'), new HeldKey().proof(L.c.credentialId, `POST ${P}`, sha256(text), w.clock.t)]) assert.equal((await ask(w, L, 'POST', P, body, { token: bad })).status, 401, bad.slice(0, 12));
      const code = async (x: Parameters<typeof ask>[5]) => errorOf(await ask(w, L, 'POST', P, body, x));
      assert.equal(await code({ sign: ['POST', P, text.replace('9', '8')] }), 'PROOF_MISMATCH', 'another content'); assert.equal(await code({ sign: ['POST', '/v1/agent/authorize', text] }), 'PROOF_MISMATCH', 'another route'); assert.equal(await code({ sign: ['GET', P, text] }), 'PROOF_MISMATCH', 'another method');
      assert.equal(await code({ skew: -31_000 }), 'PROOF_STALE'); assert.equal(await code({ skew: 31_000 }), 'PROOF_STALE'); assert.equal(w.crm.calls.length, before);
      const once = good(); assert.equal((await ask(w, L, 'POST', P, body, { token: once })).status, 200); for (const [at, x] of [[P, body], [P, { ...body, args: { id: 10 } }], ['/v1/agent/authorize', body]] as const) assert.equal((await ask(w, L, 'POST', at, x, { token: once })).status, 403, 'a copied request'); assert.equal(w.crm.calls.length, before + 1);
      const q = `/v1/agent/executions?idempotencyKey=x`; assert.equal(errorOf(await ask(w, L, 'GET', q + 'y', undefined, { sign: ['GET', q, ''] })), 'PROOF_MISMATCH', 'the question in the address counts too');
      const asExec = await ask(w, L, 'POST', '/v1/agent/execute', { executionToken: good().slice(5), args: { id: 9 } }); assert.deepEqual(codesOf(asExec), ['TOKEN_INVALID'], 'a proof is not an execution token');
      const inc = w.fw.audit.query('orgA', { type: 'incident.raised' }).map((e: any) => e.data.category); assert.ok(inc.includes('Stolen credential'));
      w.clock.t += 4 * MIN; const near = await enroll(w, s); w.clock.t += 55 * MIN; assert.ok(near.c.expiresAt < w.clock.t); const s60 = w.fw.registry.sessions.get(s)!.expiresAt; w.clock.t = s60 - MIN; assert.equal((await enroll(w, s)).c.expiresAt, s60, 'never outlives the session');
      const last = ticket(w, s); w.clock.t = s60; assert.equal((await enrollOverHttp(w.base, last)).r.status, 401, 'expired session'); assert.throws(() => ticket(w, s), /expired/);
    } finally { await w.close(); }
  });

  test(`[${backend}] a stolen long-lived key can call nothing at all: every route, the tool list and enrollment refuse it, and the owner hears of it once`, async () => {
    const w = await apiWorld({ backend, fw: NOLEGACY });
    try {
      const s = w.session().id; const go = (method: string, p: string, body?: unknown) => plain(w.base, method, p, { token: w.apiKey, body });
      for (const p of ['submit', 'authorize']) { const r = await go('POST', '/v1/agent/' + p, { sessionId: s, tool: 'get_customer', args: { id: 1 } }); assert.equal(r.status, 403); assert.deepEqual(codesOf(r), ['LEGACY_KEY_REFUSED']); }
      assert.deepEqual(codesOf(await go('POST', '/v1/agent/execute', { executionToken: 'x', args: {} })), ['LEGACY_KEY_REFUSED']);
      for (const p of ['/v1/agent/executions?idempotencyKey=x', '/v1/agent/requests/some-request-1', '/v1/agent/approvals/apr_0000000000000000', '/v1/agent/executions/jti_' + '0'.repeat(24)]) { const r = await go('GET', p); assert.equal(r.status, 403, p); assert.equal(errorOf(r), 'LEGACY_KEY_REFUSED', p); }
      assert.equal(errorOf(await go('POST', `/v1/agent/sessions/${s}/content`, { source: 'a', text: 'b' })), 'LEGACY_KEY_REFUSED');
      const e = await enrollOverHttp(w.base, w.apiKey, s); assert.equal(e.r.status, 403); assert.equal(errorOf(e.r), 'LEGACY_KEY_REFUSED');
      assert.equal(w.crm.calls.length, 0); assert.ok(w.fw.audit.query('orgA', { type: 'agent.credential.refused' }).length >= 9); assert.equal(w.fw.audit.query('orgA', { type: 'incident.raised' }).filter((x: any) => x.data.category === 'Long-lived key used').length, 1);
      assert.equal((w.fw.serviceStatus('auditorA', 'orgA') as any).agentCredentials.oldKeys, 'refused');
    } finally { await w.close(); }
  });

  test(`[${backend}] the administrator's side: tickets need a confirmed person, one credential or everything of an agent can be ended, and it shows`, async () => {
    const w = await apiWorld({ backend, fw: NOLEGACY });
    try {
      const t = await w.login('adminA'); await w.login('auditorA'); const s = w.session().id, s2 = w.session().id, at = `/v1/sessions/${s}/ticket`;
      const bare = await w.req('POST', at, { token: t, body: {}, unconfirmed: true }); assert.equal(bare.json.error.code, 'STEP_UP_REQUIRED', 'a stolen administrator session cannot become an agent'); assert.equal((await w.as('auditorA').post(at)).status, 403);
      const first = await w.as('adminA').post(at); assert.equal(first.status, 201); const second = await w.as('adminA').post(at); assert.equal((await enrollOverHttp(w.base, first.json.data.ticket)).r.status, 401, 'the newest one counts'); const { h } = await enrollOverHttp(w.base, second.json.data.ticket); h!.skew = 0; const L2 = await enroll(w, s2);
      const list = async () => (await w.as('adminA').get('/v1/credentials')).json.data.credentials; const l = await list(); assert.equal(l.length, 2); assert.deepEqual(Object.keys(l[0]).sort(), ['agentId', 'credentialId', 'expiresAt', 'issuedAt', 'openedBy', 'renewals', 'sessionId', 'tools', 'workspace']);
      const r = await w.as('adminA').post(`/v1/credentials/${h!.c.credentialId}/revoke`, { reason: 'laptop lost' }); assert.equal(r.json.data.revoked, 1); assert.deepEqual(codesOf(await read(w, h!, s)), ['CREDENTIAL_REVOKED']); assert.equal((await read(w, L2, s2)).status, 200, 'the other session goes on');
      const c = await w.as('adminA').post(`/v1/agents/${w.agentId}/compromised`, { reason: 'key on a forum' }); assert.equal(c.json.data.credentialsRevoked, 1); assert.equal(c.json.data.sessionsEnded, 2, 'also the session without a live credential'); assert.deepEqual(codesOf(await read(w, L2, s2)), ['AGENT_SUSPENDED']); assert.equal((await list()).length, 0);
      assert.equal((await w.as('adminA').post(`/v1/agents/${w.agentId}/reinstate`)).status, 200); assert.equal((await read(w, L2, s2)).status, 403); assert.throws(() => ticket(w, s2), /expired/, 'its sessions ended as well'); assert.equal(w.fw.registry.authenticate(w.apiKey), null, 'and the old key was replaced');
      assert.equal((await w.as('adminA').post('/v1/credentials/crd_' + '0'.repeat(24) + '/revoke', { reason: 'x' })).status, 404); void PW;
    } finally { await w.close(); }
  });
}

test('the lifetime and the migration period are bounded by configuration checks', () => {
  for (const agentCredentialTtlMs of [0, 999, 900_001, 1.5, NaN, Infinity]) assert.throws(() => new Firewall({ signingKey: SECRET, agentCredentialTtlMs }), /agentCredentialTtlMs/);
  for (const until of [Date.now() + 31 * 86_400_000, NaN, Infinity]) assert.throws(() => new Firewall({ signingKey: SECRET, legacyAgentKeys: { until } }), /30 days/);
});

test('the HTTP client for an agent\'s launcher: enrolls, signs each request, renews under a changed policy, and refuses an unencrypted way to another computer', async () => {
  const w = await apiWorld({ fw: { ...NOLEGACY, now: Date.now } }); const s = w.session().id; const a = new HttpAgent(w.base, ticket(w, s)); try {
    assert.equal(await a.sessionId(), s); const ask1 = (id: number) => a.call('POST', '/v1/agent/submit', { sessionId: s, tool: 'get_customer', args: { id } }); assert.equal((await ask1(1)).body.data.status, 'EXECUTED'); assert.equal((await a.call('GET', '/v1/agent/executions?idempotencyKey=none')).status, 404);
    w.fw.publishPolicy('adminA', 'orgA', w.fw.policies.current('orgA').rules, 'again'); assert.equal((await ask1(2)).body.data.status, 'EXECUTED'); w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); assert.equal((await ask1(3)).body.data.status, 'DENIED');
    await assert.rejects(new HttpAgent(w.base, ticketLike()).sessionId(), (e: any) => e.code === 'UNAUTHENTICATED'); assert.throws(() => new HttpAgent('http://aif.example', 'x'), /https/);
  } finally { a.close(); await w.close(); }
});

test('an MCP gateway over the engine socket: enrolls once, renews in time with a new key, and stops when the agent is suspended', async () => {
  const w = await apiWorld({ fw: { ...NOLEGACY, agentCredentialTtlMs: 60_000 } }); const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-ls-')); fs.chmodSync(d, 0o700); const own = await serveEngine(w.fw, { socketPath: path.join(d, 'e.sock') }); const c = new EngineClient(own.socketPath);
  try {
    const s = w.session().id; const q = (id: number) => ({ apiKey: w.apiKey, sessionId: s, tool: 'get_customer', args: { id } }); const issued = () => w.fw.audit.query('orgA', { type: 'agent.credential.issued' }).length;
    assert.equal((await c.submit(q(1))).findings[0].code, 'LEGACY_KEY_REFUSED', 'the bare key alone is refused');
    const lost: string[] = []; const holder = new CredentialHolder(c, { ticket: ticket(w, s), now: () => w.clock.t, onLost: (x) => lost.push(x) }), e = new CredentialedEngine(c, holder); const rs = await Promise.all([2, 3, 4].map((i) => e.submit(q(i)))); assert.ok(rs.every((r) => r.status === 'EXECUTED'), JSON.stringify(rs)); assert.equal(issued(), 1, 'one credential for calls at the same time'); assert.ok((await e.agentToolCatalog('', s)).length > 0);
    const k1 = (holder as any).key.publicKey; w.clock.t += 41_000; assert.equal((await e.submit(q(5))).status, 'EXECUTED'); assert.equal(issued(), 2, 'renewed before it ends'); assert.notEqual((holder as any).key.publicKey, k1);
    w.fw.publishPolicy('adminA', 'orgA', w.fw.policies.current('orgA').rules, 'the same again'); assert.equal((await e.submit(q(6))).status, 'EXECUTED', 'a new policy: renewed under it, and asked once more'); assert.equal(issued(), 3);
    w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); for (let i = 7; i < 10; i++) assert.equal((await e.submit(q(i))).status, 'DENIED'); w.fw.reinstateAgent('adminA', 'orgA', w.agentId); w.clock.t += 41_000; assert.equal((await e.submit(q(10))).status, 'DENIED', 'reinstated, but this holder does not come back by itself'); assert.equal(lost.length, 1);
    const fresh = new CredentialedEngine(c, new CredentialHolder(c, { ticket: ticket(w, s), now: () => w.clock.t })); assert.equal((await fresh.submit(q(11))).status, 'EXECUTED', 'a new ticket does');
  } finally { await c.close(); await own.close(); await w.close(); }
});
