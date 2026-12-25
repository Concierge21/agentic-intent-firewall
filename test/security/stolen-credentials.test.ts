/**
 * What somebody can do who has stolen something: a ticket, a copied request, the old key, the database, or the credential's private key itself.
 * Real tickets and signatures, no test client. Every attack has a control beside it: the same step by the rightful agent works.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { Firewall as Real } from '../../src/index.ts';
import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts';
import type { IssuedCredential } from '../../src/agent-proof.ts';
import { sha256 } from '../../src/crypto.ts';
import { openSqliteBackend, postRestoreLockdown } from '../../src/sqlite/index.ts';
import { ANYWHERE, SECRET, world } from '../helpers.ts';
import { mpWorld, tmpDb } from '../sqlite/mp.ts';

const MIN = 60_000, HOME = 'exception:test-program', AWAY = 'exception:same-account'; type W = ReturnType<typeof world>;
interface Holder { key: HeldKey; c: IssuedCredential }
const make = (kind: 'memory' | 'sqlite', x: Record<string, unknown> = {}, limits?: object) => world({ limits: limits as any, fw: { legacyAgentKeys: undefined, agentIsolation: ANYWHERE, ...(kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {}), ...x } });
const ticket = (w: W, s: string) => w.fw.issueAgentTicket('ownerA', 'orgA', s).ticket;
const enrollWith = (w: W, t: string, from = HOME, key = new HeldKey()): Holder => ({ key, c: w.fw.enrollAgent(t, { publicKey: key.publicKey, possession: key.possession(sha256(t)) }, from) });
const enroll = (w: W, s: string, from = HOME) => enrollWith(w, ticket(w, s), from);
let n = 0;
const reqOf = (s: string, tool = 'get_customer', args: Record<string, unknown> = { id: ++n }, x: object = {}) => ({ apiKey: '', sessionId: s, tool, args, requestId: `rq-stolen-${++n}`, ...x });
const signed = (w: W, h: Holder, q: ReturnType<typeof reqOf>, at = w.clock.t) => ({ ...q, apiKey: h.key.proof(h.c.credentialId, 'submit', PAYLOAD.submit(q), at) });
const go = async (w: W, h: Holder, s: string, x: { from?: string; tool?: string; args?: Record<string, unknown>; more?: object } = {}) => { const r = await w.fw.submit(signed(w, h, reqOf(s, x.tool, x.args, x.more)), x.from ?? HOME); return r.status === 'EXECUTED' ? 'EXECUTED' : r.findings[0]?.code ?? r.status; };
const renewal = (w: W, h: Holder, k = new HeldKey()) => { const p = { publicKey: k.publicKey, possession: k.possession(h.c.credentialId) }; return { k, p, proof: h.key.proof(h.c.credentialId, 'renew', PAYLOAD.of(p), w.clock.t) }; };
const renew = (w: W, h: Holder, from = HOME): Holder => { const r = renewal(w, h); return { key: r.k, c: w.fw.renewAgent(r.proof, r.p, from) }; };
const codeOf = (f: () => unknown): string => { try { f(); return 'WORKED'; } catch (e) { return String((e as any).code ?? e); } };
/** AIF has no operation for this yet; a direct change in the store stands for it. */
const grantsAre = (w: W, g: object) => { const b = w.fw.backend as any; if (b.db) b.db.run('UPDATE agents SET grants=? WHERE id=?', JSON.stringify(g), w.agentId); else b.registry.agents.get(w.agentId).grants = g; };
const incidents = (w: W) => (w.fw.audit.query('orgA', { type: 'incident.raised' }) as any[]).map((e) => e.data.category);

for (const kind of ['memory', 'sqlite'] as const) {
  test(`[${kind}] 1 stolen credential: what AIF stores, logs and receives does not let anybody act; the holder's private key does, but only from its own workspace and not for long`, async () => {
    const w = make(kind); const s = w.session().id, me = enroll(w, s); const q = signed(w, me, reqOf(s)); assert.equal((await w.fw.submit(q, HOME)).status, 'EXECUTED');
    // everything AIF knows about it: identifier, public key, a used request
    const row = w.fw.backend.credentials.get(me.c.credentialId)!; assert.ok(!('secret' in row)); const fake = new HeldKey(); assert.equal(await go(w, { key: fake, c: me.c }, s), 'UNAUTHENTICATED');
    assert.equal((await w.fw.submit({ ...reqOf(s), apiKey: row.publicKey }, HOME)).findings[0].code, 'UNAUTHENTICATED'); assert.equal((await w.fw.submit({ ...reqOf(s), apiKey: me.c.credentialId }, HOME)).findings[0].code, 'UNAUTHENTICATED');
    // a full copy of the private key, used where the agent is: it works until the agent's next renewal, then never again
    const copy = { ...me }; assert.equal(await go(w, copy, s), 'EXECUTED', 'honest limit: inside the same room a copied key is the agent, for minutes'); w.clock.t += 200_000; const next = renew(w, me); w.clock.t += 1;
    assert.equal(await go(w, copy, s), 'CREDENTIAL_SUPERSEDED'); assert.equal(await go(w, next, s), 'EXECUTED'); assert.equal(codeOf(() => renew(w, copy)), 'CREDENTIAL_RENEWED_TWICE', 'the thief cannot renew what was renewed'); assert.equal(await go(w, next, s), 'CREDENTIAL_REVOKED', 'one of the two is a thief: both end'); assert.ok(incidents(w).includes('Stolen credential'));
  });
  test(`[${kind}] 2 expired, 3 revoked: neither acts nor renews; a new ticket is the only way back`, async () => {
    const w = make(kind); const s = w.session().id; let me = enroll(w, s); w.clock.t = me.c.expiresAt - 1; assert.equal(await go(w, me, s), 'EXECUTED'); w.clock.t++; assert.equal(await go(w, me, s), 'CREDENTIAL_EXPIRED'); assert.equal(codeOf(() => renew(w, me)), 'CREDENTIAL_EXPIRED');
    me = enroll(w, s); const next = renew(w, me); w.fw.revokeAgentCredential('adminA', 'orgA', me.c.credentialId, 'test'); w.clock.t++; for (const h of [me, next]) { assert.equal(await go(w, h, s), 'CREDENTIAL_REVOKED', 'with everything renewed from it'); assert.equal(codeOf(() => renew(w, h)), 'CREDENTIAL_REVOKED'); }
    assert.equal(await go(w, enroll(w, s), s), 'EXECUTED');
  });
  test(`[${kind}] 4 another workspace, 14 a process outside the room: refused, and the credential ends, because its key has left its place`, async () => {
    const w = make(kind); const s = w.session().id; for (const from of [AWAY, 'room:fedcba9876543210', 'computer:203.0.113.9', 'in-process', '']) { const me = enroll(w, s); assert.equal(await go(w, me, s), 'EXECUTED'); assert.equal(await go(w, me, s, { from }), 'CREDENTIAL_WORKSPACE_MISMATCH', from); assert.equal(await go(w, me, s), 'CREDENTIAL_REVOKED', from); }
    const me = enroll(w, s); assert.equal(codeOf(() => renew(w, me, AWAY)), 'CREDENTIAL_WORKSPACE_MISMATCH'); assert.equal(codeOf(() => renew(w, me)), 'CREDENTIAL_REVOKED');
    // and where rooms are required, a process outside one is stopped before its credential is even looked at
    const strict = make(kind, { agentIsolation: undefined }), ss = strict.session().id; const h = enroll(strict, ss); assert.throws(() => strict.fw.agentCalledFrom(signed(strict, h, reqOf(ss)).apiKey, 'same-account'), (e: any) => e.code === 'AGENT_NOT_ISOLATED'); assert.throws(() => strict.fw.agentCalledFrom(ticket(strict, strict.session().id), 'same-account'), (e: any) => e.code === 'AGENT_NOT_ISOLATED', 'a stolen ticket too');
  });
  test(`[${kind}] revoked in the very moment of the renewal, two winners of one renewal, a key nobody holds: refused at the last step as well`, async () => {
    const w = make(kind); const s = w.session().id, me = enroll(w, s); const r = renewal(w, me); const p = { publicKey: r.p.publicKey, get possession() { w.fw.revokeAgentCredential('adminA', 'orgA', me.c.credentialId, 'just now'); return r.p.possession; } };
    assert.equal(codeOf(() => w.fw.renewAgent(r.proof, p, HOME, { op: 'renew', h: PAYLOAD.of(r.p) })), 'CREDENTIAL_REVOKED'); assert.equal(w.fw.listAgentCredentials('adminA', 'orgA').length, 0);
    const a = enroll(w, s), store = w.fw.backend.credentials; assert.equal(store.supersede(a.c.credentialId, 'crd_1', w.clock.t), true); assert.equal(store.supersede(a.c.credentialId, 'crd_2', w.clock.t), false); assert.equal(store.get(a.c.credentialId)!.nextId, 'crd_1');
    const t = ticket(w, s), k = new HeldKey(); assert.equal(codeOf(() => w.fw.enrollAgent(t, { publicKey: k.publicKey, possession: new HeldKey().possession(sha256(t)) }, HOME)), 'INVALID'); assert.equal(await go(w, enrollWith(w, t), s), 'EXECUTED', 'the ticket was not spent');
  });
  test(`[${kind}] 5 another session, 6 another agent: no name in a request and no mixing of parts gives a way across`, async () => {
    const w = make(kind); const s1 = w.session().id, s2 = w.session().id; const other = w.fw.registerAgent('adminA', 'orgA', { name: 'second', grants: { get_customer: {}, bulk_update: {} } }); const so = w.fw.openSession({ orgId: 'orgA', agentId: other.agentId, userId: 'ownerA', instruction: 'x' }).id;
    const me = enroll(w, s1), two = enroll(w, s2), them = enroll(w, so); assert.equal(await go(w, me, s2), 'CREDENTIAL_SESSION_MISMATCH'); assert.equal(await go(w, me, so), 'CREDENTIAL_SESSION_MISMATCH');
    const q = reqOf(s1); assert.equal((await w.fw.submit({ ...signed(w, me, q), sessionId: s2 }, HOME)).findings[0].code, 'PROOF_MISMATCH', 'the session is part of what is signed');
    assert.equal(await go(w, { key: me.key, c: them.c }, so), 'UNAUTHENTICATED'); assert.equal(await go(w, { key: them.key, c: me.c }, s1), 'UNAUTHENTICATED'); assert.equal((await w.fw.submit({ ...signed(w, them, reqOf(so)), agentId: w.agentId } as any, HOME)).status, 'EXECUTED', 'a claimed name changes nothing'); assert.equal((w.fw.audit.query('orgA', { type: 'execution' }).at(-1) as any).data.agentId, other.agentId);
    assert.equal(await go(w, them, so, { tool: 'issue_refund', args: { customer_id: 7, amount: 5 } }), 'NO_GRANT'); assert.equal(await go(w, me, s1), 'EXECUTED'); assert.equal(await go(w, two, s2), 'EXECUTED');
    const forB = w.fw.registerAgent('adminB', 'orgB', { name: 'b', grants: { get_customer: {} } }); const sB = w.fw.openSession({ orgId: 'orgB', agentId: forB.agentId, userId: 'adminB', instruction: 'x' }).id; assert.equal(codeOf(() => w.fw.issueAgentTicket('ownerA', 'orgA', sB)), 'NOT_FOUND'); assert.equal(codeOf(() => w.fw.issueAgentTicket('ownerA', 'orgB', sB)), 'FORBIDDEN'); assert.equal(codeOf(() => w.fw.revokeAgentCredential('adminB', 'orgB', me.c.credentialId, 'x')), 'NOT_FOUND', 'another organization cannot end it either'); assert.equal(await go(w, me, sB), 'CREDENTIAL_SESSION_MISMATCH');
  });
  test(`[${kind}] 7 a copied request: the same bytes count once; no byte of it can be changed`, async () => {
    const w = make(kind); const s = w.session().id, me = enroll(w, s); const q = signed(w, me, reqOf(s, 'issue_refund', { customer_id: 7, amount: 5 }, { idempotencyKey: 'a' })); assert.equal((await w.fw.submit(q, HOME)).status, 'EXECUTED');
    for (let i = 0; i < 3; i++) assert.equal((await w.fw.submit(q, HOME)).findings[0].code, 'PROOF_REPLAYED'); for (const x of [{ args: { customer_id: 7, amount: 900 } }, { args: { customer_id: 8, amount: 5 } }, { tool: 'delete_user' }, { idempotencyKey: 'b' }, { requestId: 'rq-another-one' }, { approvalId: 'apr_1' }]) assert.equal((await w.fw.submit({ ...q, ...x }, HOME)).findings[0].code, 'PROOF_MISMATCH', JSON.stringify(x));
    const late = signed(w, me, reqOf(s)); w.clock.t += 31_000; assert.equal((await w.fw.submit(late, HOME)).findings[0].code, 'PROOF_STALE', 'held back and sent later'); assert.equal(w.pay.calls.length, 1); assert.equal(await go(w, me, s, { tool: 'issue_refund', args: { customer_id: 9, amount: 5 }, more: { idempotencyKey: 'c' } }), 'EXECUTED');
    assert.equal(codeOf(() => w.fw.agentToolCatalog(signed(w, me, reqOf(s)).apiKey, s, HOME)), 'PROOF_MISMATCH', 'a request is not a question'); assert.equal(codeOf(() => w.fw.renewAgent(signed(w, me, reqOf(s)).apiKey, renewal(w, me).p, HOME)), 'PROOF_MISMATCH', 'nor a renewal');
  });
  test(`[${kind}] 8 two renewals, 9 theft during a renewal: a lost answer can be asked for again, a second holder cannot get in`, async () => {
    const w = make(kind); const s = w.session().id; let me = enroll(w, s); const r = renewal(w, me); const got = w.fw.renewAgent(r.proof, r.p, HOME); const again = renewal(w, me, r.k); assert.equal(w.fw.renewAgent(again.proof, again.p, HOME).credentialId, got.credentialId, 'the same new key: the same answer'); assert.equal(codeOf(() => w.fw.renewAgent(r.proof, r.p, HOME)), 'PROOF_REPLAYED');
    // the thief reads the renewal and its answer, and puts his own key in
    const mine: Holder = { key: r.k, c: got }; const thief = new HeldKey(); assert.equal(await go(w, { key: thief, c: got }, s), 'UNAUTHENTICATED', 'the answer holds no secret'); const r2 = renewal(w, mine); const swapped = { publicKey: thief.publicKey, possession: thief.possession(got.credentialId) }; assert.equal(codeOf(() => w.fw.renewAgent(r2.proof, swapped, HOME)), 'PROOF_MISMATCH');
    assert.equal(codeOf(() => { const x = { publicKey: thief.publicKey, possession: r2.p.possession }; return w.fw.renewAgent(mine.key.proof(got.credentialId, 'renew', PAYLOAD.of(x), w.clock.t), x, HOME); }), 'INVALID', 'a key nobody holds'); assert.equal(codeOf(() => { const x = { publicKey: r.k.publicKey, possession: r.k.possession(got.credentialId) }; return w.fw.renewAgent(r.k.proof(got.credentialId, 'renew', PAYLOAD.of(x), w.clock.t), x, HOME); }), 'INVALID', 'the old key again');
    const after = { key: r2.k, c: w.fw.renewAgent(r2.proof, r2.p, HOME) }; assert.equal(await go(w, after, s), 'EXECUTED', 'none of it disturbed the agent');
    // the thief has the private key and is FASTER: the agent's own renewal exposes him
    me = enroll(w, s); const his = renew(w, me); assert.equal(await go(w, his, s), 'EXECUTED'); assert.equal(codeOf(() => renew(w, me)), 'CREDENTIAL_RENEWED_TWICE'); assert.equal(await go(w, his, s), 'CREDENTIAL_REVOKED'); assert.equal(codeOf(() => renew(w, his)), 'CREDENTIAL_REVOKED');
    // calls already on their way when the agent renews are not lost, but only for seconds
    me = enroll(w, s); const flying = signed(w, me, reqOf(s)), slow = signed(w, me, reqOf(s)); w.clock.t += 5; renew(w, me); w.clock.t += 9_000; assert.equal((await w.fw.submit(flying, HOME)).status, 'EXECUTED'); w.clock.t += 2_000; assert.equal((await w.fw.submit(slow, HOME)).findings[0].code, 'CREDENTIAL_SUPERSEDED');
  });
  test(`[${kind}] 10 rules change during a session: nothing goes on under the old ones, and a renewal never gives back what was taken away`, async () => {
    const w = make(kind); const s = w.session().id; let me = enroll(w, s); const has = (h: Holder) => h.c.tools.includes('issue_refund'); assert.ok(has(me)); const pay = (h: Holder) => go(w, h, s, { tool: 'issue_refund', args: { customer_id: ++n, amount: 5 }, more: { idempotencyKey: `k${n}` } });
    const a = await w.fw.authorize(signed(w, me, reqOf(s)), HOME); assert.equal(a.status, 'AUTHORIZED');
    const g = { ...w.fw.registry.agents.get(w.agentId)!.grants }; const { issue_refund: _r, ...less } = g; grantsAre(w, less); assert.equal(await go(w, me, s), 'CREDENTIAL_CONTEXT_CHANGED'); me = renew(w, me); assert.ok(!has(me)); assert.equal(await go(w, me, s), 'EXECUTED');
    grantsAre(w, g); me = renew(w, me); assert.ok(!has(me), 'given again to the agent, but not to a credential that had lost it'); assert.equal(await pay(me), 'CREDENTIAL_TOOL_NOT_GRANTED'); assert.equal(await pay(me = enroll(w, s)), 'EXECUTED', 'a person opens a new ticket');
    w.fw.publishPolicy('adminA', 'orgA', w.fw.policies.current('orgA').rules, 'new'); assert.equal(await go(w, me, s), 'CREDENTIAL_CONTEXT_CHANGED'); me = renew(w, me); assert.equal(await go(w, me, s), 'EXECUTED');
    w.fw.amendIntentContract('adminA', 'orgA', s, { objective: 'only look', allowedTools: ['get_customer'] }, 1); assert.equal(await pay(me), 'CREDENTIAL_CONTEXT_CHANGED'); me = renew(w, me); assert.deepEqual(me.c.tools.includes('issue_refund'), false); assert.notEqual(await pay(me), 'EXECUTED');
  });
  test(`[${kind}] 11 quarantine, 12 suspension, kill switch, end of session: over at once, also for what was already allowed`, async () => {
    for (const [what, code] of [['quarantine', 'SESSION_QUARANTINED'], ['suspend', 'AGENT_SUSPENDED'], ['kill', 'ORG_SUSPENDED'], ['end', 'SESSION_EXPIRED'], ['compromised', 'AGENT_SUSPENDED']] as const) {
      const w = make(kind); const s = w.session().id, s2 = w.session().id, me = enroll(w, s), other = enroll(w, s2), spare = ticket(w, w.session().id); const q = reqOf(s, 'issue_refund', { customer_id: 7, amount: 5 }, { idempotencyKey: 'a' }); const a = await w.fw.authorize(signed(w, me, q), HOME); assert.equal(a.status, 'AUTHORIZED');
      if (what === 'quarantine') w.fw.quarantineSession('adminA', 'orgA', s, 'test'); if (what === 'suspend') w.fw.suspendAgent('adminA', 'orgA', w.agentId, 'test'); if (what === 'kill') w.fw.setKillSwitch('adminA', 'orgA', true); if (what === 'end') w.fw.endSession('adminA', 'orgA', s); if (what === 'compromised') w.fw.agentCompromised('adminA', 'orgA', w.agentId, 'test');
      const wide = !['quarantine', 'end'].includes(what); assert.equal(await go(w, other, s2), wide ? code : what === 'quarantine' ? 'RISK_HIGH' : 'EXECUTED', `${what}: other sessions are not cut off (after a quarantine a person confirms their reads as well)`);
      assert.equal(await go(w, me, s), code, what); assert.equal(codeOf(() => renew(w, me)), code, what); const x = await w.fw.executeAs(me.key.proof(me.c.credentialId, 'execute', PAYLOAD.of({ executionToken: a.execToken, args: q.args }), w.clock.t), a.execToken!, q.args); assert.notEqual(x.status, 'EXECUTED', what); assert.notEqual((await w.fw.execute(a.execToken!, q.args)).status, 'EXECUTED', what); assert.equal(w.pay.calls.length, 0, what); assert.notEqual(codeOf(() => ticket(w, s)), 'WORKED', what);
      if (wide) assert.notEqual(codeOf(() => enrollWith(w, spare)), 'WORKED', `${what}: a ticket from before`);
      if (what === 'suspend') w.fw.reinstateAgent('adminA', 'orgA', w.agentId); if (what === 'kill') w.fw.setKillSwitch('adminA', 'orgA', false); if (what !== 'compromised') assert.notEqual(await go(w, me, s), 'EXECUTED', `${what}: lifting it brings nothing back`); if (what === 'suspend' || what === 'kill') { assert.equal(await go(w, enroll(w, s), s), 'EXECUTED'); assert.equal((await w.fw.execute(a.execToken!, q.args)).status === 'EXECUTED', false); }
    }
  });
  test(`[${kind}] a stolen ticket: whoever is second gets nothing and is noticed; a used, replaced or old ticket is worth nothing`, async () => {
    const w = make(kind); const s = w.session().id, t = ticket(w, s), k = new HeldKey(); const me = enrollWith(w, t, HOME, k); assert.equal(enrollWith(w, t, HOME, k).c.credentialId, me.c.credentialId, 'the same key: the answer had been lost'); assert.equal(codeOf(() => enrollWith(w, t)), 'TICKET_REUSED'); assert.equal(await go(w, me, s), 'CREDENTIAL_REVOKED', 'nobody can know which of the two was the agent'); assert.ok(incidents(w).includes('Stolen credential'));
    const old = ticket(w, s), now = ticket(w, s); assert.equal(codeOf(() => enrollWith(w, old)), 'UNAUTHENTICATED'); const m2 = enrollWith(w, now); const late = ticket(w, w.session().id); w.clock.t += 10 * MIN; assert.equal(codeOf(() => enrollWith(w, late)), 'UNAUTHENTICATED'); void m2;
    const a = enroll(w, s), b = enroll(w, s, 'room:fedcba9876543210'); assert.equal(await go(w, a, s), 'CREDENTIAL_REVOKED', 'one session, one holder'); assert.equal(await go(w, b, s, { from: 'room:fedcba9876543210' }), 'EXECUTED'); assert.equal(incidents(w).filter((x) => x === 'Stolen credential').length, 2, 'and the owner hears that it moved');
    const [p, id, sec] = ticket(w, s).split('.'); for (const x of [`${p}.${id}.${'A'.repeat(43)}`, `${p}.${id}`, `${p}.${id}.${sec}x`, sec, '', null, 7, {}]) assert.equal(codeOf(() => enrollWith(w, x as string)) === 'WORKED', false, String(x)); assert.equal(w.fw.backend.credentials.ticket(id)!.usedAt, undefined);
  });
  test(`[${kind}] the clock of the computer is set back: expired credentials do not come alive; everything stops until a person looks`, async () => {
    const w = make(kind); const s = w.session().id, me = enroll(w, s); w.clock.t += 6 * MIN; const cur = enroll(w, s); assert.equal(await go(w, cur, s), 'EXECUTED'); w.clock.t -= 5 * MIN; assert.equal(await go(w, me, s), 'CLOCK_UNTRUSTED'); assert.equal(await go(w, cur, s), 'CLOCK_UNTRUSTED'); assert.equal(codeOf(() => renew(w, cur)), 'CLOCK_UNTRUSTED'); assert.equal(codeOf(() => ticket(w, s)), 'CLOCK_UNTRUSTED');
    assert.equal(codeOf(() => w.fw.resetAgentClock('approverA', 'orgA')), 'FORBIDDEN'); w.fw.resetAgentClock('adminA', 'orgA'); for (const h of [me, cur]) assert.equal(await go(w, h, s), 'CREDENTIAL_REVOKED'); assert.equal(await go(w, enroll(w, s), s), 'EXECUTED');
    const x = make(kind); const sx = x.session().id, hx = enroll(x, sx); x.clock.t += MIN; assert.equal(await go(x, hx, sx), 'EXECUTED'); x.clock.t -= 20_000; assert.equal(await go(x, hx, sx), 'EXECUTED'); x.clock.t += 20_000; assert.equal(await go(x, hx, sx), 'EXECUTED', 'an ordinary correction of seconds does no lasting harm');
    const y = make(kind); const sy = y.session().id, hy = enroll(y, sy); y.clock.t += 4 * MIN; assert.equal(await go(y, hy, sy), 'EXECUTED'); y.clock.t -= 3 * MIN; assert.equal(await go(y, hy, sy), 'CLOCK_UNTRUSTED', 'every admitted call moves the latest time seen');
    // set far FORWARD and back: also refused, not guessed
    x.clock.t += 40 * MIN; const f = enroll(x, sx); assert.equal(await go(x, f, sx), 'EXECUTED'); x.clock.t -= 40 * MIN; assert.equal(await go(x, hx, sx), 'CLOCK_UNTRUSTED');
  });
  test(`[${kind}] no other way in: every agent operation refuses the old key, a ticket, a made-up admitted call and an unsigned request`, async () => {
    const w = make(kind); const s = w.session().id, me = enroll(w, s), t = ticket(w, w.session().id); const a = await w.fw.authorize(signed(w, me, reqOf(s, 'get_customer', { id: 1 })), HOME);
    const lookalike = { orgId: 'orgA', agentId: w.agentId, sessionId: s, credentialId: me.c.credentialId, family: 'x', tools: new Set(['issue_refund']), workspace: HOME }; const { AgentCall } = await import('../../src/credentials.ts'); const real = new AgentCall(w.fw.backend.credentials.get(me.c.credentialId)!);
    for (const c of [w.apiKey, t, lookalike, real, me.c.credentialId, undefined, null, '', 'aifl.x.y'] as any[]) {
      for (const f of [() => w.fw.agentExecutionStatus(c, { idempotencyKey: 'x' }), () => w.fw.agentApprovalStatus(c, 'apr_1'), () => w.fw.agentRequestStatus(c, 'rq-1'), () => w.fw.agentToolCatalog(c, s), () => w.fw.agentOutboundPermit(c, s), () => w.fw.agentOutboundRecord(c, s, { host: 'a.example' }), () => w.fw.agentIngest(c, s, { source: 'a', text: 'b' }), () => w.fw.renewAgent(c, renewal(w, me).p)]) assert.match(codeOf(f), /^(UNAUTHENTICATED|LEGACY_KEY_REFUSED)$/, String(c)?.slice(0, 12));
      for (const r of [await w.fw.submit({ ...reqOf(s), apiKey: c }), await w.fw.authorize({ ...reqOf(s), apiKey: c }), await w.fw.executeAs(c, a.execToken!, { id: 1 })]) { assert.equal(r.status, 'DENIED'); assert.match(r.findings[0].code, /^(UNAUTHENTICATED|LEGACY_KEY_REFUSED)$/); }
    }
    assert.equal(w.crm.calls.length, 0); assert.equal(await go(w, me, s), 'EXECUTED');
  });
}

test('the migration period: an old key enrolls and does nothing else, each use is written down, it ends by itself, and it cannot come back through a renewal', async () => {
  const until = 1_760_000_000_000 + 2 * MIN; const w = make('memory', { legacyAgentKeys: { until } }); const s = w.session().id, k = new HeldKey(); assert.equal((await w.fw.submit({ ...reqOf(s), apiKey: w.apiKey }, HOME)).findings[0].code, 'LEGACY_KEY_REFUSED'); const take = () => w.fw.enrollAgent(w.apiKey, { sessionId: s, publicKey: k.publicKey, possession: k.possession(sha256(w.apiKey)) }, HOME);
  const me = { key: k, c: take() }; assert.equal(await go(w, me, s), 'EXECUTED'); assert.equal(w.fw.audit.query('orgA', { type: 'agent.legacy_key_used' }).length, 1); w.clock.t = until; assert.equal(codeOf(take), 'LEGACY_KEY_REFUSED'); w.fw.rotateAgentKey('adminA', 'orgA', w.agentId); assert.equal(codeOf(() => renew(w, me)), 'UNAUTHENTICATED');
});

test('13 AIF restarts: what was revoked stays revoked, a used request stays used, an old primary with an old copy is fenced off, and a restored backup knows no credential', async () => {
  const dir = path.dirname(tmpDb()), db = path.join(dir, 'aif.db'), anchorDir = path.join(dir, 'anchors'); fs.mkdirSync(anchorDir, { mode: 0o700 }); const open = (p = db, recovery = false) => openSqliteBackend({ path: p, key: SECRET, anchorDir, recovery });
  const w = make('memory', { backend: open() }); const s = w.session().id, s2 = w.session().id, me = enroll(w, s), gone = enroll(w, s2); const used = signed(w, me, reqOf(s)); assert.equal((await w.fw.submit(used, HOME)).status, 'EXECUTED'); const copy = path.join(dir, 'copy.db'); (w.fw.backend as any).db.raw.exec(`VACUUM INTO '${copy}'`); fs.chmodSync(copy, 0o600);
  w.fw.revokeAgentCredential('adminA', 'orgA', gone.c.credentialId, 'test'); const spare = ticket(w, w.session().id); w.fw.close();
  const up = (b: any) => { const fw = new Real({ signingKey: SECRET, now: () => w.clock.t, backend: b }); fw.registerAdapter(w.crm); return { ...w, fw } as unknown as W; }; const w2 = up(open()); assert.equal(await go(w2, gone, s2), 'CREDENTIAL_REVOKED'); assert.equal((await w2.fw.submit(used, HOME)).findings[0].code, 'PROOF_REPLAYED'); assert.equal(await go(w2, me, s), 'EXECUTED', 'the agent goes on');
  // the copy, in which `gone` is still good
  const stale = up(open(copy, true)); assert.equal(await go(stale, gone, s2), 'RESTORE_RECOVERY_REQUIRED'); assert.equal(codeOf(() => renew(stale, gone)), 'UNAVAILABLE'); assert.equal(codeOf(() => stale.fw.agentToolCatalog(gone.key.proof(gone.c.credentialId, 'catalog', PAYLOAD.of({ sessionId: s2 }), w.clock.t), s2, HOME)), 'UNAVAILABLE'); assert.equal(codeOf(() => enrollWith(stale, spare)), 'UNAVAILABLE'); w2.fw.close(); postRestoreLockdown(stale.fw.backend as any, w.clock.t); for (const h of [me, gone]) assert.equal(stale.fw.backend.credentials.get(h.c.credentialId)!.revokedFor, 'restored from backup'); stale.fw.close();
  const w3 = up(open(copy)); w3.fw.setKillSwitch('adminA', 'orgA', false); for (const h of [me, gone]) assert.notEqual(await go(w3, h, h === me ? s : s2), 'EXECUTED', 'after recovery nothing from before counts'); assert.notEqual(codeOf(() => enrollWith(w3, spare)), 'WORKED'); assert.equal(await go(w3, enroll(w3, s), s), 'EXECUTED'); w3.fw.close(); assert.throws(() => open(db), /freshness|ROLLBACK|recovery/i, 'the former primary is the old copy now');
});
test('AIF cannot reach its database: no answer from memory, nothing runs', async () => {
  const b = openSqliteBackend({ path: tmpDb(), key: SECRET }); const w = make('memory', { backend: b }); const s = w.session().id, me = enroll(w, s); assert.equal(await go(w, me, s), 'EXECUTED'); const q = signed(w, me, reqOf(s)); b.db.close(); let r: any; try { r = await w.fw.submit(q, HOME); } catch (e) { r = { status: 'threw' }; } assert.notEqual(r.status, 'EXECUTED'); assert.equal(w.crm.calls.length, 1); assert.notEqual(codeOf(() => renew(w, me)), 'WORKED');
});

/* ---- several processes, one database, real clock */
const procs = async (w: ReturnType<typeof mpWorld>, cs: object[], word = '') => { const goFile = path.join(path.dirname(w.path), `go-${++n}`); const ps = cs.map((c) => { const k = spawn(process.execPath, ['--no-warnings', path.join(import.meta.dirname, '../workers/credential-worker.ts'), JSON.stringify({ path: w.path, key: SECRET, goFile, ...c })], { stdio: ['ignore', 'pipe', 'inherit'] }); let out = ''; k.stdout.on('data', (d) => (out += d)); return { k, out: () => out, done: new Promise<any>((ok, no) => k.on('close', () => { const m = /RESULT (.*)/.exec(out); if (m) ok(JSON.parse(m[1])); else no(new Error('worker: ' + out)); })) }; });
  while (!ps.every((p) => p.out().includes('READY'))) { if (ps.some((p) => p.k.exitCode !== null)) throw new Error('a worker ended early'); await new Promise((r) => setTimeout(r, 10)); } fs.writeFileSync(goFile, '');
  while (word && !ps.every((p) => p.out().includes(word))) { if (ps.some((p) => p.k.exitCode !== null)) throw new Error('a worker ended early'); await new Promise((r) => setTimeout(r, 5)); } return ps.map((p) => p.done); };
const mp = () => { const w = mpWorld({ limits: { perMinute: 1_000_000 }, fw: { legacyAgentKeys: undefined } }); const s = w.session().id; const h = enrollWith(w, ticket(w, s), 'in-process'); return { w, s, h, jwk: (h.key as any).key.export({ format: 'jwk' }) }; };
test('six AIF processes: one copied payment request pays once', { timeout: 60_000 }, async () => {
  const { w, s, h } = mp(); const q = reqOf(s, 'issue_refund', { customer_id: 7, amount: 5 }, { idempotencyKey: 'once' }); const proof = h.key.proof(h.c.credentialId, 'submit', PAYLOAD.submit(q), Date.now() + 5_000);
  const rs = await Promise.all(await procs(w, Array.from({ length: 6 }, () => ({ do: 'send', req: q, proof })))); assert.equal(rs.filter((r) => r.status === 'EXECUTED').length, 1, JSON.stringify(rs)); assert.equal(rs.reduce((a, r) => a + r.paid, 0), 1); assert.equal(rs.filter((r) => r.code === 'PROOF_REPLAYED').length, 5); w.fw.close();
});
test('six AIF processes: six holders renew one credential at the same moment. At most one gets an answer, and in the end none has anything', { timeout: 60_000 }, async () => {
  const { w, s, h, jwk } = mp(); const rs = await Promise.all(await procs(w, Array.from({ length: 6 }, () => ({ do: 'renew', credentialId: h.c.credentialId, jwk })))); assert.equal(rs.filter((r) => r.ok).length, 1, JSON.stringify(rs)); assert.equal(rs.filter((r) => /RENEWED_TWICE|REVOKED/.test(r.code)).length, 5); assert.ok(rs.some((r) => r.code === 'CREDENTIAL_RENEWED_TWICE'));
  assert.equal(w.fw.listAgentCredentials('adminA', 'orgA').length, 0); void s; w.fw.close();
});
test('three AIF processes serve one agent; a fourth revokes it: no process starts anything after the revocation', { timeout: 60_000 }, async () => {
  const { w, s, h, jwk } = mp(); const ps = await procs(w, Array.from({ length: 3 }, () => ({ do: 'loop', credentialId: h.c.credentialId, jwk, sessionId: s })), 'WORKING'); w.fw.revokeAgentCredential('adminA', 'orgA', h.c.credentialId, 'test'); const at = Date.now();
  const rs = await Promise.all(ps); for (const r of rs) { assert.ok(r.n > 1, 'it was working'); assert.match(r.code, /^(CREDENTIAL_(REVOKED|NOT_IN_FORCE)|STOPPED_DURING_CALL)$/); assert.ok(r.lastStart <= at, 'nothing began after the revocation was committed'); assert.ok(r.stopped - at < 2_000); } w.fw.close();
});
