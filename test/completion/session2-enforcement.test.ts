/**
 * Session 2: mandatory intent contracts and request identity, contract-version binding, stored-outcome replay, human
 * principal binding (P-9), agent-key expiry on every agent path, conservative classification (P-22/P-24), provider
 * attestation, durable cross-instance containment counters (P-26), and journal tamper resistance at the database level.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Firewall } from '../support/agent-client.ts';
import { sign, verifySigned } from '../../src/crypto.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { DatabaseSync } from 'node:sqlite';
import { SECRET, T0, world } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';

const codes = (o: { findings: Array<{ code: string }> }) => o.findings.map((f) => f.code);

test('state changes without an intent contract are refused; reads are not', async () => {
  const w = world({ contract: false }); const s = w.session();
  assert.equal((await w.call(s.id, 'get_customer', { id: 1 })).status, 'EXECUTED');
  const r = await w.refund(s.id, 5);
  assert.equal(r.status, 'DENIED'); assert.ok(codes(r).includes('INTENT_CONTRACT_REQUIRED'));
  assert.equal(w.pay.calls.length, 0);
});

test('state changes without a requestId are refused (HTTP, SDK and direct authorize share the same inspection)', async () => {
  const w = world(); const s = w.session();
  // no requestId and no idempotency key (the key, when present, IS the stable identity: 7.4 retry semantics)
  const r = await w.fw.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'bulk_update', args: { ids: [1] } });
  assert.equal(r.status, 'DENIED'); assert.ok(codes(r).includes('REQUEST_ID_REQUIRED'));
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'y', requestId: 'bad id!' });
  assert.ok(codes(a).includes('INVALID_REQUEST_ID'));
  assert.equal(w.pay.calls.length, 0);
});

test('an expired contract authorizes nothing; an amendment after authorization voids the outstanding token', async () => {
  const w = world();
  const s = w.session(undefined, { objective: 'short task', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else', expiresAt: T0 + 60_000 });
  w.clock.t = T0 + 61_000;
  assert.ok(codes(await w.refund(s.id, 5)).includes('INTENT_CONTRACT_EXPIRED'));
  const s2 = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s2.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'am-1', requestId: 'req-amend-01' });
  assert.equal(a.status, 'AUTHORIZED');
  w.fw.amendIntentContract(w.A.admin, 'orgA', s2.id, { objective: 'reads only now', allowedKinds: ['read'] }, 1);
  const e = await w.fw.execute(a.execToken!, { customer_id: 7, amount: 5 });
  assert.equal(e.status, 'DENIED'); assert.ok(codes(e).includes('INTENT_CONTRACT_CHANGED'));
  assert.equal(w.pay.calls.length, 0);
});

test('a COMPLETED request returns its original (redacted) stored outcome to the same agent only; nothing executes again', async () => {
  const w = world();
  w.pay.handlers.issue_refund = (a) => ({ refunded: a.amount, ssn: ['123', '45', '6789'].join('-') });
  const s = w.session();
  const r1 = await w.refund(s.id, 9, 'o-1', { requestId: 'req-outcome-1' });
  assert.equal(r1.status, 'EXECUTED');
  const r2 = await w.refund(s.id, 9, 'o-2', { requestId: 'req-outcome-1' });
  assert.equal(r2.status, 'EXECUTED'); assert.deepEqual(r2.result, r1.result);
  assert.equal((r2.result as any).ssn, '[REDACTED:KEY]', 'the stored outcome is the redacted one');
  assert.equal(w.pay.calls.length, 1);
  assert.equal(w.fw.audit.query('orgA', { type: 'request.replayed' }).length, 1);
  // another agent of the same org cannot read that outcome through the request id
  const other = w.fw.registerAgent(w.A.admin, 'orgA', { name: 'other', grants: { issue_refund: { maxAmount: 100 } } });
  const so = w.fw.openSession({ orgId: 'orgA', agentId: other.agentId, userId: w.A.owner, instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } });
  const r3 = await w.fw.submit({ apiKey: other.apiKey, sessionId: so.id, tool: 'issue_refund', args: { customer_id: 7, amount: 9 }, idempotencyKey: 'o-3', requestId: 'req-outcome-1' });
  assert.notEqual(r3.status, 'EXECUTED'); assert.equal(r3.result, undefined); assert.ok(codes(r3).includes('REQUEST_ALREADY_EXECUTED'));
  assert.equal(w.pay.calls.length, 1);
});

test('P-9: the human principal is bound; sessions need a real principal; a removed or forged principal is refused', async () => {
  const w = world();
  assert.throws(() => w.fw.openSession({ orgId: 'orgA', agentId: w.agentId, userId: 'nobody', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } }), /principal/);
  assert.throws(() => w.fw.openSession({ orgId: 'orgA', agentId: w.agentId, userId: 'adminB', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' } }), /principal/);
  const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'p-1', requestId: 'req-principal-1' });
  const claims = verifySigned<any>(a.execToken!, SECRET)!;
  assert.equal(claims.hp, w.A.owner);
  const forged = sign({ ...claims, hp: w.A.admin }, SECRET);
  assert.ok(codes(await w.fw.execute(forged, { customer_id: 7, amount: 5 })).includes('PRINCIPAL_INVALID'));
  (w.fw.registry.users as any).delete(w.A.owner);                               // the principal leaves the organization
  assert.ok(codes(await w.fw.execute(a.execToken!, { customer_id: 7, amount: 5 })).includes('PRINCIPAL_INVALID'));
  assert.equal(w.pay.calls.length, 0);
});

test('OR-9: an expired agent key is refused on every agent path (status, approval status, ingest)', async () => {
  const w = world(); const s = w.session();
  w.clock.t = T0 + 91 * 86_400_000;
  assert.throws(() => w.fw.agentExecutionStatus(w.apiKey, { idempotencyKey: 'x' }), { code: 'UNAUTHENTICATED' });
  assert.throws(() => w.fw.agentIngest(w.apiKey, s.id, { source: 'x', text: 'y' }), { code: /^(AGENT_KEY_EXPIRED|LEGACY_KEY_REFUSED)$/ });
  assert.equal(w.fw.agentIdentity('aifk.none.none'), null);
});

test('P-22: IAM/infrastructure/money/delete names cannot be registered below their floor', () => {
  const w = world();
  for (const [name, kind] of [['grant_admin_role', 'write'], ['update_iam_policy', 'write'], ['terminate_instance', 'network'], ['wire_transfer', 'write'], ['purge_bucket', 'export']] as const)
    assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', { name, kind, adapter: 'crm', params: {} } as any), /CLASSIFICATION_TOO_LOW/, name);
  assert.equal(w.fw.registerTool(w.A.admin, 'orgA', { name: 'grant_admin_role', kind: 'destructive', adapter: 'crm', params: {} }).kind, 'destructive');
});

test('P-24: loosening an existing tool needs a second, distinct administrator and is audited', () => {
  const w = world(); w.fw.registry.addUser('orgA', 'admin2A', 'ORG_ADMIN');
  const loosened = { name: 'bulk_update', kind: 'read', adapter: 'crm', params: { ids: 'array' } } as any;
  assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', loosened), /CLASSIFICATION_DOWNGRADE/);
  assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', loosened, { loosenApprovedBy: w.A.admin }), /CLASSIFICATION_DOWNGRADE/);
  assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', loosened, { loosenApprovedBy: w.A.analyst }), { code: 'FORBIDDEN' });
  assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', loosened, { loosenApprovedBy: 'adminB' }), { code: 'FORBIDDEN' });
  assert.throws(() => w.fw.registerTool(w.A.admin, 'orgA', { name: 'read_email', kind: 'read', adapter: 'mail', params: {}, outputTrust: 'TRUSTED_SYSTEM' } as any), /output trusted/);
  w.fw.registerTool(w.A.admin, 'orgA', loosened, { loosenApprovedBy: 'admin2A' });
  const ev = w.fw.audit.query('orgA', { type: 'admin.tool.registered' }).at(-1)!.data as any;
  assert.equal(ev.loosenApprovedBy, 'admin2A'); assert.deepEqual(ev.loosened, ['kind write -> read']);
});

test('P-26: rate and breaker counters are durable across restarts and shared by instances on the same database', async () => {
  const path = tmpDb();
  const w = world({ limits: { perMinute: 3 }, fw: { backend: openSqliteBackend({ path, key: SECRET }) } });
  const s = w.session();
  for (let i = 0; i < 2; i++) assert.equal((await w.call(s.id, 'get_customer', { id: i })).status, 'EXECUTED');
  // a second instance (another worker) on the same file sees the same count
  const fw2 = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: openSqliteBackend({ path, key: SECRET }) });
  fw2.registerAdapter(w.crm);
  assert.equal((await fw2.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 9 }, requestId: 'rq-other-1' })).status, 'EXECUTED');
  const over = await w.call(s.id, 'get_customer', { id: 10 });
  assert.ok(codes(over).includes('RATE_LIMITED'), 'the 4th call across two instances exceeds 3/min');
  fw2.close(); w.fw.close();
  // restart: the window survives the process
  const fw3 = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: openSqliteBackend({ path, key: SECRET }) }); fw3.registerAdapter(w.crm);
  assert.ok(codes(await fw3.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 11 }, requestId: 'rq-other-2' })).includes('RATE_LIMITED'));
  w.clock.t += 61_000;
  assert.equal((await fw3.submit({ apiKey: w.apiKey, sessionId: s.id, tool: 'get_customer', args: { id: 12 }, requestId: 'rq-other-3' })).status, 'EXECUTED');
  fw3.close();
});

test('journal tamper resistance: the database refuses re-dispatch, rewrites, outcome changes and deletion', async () => {
  const path = tmpDb();
  const w = world({ fw: { backend: openSqliteBackend({ path, key: SECRET }) } }); const s = w.session();
  assert.equal((await w.refund(s.id, 3, 't-1', { requestId: 'req-tamper-1' })).status, 'EXECUTED');
  w.fw.close();
  const db = new DatabaseSync(path);
  const bad = [
    "UPDATE intent_journal SET state='DISPATCHED' WHERE request_id='req-tamper-1'",
    "UPDATE intent_journal SET op_hash=substr(op_hash,2)||'0' WHERE request_id='req-tamper-1'",
    "UPDATE intent_journal SET outcome='{\"refunded\":999}' WHERE request_id='req-tamper-1'",
    "UPDATE intent_journal SET agent_id='someone' WHERE request_id='req-tamper-1'",
    "DELETE FROM intent_journal WHERE request_id='req-tamper-1'",
  ];
  for (const sql of bad) assert.throws(() => db.exec(sql), /intent journal|append-only/, sql);
  db.close();
});

test('P-29: signed off-host checkpoints detect tail truncation, rollback, modification, gaps, forged and reordered checkpoints', async () => {
  const path = tmpDb();
  const w = world({ fw: { backend: openSqliteBackend({ path, key: SECRET }) } }); const s = w.session();
  for (let i = 0; i < 3; i++) await w.call(s.id, 'get_customer', { id: i });
  const cp1 = w.fw.auditCheckpoint(w.A.admin, 'orgA');
  for (let i = 3; i < 6; i++) await w.call(s.id, 'get_customer', { id: i });
  const cp2 = w.fw.auditCheckpoint(w.A.admin, 'orgA');
  assert.deepEqual(w.fw.verifyAuditCheckpoints(w.A.auditor, 'orgA', [cp1, cp2]).problems, []);
  const p = (cps: any[]) => w.fw.verifyAuditCheckpoints(w.A.auditor, 'orgA', cps).problems.join(' | ');
  assert.match(p([{ ...cp2, seq: cp2.seq + 1 }]), /INVALID_SIGNATURE/);                     // forged
  assert.match(p([cp2, cp1]), /REORDERED/);
  assert.throws(() => w.fw.auditCheckpoint('adminB', 'orgA'), { code: 'FORBIDDEN' });
  assert.throws(() => w.fw.auditCheckpoint(w.A.auditor, 'orgA'), { code: 'FORBIDDEN' }, 'AUDITOR is read-only: it may verify checkpoints but not create them');
  assert.deepEqual(w.fw.verifyAuditCheckpoints(w.A.auditor, 'orgA', [cp1, cp2]).problems, [], 'AUDITOR can verify');
  w.fw.close();
  // storage-level tampering by someone WITHOUT the key: drop the guards and truncate the tail, then delete a middle entry
  const db = new DatabaseSync(path);
  db.exec('DROP TRIGGER audit_no_delete'); db.exec(`DELETE FROM audit WHERE org_id='orgA' AND seq > ${cp2.seq - 2}`);
  db.close();
  const fw2 = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: openSqliteBackend({ path, key: SECRET, recovery: true } as any) });
  const r = fw2.verifyAuditCheckpoints(w.A.auditor, 'orgA', [cp1, cp2]);
  assert.equal(r.ok, false); assert.match(r.problems.join(' | '), /TRUNCATED_OR_ROLLED_BACK/);
  assert.equal(fw2.audit.verify('orgA').ok, true, 'the chain alone cannot see a truncated tail: that is why checkpoints exist');
  fw2.close();
  const db2 = new DatabaseSync(path); db2.exec(`DELETE FROM audit WHERE org_id='orgA' AND seq = 2`); db2.close();
  const fw3 = new Firewall({ signingKey: SECRET, now: () => w.clock.t, backend: openSqliteBackend({ path, key: SECRET, recovery: true } as any) });
  assert.match(fw3.verifyAuditCheckpoints(w.A.auditor, 'orgA', [cp1]).problems.join(' | '), /MISSING_RANGE|CHAIN_BROKEN/);
  fw3.close();
});

test('audit (B04): an entry rewritten with a correctly RECOMPUTED hash but no key is caught by the signature check (memory backend)', async () => {
  const w = world(); const s = w.session(); await w.call(s.id, 'get_customer', { id: 1 });
  const { hashOf } = await import('../../src/crypto.ts');
  const chain: any[] = (w.fw.audit as any).chains.get('orgA');
  const e = chain[chain.length - 1]; const { hash: _h, sig: _s, ...body } = e;
  const forged = { ...body, data: { ...body.data, tool: 'something_else' } };
  chain[chain.length - 1] = { ...forged, hash: hashOf(forged), sig: e.sig };          // attacker recomputes the hash, cannot re-sign
  const v = w.fw.audit.verify('orgA'); assert.equal(v.ok, false); assert.equal(v.reason, 'invalid signature');
});
