// Session 3, Priority 1: keyring and rotation (criterion 4; checkpoint keys for criterion 15).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, chmodSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHmac } from 'node:crypto';
import { Keyring, fingerprint } from '../../src/keyring.ts';
import { canonical } from '../../src/crypto.ts';
import { createMemoryBackend } from '../../src/backend.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SimulatedAdapter } from '../../src/index.ts';
import { world, T0, SECRET } from '../helpers.ts';

const mk = () => mkdtempSync(join(tmpdir(), 'aif-kr-'));
const clockAt = () => ({ t: T0 });
function setup(o: { backend?: 'memory' | 'sqlite'; dir?: string; clock?: { t: number }; db?: string; anchorDir?: string; lifetimeMs?: number } = {}) {
  const clock = o.clock ?? clockAt(); const dir = o.dir ?? mk();
  const kr = o.dir ? Keyring.load(dir, { now: () => clock.t }) : Keyring.init(dir, { now: () => clock.t, activeLifetimeMs: o.lifetimeMs });
  const backend = o.backend === 'sqlite' ? openSqliteBackend({ path: o.db ?? join(mk(), 'aif.db'), key: SECRET, keyring: kr, anchorDir: o.anchorDir ?? mk() }) : createMemoryBackend(SECRET, kr);
  const w = world({ fw: { keyring: kr, backend, now: () => clock.t } });
  return { ...w, kr, dir, clock };
}
const file = (dir: string) => JSON.parse(readFileSync(join(dir, 'keyring.json'), 'utf8'));
const save = (dir: string, f: unknown) => { writeFileSync(join(dir, 'keyring.json'), JSON.stringify(f)); chmodSync(join(dir, 'keyring.json'), 0o600); };
const auth = (w: any, s: any, key: string, amount = 5) => w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount }, idempotencyKey: key, requestId: `rq-${key}` });

test('init: one active key per purpose, distinct material, 0600 files, events carry fingerprints and never material', () => {
  const { dir, kr } = setup();
  const d = kr.describe();
  assert.deepEqual(d.map((k) => k.purpose).sort(), ['approval', 'audit', 'checkpoint', 'token']);
  assert.ok(d.every((k) => k.status === 'active' && k.alg === 'HS256' && /^[a-z]+-v1-[0-9a-f]{8}$/.test(k.kid)));
  const f = file(dir); assert.equal(new Set(f.keys.map((k: any) => k.material)).size, 4);
  assert.equal(statSync(join(dir, 'keyring.json')).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, 'keyring-events.log')).mode & 0o777, 0o600);
  const ev = readFileSync(join(dir, 'keyring-events.log'), 'utf8');
  for (const k of f.keys) { assert.ok(!ev.includes(k.material)); assert.ok(ev.includes(fingerprint(k.material))); }
  assert.ok(!JSON.stringify(d).includes(f.keys[0].material), 'describe() never returns material');
  assert.throws(() => Keyring.init(dir), /already exists/, 'init never replaces an existing keyring');
});

test('tokens carry the token key id; rotation during an active token keeps it valid for the overlap window only', async () => {
  const w = setup(); const s = w.session();
  const a = await auth(w, s, 'rot-1'); assert.equal(a.status, 'AUTHORIZED');
  const kid1 = w.kr.active('token').kid; assert.ok(a.execToken.startsWith(`v2.${kid1}.`));
  w.kr.rotate('token');
  assert.notEqual(w.kr.active('token').kid, kid1);
  assert.equal((await w.fw.execute(a.execToken, { customer_id: 7, amount: 5 })).status, 'EXECUTED', 'a token issued under the old key still executes inside the overlap');
  const b = await auth(w, s, 'rot-2', 6); assert.ok(b.execToken.startsWith(`v2.${w.kr.active('token').kid}.`), 'new tokens use the new key');
  // a token under the old key that outlives the overlap window is refused
  const w2 = setup(); const s2 = w2.session(); const c = await auth(w2, s2, 'rot-3');
  w2.kr.rotate('token'); w2.clock.t += w2.kr.tokenOverlapMs + 1;
  const r = await w2.fw.execute(c.execToken, { customer_id: 7, amount: 5 });
  assert.equal(r.status, 'DENIED'); assert.match(r.reasons.join(' '), /TOKEN_KEY_RETIRED|expired/i);
});

test('rotation during approvals: an approval granted before rotation still completes after it', async () => {
  const w = setup(); const s = w.session();
  const p = await auth(w, s, 'apr-1', 900); assert.equal(p.status, 'PENDING_APPROVAL');
  w.kr.rotate('token'); w.kr.rotate('audit');
  w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId, 'APPROVED', 'ok after rotation');
  const r = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 900 }, idempotencyKey: 'apr-1', requestId: 'rq-apr-1', approvalId: p.approvalId });
  assert.equal(r.status, 'AUTHORIZED'); assert.ok(r.execToken!.startsWith(`v2.${w.kr.active('token').kid}.`));
  assert.equal((await w.fw.execute(r.execToken!, { customer_id: 7, amount: 900 })).status, 'EXECUTED');
  assert.equal(w.fw.audit.verify('orgA').ok, true, 'chain spanning two audit keys verifies');
});

test('rotation during execution (adapter in flight) completes and the audit chain verifies across both keys', async () => {
  const w = setup();
  let kr!: Keyring; kr = w.kr;
  w.fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: (a) => { kr.rotate('token'); kr.rotate('audit'); return { refunded: a.amount }; } }));
  const s = w.session(); const a = await auth(w, s, 'inflight-1');
  const r = await w.fw.execute(a.execToken, { customer_id: 7, amount: 5 });
  assert.equal(r.status, 'EXECUTED');
  const sigs = w.fw.audit.query('orgA').map((e: any) => e.sig.split(':')[1]);
  assert.ok(new Set(sigs).size >= 2, 'entries signed by more than one audit key');
  assert.deepEqual(w.fw.audit.verify('orgA'), { ok: true, checked: w.fw.audit.query('orgA').length });
});

test('revocation: a revoked token key refuses its tokens; the active key cannot be revoked without rotating', async () => {
  const w = setup(); const s = w.session(); const a = await auth(w, s, 'rev-1');
  const old = w.kr.active('token').kid;
  assert.throws(() => w.kr.revoke(old, 'test'), /cannot be revoked/);
  w.kr.rotate('token'); w.kr.revoke(old, 'retired early');
  const r = await w.fw.execute(a.execToken, { customer_id: 7, amount: 5 });
  assert.equal(r.status, 'DENIED'); assert.match(r.reasons.join(' '), /TOKEN_KEY_REVOKED/);
  assert.throws(() => w.kr.revoke(old, ''), /reason/);
});

test('unknown key ids, cross-purpose keys, algorithm confusion and format downgrades are refused', async () => {
  const w = setup(); const s = w.session(); const a = await auth(w, s, 'forge-1');
  const [, kid, body] = a.execToken.split('.');
  const f = file(w.dir); const auditKey = f.keys.find((k: any) => k.purpose === 'audit'); const tokenKey = f.keys.find((k: any) => k.purpose === 'token');
  const m = (mat: string, d: string, enc: any = 'base64url') => createHmac('sha256', Buffer.from(mat, 'base64url')).update(d).digest(enc);
  const v = (t: string) => w.kr.verifyToken(t);
  assert.deepEqual(v(`v2.token-v9-deadbeef.${body}.${a.execToken.split('.')[3]}`), { ok: false, reason: 'TOKEN_UNKNOWN_KEY' });
  // a token MAC'd with the AUDIT key and naming the audit kid: other purposes are never token keys
  assert.deepEqual(v(`v2.${auditKey.kid}.${body}.${m(auditKey.material, `aif-token|v2|HS256|${auditKey.kid}|${body}`)}`), { ok: false, reason: 'TOKEN_UNKNOWN_KEY' });
  // the token key's MAC over the audit domain does not verify as a token (domain separation)
  assert.equal(v(`v2.${kid}.${body}.${m(tokenKey.material, `aif-audit|v2|HS256|${kid}|${body}`)}`).ok, false);
  // a token claiming alg 'none' (even correctly MAC'd) is refused; so are other versions and shapes
  const noneBody = Buffer.from(canonical({ ...JSON.parse(Buffer.from(body, 'base64url').toString()), alg: 'none' })).toString('base64url');
  assert.deepEqual(v(`v2.${kid}.${noneBody}.${m(tokenKey.material, `aif-token|v2|HS256|${kid}|${noneBody}`)}`), { ok: false, reason: 'TOKEN_ALG_MISMATCH' });
  for (const bad of [`v3.${kid}.${body}.x`, `v2.${kid}.${body}`, `none.${kid}.${body}.`, '', 'a.b.c.d.e']) assert.equal(v(bad).ok, false, bad);
  // downgrade to the legacy two-part format with the legacy root key is refused by a file keyring
  const legacy = `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`;
  assert.deepEqual(v(legacy), { ok: false, reason: 'TOKEN_LEGACY_FORMAT_NOT_ACCEPTED' });
  assert.equal((await w.fw.execute(legacy, { customer_id: 7, amount: 5 })).status, 'DENIED');
  // an audit signature made with the token key under the audit kid is invalid
  const e = w.fw.audit.query('orgA')[0];
  assert.equal(w.kr.verifyAudit(e.hash, `k2:${auditKey.kid}:${m(tokenKey.material, `aif-audit|v2|HS256|${auditKey.kid}|${e.hash}`, 'hex')}`, e.ts).ok, false);
  assert.equal(w.kr.verifyAudit(e.hash, `k2:${tokenKey.kid}:${m(tokenKey.material, `aif-audit|v2|HS256|${tokenKey.kid}|${e.hash}`, 'hex')}`, e.ts).ok, false, 'a token key cannot sign audit entries');
});

test('expired keys: an active key past its lifetime signs nothing (fail closed) until rotated', async () => {
  const w = setup({ lifetimeMs: 10 * 60_000 }); const s = w.session();
  w.clock.t += w.kr.activeLifetimeMs + 1;
  const x = await auth(w, s, 'exp-1');
  assert.equal(x.status, 'FAILED_CLOSED', 'nothing can be signed (token or audit), so the request fails closed'); assert.equal(x.execToken, undefined);
  w.kr.rotate('token'); w.kr.rotate('audit');
  const y = await auth(w, s, 'exp-1');   // D-S3-1: the IDENTICAL retry works: the failed attempt claimed nothing
  assert.equal(y.status, 'AUTHORIZED', JSON.stringify(y.reasons));
});

test('restart during rotation: phase-1 crash is rolled back on load; a failure before phase 1 changes nothing', async () => {
  const w = setup(); const s = w.session(); const a = await auth(w, s, 'crash-1');
  const before = w.kr.active('token').kid;
  assert.throws(() => w.kr.rotate('token', { fault: 'before-pending' }), /simulated failure/);
  assert.deepEqual(file(w.dir).keys.map((k: any) => k.kid).sort(), Keyring.load(w.dir, { now: () => w.clock.t }).describe().map((k) => k.kid).sort());
  assert.throws(() => w.kr.rotate('token', { fault: 'after-pending' }), /simulated crash/);
  assert.ok(file(w.dir).journal, 'phase 1 was durably recorded');
  const restarted = Keyring.load(w.dir, { now: () => w.clock.t });
  assert.match(restarted.recovery.join(' '), /rolled back interrupted rotation of token/);
  assert.equal(restarted.active('token').kid, before, 'the old key is still the active key');
  assert.equal(file(w.dir).journal, undefined);
  assert.ok(restarted.verifyToken(a.execToken).ok, 'tokens issued before the crash still verify');
  assert.ok(restarted.rotate('token').kid, 'a later rotation succeeds');
});

test('inconsistent keyring state fails closed; repair keeps exactly one active key; silent replacement and deletion are detected', () => {
  const w = setup(); const f = file(w.dir);
  const two = structuredClone(f); two.keys.push({ ...two.keys.find((k: any) => k.purpose === 'token'), kid: 'token-v2-00000000', material: Buffer.alloc(32, 7).toString('base64url') });
  save(w.dir, two);
  assert.throws(() => Keyring.load(w.dir), /KEYRING_INCONSISTENT: purpose token has 2 active keys/);
  // repair cannot launder an unrecorded key into use: the events log check still refuses it
  Keyring.repair(w.dir, 'token', f.keys.find((k: any) => k.purpose === 'token').kid);
  assert.throws(() => Keyring.load(w.dir), /token-v2-00000000 has no creation record/);
  save(w.dir, f); assert.ok(Keyring.load(w.dir));
  // silent replacement of material
  const swapped = structuredClone(f); swapped.keys[1].material = Buffer.alloc(32, 9).toString('base64url'); save(w.dir, swapped);
  assert.throws(() => Keyring.load(w.dir), /silent replacement/);
  save(w.dir, f);
  // a running process notices a deleted key (keys are never deleted)
  const kr = Keyring.load(w.dir); const del = structuredClone(f); del.keys = del.keys.filter((k: any) => k.purpose !== 'checkpoint'); save(w.dir, del);
  assert.throws(() => kr.refresh(true), /KEYRING_INCONSISTENT/);
  save(w.dir, f);
  // loose permissions, garbage, wrong algorithm, short material
  chmodSync(join(w.dir, 'keyring.json'), 0o644); assert.throws(() => Keyring.load(w.dir), /KEYRING_PERMISSIONS/); chmodSync(join(w.dir, 'keyring.json'), 0o600);
  const alg = structuredClone(f); alg.keys[0].alg = 'none'; save(w.dir, alg); assert.throws(() => Keyring.load(w.dir), /unsupported algorithm/);
  const short = structuredClone(f); short.keys[0].material = 'AAAA'; save(w.dir, short); assert.throws(() => Keyring.load(w.dir), /shorter than 32 bytes/);
  writeFileSync(join(w.dir, 'keyring.json'), '{'); assert.throws(() => Keyring.load(w.dir), /not valid JSON/);
  save(w.dir, f);
  // the events log itself is hash-chained
  const evp = join(w.dir, 'keyring-events.log'); const ev = readFileSync(evp, 'utf8');
  writeFileSync(evp, ev.replace('"op":"created"', '"op":"creatEd"')); assert.throws(() => Keyring.load(w.dir), /keyring-events.log broken/);
  writeFileSync(evp, ev);
});

test('compromised-key response: rotate with no overlap, revoke, and flag everything signed by the old key since the compromise', async () => {
  const w = setup(); const s = w.session();
  await w.refund(s.id, 3);
  w.clock.t += 1000; const compromisedSince = w.clock.t;
  // an attacker holding the old audit key appends a forged-but-validly-signed entry after the compromise: simulate via the old key
  const oldAudit = file(w.dir).keys.find((k: any) => k.purpose === 'audit');
  const tokOld = await auth(w, s, 'cmp-1');
  const r = w.kr.compromise('token', 'leaked in a log', compromisedSince);
  assert.equal((await w.fw.execute(tokOld.execToken, { customer_id: 7, amount: 5 })).status, 'DENIED', 'tokens under the compromised key die immediately');
  w.kr.compromise('audit', 'host compromise', compromisedSince);
  const v = w.fw.audit.verify('orgA');
  assert.equal(v.ok, false, 'entries the compromised audit key signed at or after the compromise time are no longer trusted');
  assert.match(String(v.reason), /revoked key .* after its revocation/);
  // history before the compromise still verifies (reported as signed by a revoked key)
  const first = w.fw.audit.query('orgA')[0];
  assert.deepEqual(w.kr.verifyAudit(first.hash, first.sig, first.ts), { ok: true, kid: oldAudit.kid, revokedKey: true });
  assert.ok(r.active !== r.revoked);
});

test('checkpoints use the checkpoint key, survive checkpoint-key rotation, and a checkpoint signed by another purpose is rejected', () => {
  const w = setup();
  const cp1 = w.fw.auditCheckpoint(w.A.admin, 'orgA'); assert.ok(cp1.sig.startsWith(`k2:${w.kr.active('checkpoint').kid}:`));
  w.kr.rotate('checkpoint');
  const cp2 = w.fw.auditCheckpoint(w.A.admin, 'orgA');
  assert.deepEqual(w.fw.verifyAuditCheckpoints(w.A.auditor, 'orgA', [cp1, cp2]).problems, []);
  const auditKey = file(w.dir).keys.find((k: any) => k.purpose === 'audit');
  const body = canonical({ v: 1, orgId: cp2.orgId, seq: cp2.seq, hash: cp2.hash, at: cp2.at });
  const forged = { ...cp2, sig: `k2:${auditKey.kid}:${createHmac('sha256', Buffer.from(auditKey.material, 'base64url')).update(`aif-audit-checkpoint|v2|HS256|${auditKey.kid}|${body}`).digest('hex')}` };
  assert.match(w.fw.verifyAuditCheckpoints(w.A.auditor, 'orgA', [forged]).problems.join(' '), /CHECKPOINT_INVALID_SIGNATURE/);
});

test('SQLite: a restarted process with the loaded keyring verifies history across rotations; a second process sees a rotation', async () => {
  const clock = clockAt(); const db = join(mk(), 'aif.db'); const anchorDir = mk();
  const w = setup({ backend: 'sqlite', clock, db, anchorDir }); const s = w.session();
  await w.refund(s.id, 3); w.kr.rotate('audit'); w.kr.rotate('token'); await w.refund(s.id, 4);
  const other = Keyring.load(w.dir, { now: () => clock.t });       // "another process" sharing the keyring
  w.kr.rotate('token'); other.refresh(true);
  assert.equal(other.active('token').kid, w.kr.active('token').kid);
  w.fw.close();
  const kr2 = Keyring.load(w.dir, { now: () => clock.t });
  const b2 = openSqliteBackend({ path: db, key: SECRET, keyring: kr2, anchorDir });
  assert.equal(b2.audit.verify('orgA').ok, true);
  b2.close();
  // without the keyring (legacy verifier), the new-format chain does not verify: the keys are required, not optional
  const b3 = openSqliteBackend({ path: db, key: SECRET, anchorDir });
  assert.equal(b3.audit.verify('orgA').ok, false); b3.close();
});

test('legacy single-key mode is byte-compatible with Session 2 and a file keyring that includes the legacy key verifies old history', () => {
  const legacy = Keyring.legacy(SECRET);
  const tok = legacy.signToken({ a: 1 }); assert.equal(tok.split('.').length, 2);
  assert.equal(legacy.signAudit('abc'), createHmac('sha256', SECRET).update('abc').digest('hex'));
  const dir = mk(); const kr = Keyring.init(dir, { includeLegacyKey: SECRET });
  assert.deepEqual(kr.verifyAudit('abc', legacy.signAudit('abc'), T0), { ok: true, kid: 'legacy', legacy: true });
  const lcp = legacy.signCheckpoint('{"x":1}');
  assert.equal(kr.verifyCheckpoint('{"x":1}', lcp.sig, T0).ok, true);
  assert.equal(kr.verifyToken(tok).ok, false, 'but legacy TOKENS are not accepted once a keyring is in use');
  assert.throws(() => legacy.rotate('token'), /legacy single-key mode cannot rotate/);
});

test('no key material appears in audit entries or outcomes', async () => {
  const w = setup(); const s = w.session(); await w.refund(s.id, 3); w.kr.rotate('audit'); await w.refund(s.id, 4);
  const mats = file(w.dir).keys.map((k: any) => k.material);
  const blob = JSON.stringify(w.fw.audit.query('orgA')) + JSON.stringify(w.fw.audit.query('_unauthenticated'));
  for (const m of mats) assert.ok(!blob.includes(m));
});

for (const backend of ['memory', 'sqlite'] as const) test(`[${backend}] approvals have their own key: rotation keeps open decisions, a compromised key voids them, and the single root key signs none`, async () => {
  const held = async (w: any, k: string) => { const s = w.session(); const p = await auth(w, s, k, 900); assert.equal(p.status, 'PENDING_APPROVAL', JSON.stringify(p.findings)); w.fw.decideApproval(w.A.approver, 'orgA', p.approvalId, 'APPROVED', 'checked it'); return { s, id: p.approvalId }; };
  const use = (w: any, h: any, k: string) => w.fw.authorize({ apiKey: w.apiKey, sessionId: h.s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 900 }, idempotencyKey: k, requestId: `rq-${k}`, approvalId: h.id });
  const w = setup({ backend }); const kid = w.kr.active('approval').kid; const a = await held(w, 'apkey-1'); assert.ok(w.fw.approvals.get('orgA', a.id)!.sig!.startsWith(`k2:${kid}:`)); w.kr.rotate('approval'); assert.notEqual(w.kr.active('approval').kid, kid); assert.equal((await use(w, a, 'apkey-1')).status, 'AUTHORIZED', 'decided under the old key');
  const w2 = setup({ backend }); const b = await held(w2, 'apkey-2'); w2.kr.compromise('approval', 'test'); const r = await use(w2, b, 'apkey-2'); assert.equal(r.status, 'PENDING_APPROVAL', 'a human must decide again'); assert.notEqual(r.approvalId, b.id); assert.equal(r.execToken, undefined); assert.ok(r.findings.some((f: any) => f.code === 'APPROVAL_SIGNATURE')); if (w2.fw.registry.agents.get(w2.agentId)!.status !== 'active') w2.fw.reinstateAgent(w2.A.admin, 'orgA', w2.agentId); const c = await held(w2, 'apkey-3'); const again = await use(w2, c, 'apkey-3'); assert.equal(again.status, 'AUTHORIZED', JSON.stringify(again.findings));
});
test('approvals: another purpose, the old format and a changed decision never verify; an older keyring still loads and can be given the key', async () => {
  const { kr, dir } = setup(); const d = 'decision'; const good = kr.signApproval(d); assert.equal(kr.verifyApproval(d, good), true);
  for (const bad of [kr.signAudit(d), good.replace(/^k2:[^:]+/, 'k2:' + kr.active('audit').kid), createHmac('sha256', SECRET).update(d).digest('hex'), good.slice(0, -1), good + '0', 'k2:', '', undefined as any]) assert.equal(kr.verifyApproval(d, bad), false, String(bad)); assert.equal(kr.verifyApproval(d + 'x', good), false);
  const f = file(dir); f.keys = f.keys.filter((k: any) => k.purpose !== 'approval'); save(dir, f); const old = Keyring.load(dir, { now: () => T0 }); assert.equal(old.has('approval'), false); assert.throws(() => old.rotate('approval'), /no active approval key/); old.addPurpose('approval'); assert.equal(old.has('approval'), true); assert.throws(() => old.addPurpose('approval'), { code: 'CONFLICT' }); assert.throws(() => old.addPurpose('token'), { code: 'VALIDATION' }); assert.equal(Keyring.load(dir, { now: () => T0 }).has('approval'), true, 'saved');
});
