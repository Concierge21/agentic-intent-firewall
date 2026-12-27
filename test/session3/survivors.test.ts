// Session 3, Part 11: targeted tests for the mutation survivors of the first Session 3 run (K03, D05, W03, W06, G04).
// Each test names the mutant it answers. W03 is equivalent (see AIF_MUTATION_REPORT.md); its test documents why.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { Keyring } from '../../src/keyring.ts';
import { createMemoryBackend } from '../../src/backend.ts';
import { canonical } from '../../src/crypto.ts';
import { scanValue } from '../../src/dlp.ts';
import { Witness, verifyReceipt, verifyWitnessLog } from '../../src/witness/witness.ts';
import { anchorToWitness } from '../../src/witness/anchor.ts';
import { WebhookNotifier } from '../../src/notifier.ts';
import { releaseApproval } from '../../src/notification-boundary.ts';
import { world, T0, SECRET } from '../helpers.ts';

const mk = () => mkdtempSync(join(tmpdir(), 'aif-surv-'));

test('K03: a retired token key stops verifying when its overlap ends, even for a token whose own lifetime is longer', async () => {
  const clock = { t: T0 }; const kr = Keyring.init(mk(), { now: () => clock.t });
  // an operator may configure execution tokens to outlive the 5-minute key overlap; then the keyring check is the only guard
  const w = world({ fw: { keyring: kr, backend: createMemoryBackend(SECRET, kr), now: () => clock.t, execTokenTtlMs: 20 * 60_000 } });
  const s = w.session();
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'k03', requestId: 'rq-k03-overlap' });
  assert.equal(a.status, 'AUTHORIZED');
  kr.rotate('token'); clock.t += kr.tokenOverlapMs + 1;                                     // past the overlap, well inside the token's own lifetime
  const v = kr.verifyToken(a.execToken!);
  assert.deepEqual(v.ok ? 'ok' : v.reason, 'TOKEN_KEY_RETIRED');
  const r = await w.fw.execute(a.execToken!, { customer_id: 7, amount: 5 });
  assert.equal(r.status, 'DENIED'); assert.match(r.reasons.join(' '), /TOKEN_KEY_RETIRED/);
  assert.equal(w.pay.calls.length, 0);
});

const luhnDigit = (body: string) => {            // check digit that makes body+d pass Luhn
  for (let d = 0; d <= 9; d++) {
    const s = body + d; let sum = 0;
    for (let i = 0; i < s.length; i++) { let n = Number(s[s.length - 1 - i]); if (i % 2) { n *= 2; if (n > 9) n -= 9; } sum += n; }
    if (sum % 10 === 0) return String(d);
  }
  throw new Error('unreachable');
};
test('D05: digits joined across fields count as a card only with a real card prefix (Luhn-valid runs of years are benign)', () => {
  const years = '199020012005201'; const cd = luhnDigit(years);                        // Luhn-valid 16 digits, no card prefix
  const benign = { from: '1990', to: '2001', rev: '2005', batch: '201' + cd };
  assert.ok(!Object.keys(scanValue(benign).counts).includes('SPLIT_CREDIT_CARD'), JSON.stringify(scanValue(benign).counts));
  const card = '411111111111111'; const cd2 = luhnDigit(card);                         // the same shape with a card prefix IS a card
  const split = { a: '4111', b: '1111', c: '1111', d: '111' + cd2 };
  assert.ok(Object.keys(scanValue(split).counts).includes('SPLIT_CREDIT_CARD'), JSON.stringify(scanValue(split).counts));
});

test('W06: a witness log entry replaced by a self-consistent forgery (its own hash recomputed) is caught by the chain link', async () => {
  const wo = world(); const wit = new Witness(mk()); const s = wo.session();
  const local = async (cp: any) => wit.submit(cp);
  for (let i = 0; i < 3; i++) { await wo.call(s.id, 'get_customer', { id: i + 1 }); await anchorToWitness(wo.fw, wo.A.admin, 'orgA', local, wit.publicKeyPem); }
  const log = wit.fullLog(); assert.ok(log.length >= 3); assert.deepEqual(verifyWitnessLog(log), []);
  const victim = log[1]; const { h: _h, ...body } = victim;
  const forgedBody = { ...body, subject: { ...victim.subject, hash: 'e'.repeat(64) } };
  const forged = { ...forgedBody, h: createHash('sha256').update(canonical(forgedBody)).digest('hex') };   // hash recomputed: ALTERED cannot see it
  const tampered = log.map((e, i) => (i === 1 ? forged : e));
  const problems = verifyWitnessLog(tampered as any).join(' ');
  assert.doesNotMatch(problems, /WITNESS_LOG_ALTERED at 1/, 'the forgery is self-consistent');
  assert.match(problems, /WITNESS_LOG_BROKEN_LINK at 2/, 'the next entry still links to the original');
});

test('W03 (equivalent mutant, documented): receipts from another witness, or with an altered witness id, fail the Ed25519 signature anyway', async () => {
  const wo = world(); const wit = new Witness(mk()); const other = new Witness(mk()); const s = wo.session();
  await wo.call(s.id, 'get_customer', { id: 1 });
  const local = async (cp: any) => wit.submit(cp);
  const r = await anchorToWitness(wo.fw, wo.A.admin, 'orgA', local, wit.publicKeyPem) as any;
  const receipt = r.receipt ?? r;
  assert.equal(verifyReceipt(receipt, wit.publicKeyPem), true);
  assert.equal(verifyReceipt(receipt, other.publicKeyPem), false, 'pinned to another witness key');
  assert.equal(verifyReceipt({ ...receipt, witness: other.id }, wit.publicKeyPem), false, 'the witness id is inside the signed body');
  const { publicKey } = generateKeyPairSync('ed25519');
  assert.equal(verifyReceipt(receipt, publicKey.export({ type: 'spki', format: 'pem' }).toString()), false);
});

test('G04: the webhook notifier backs off exponentially between retries (no retry storm)', async () => {
  const at: number[] = [];
  const fetchImpl = (async () => { at.push(performance.now()); return new Response('busy', { status: 503 }); }) as typeof fetch;
  const n = new WebhookNotifier({ url: 'http://127.0.0.1:9/hook', secret: 'webhook-secret-0123456789', orgId: 'orgA', attempts: 3, backoffMs: 40, fetchImpl });
  const res = await n.notify(releaseApproval({ approval: { id: 'apr_0123456789abcdef', orgId: 'orgA', agentId: 'a', tool: 'issue_refund', status: 'PENDING', expiresAt: T0, summary: { risk: 'LOW', reasons: [] } } as any, kind: 'financial' }, T0));
  assert.equal(res.delivered, false); assert.equal(at.length, 3);
  assert.ok(at[1] - at[0] >= 35, `first back-off ${at[1] - at[0]} ms`);
  assert.ok(at[2] - at[1] >= 75, `second back-off ${at[2] - at[1]} ms (doubled)`);
});

/* ---- second mutation run (2026-12-05): X13, X16, X18, X21 ---- */
import { verifyProvider } from '../../src/provider/verify.ts';
const codesOf = (r: any) => [...(r.findings ?? []).map((f: any) => f.code), ...(r.reasons ?? [])].join(' ');

test('X13: with piiOutbound=block, personal data in an outbound message is BLOCKED with DLP_PII_OUTBOUND and never sent', async () => {
  const w = world(); const s = w.session();
  w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'approve', piiOutbound: 'block', terms: [] }, 0);
  const r: any = await w.call(s.id, 'send_email', { to: 'ops@example.com', subject: 'record', body: 'Customer SSN 219-09-9999, card 4111 1111 1111 1111' });
  assert.notEqual(r.status, 'EXECUTED'); assert.match(codesOf(r), /DLP_PII_OUTBOUND/);
  assert.equal(w.mail.calls.filter((c: any) => c.tool === 'send_email' || c[0] === 'send_email').length, 0);
});

test('X16: an expired session authorizes nothing and says why (SESSION_EXPIRED)', async () => {
  const w = world(); const s = w.session();
  w.clock.t += 2 * 3_600_000;                                                        // past the default 1 h session lifetime
  const r: any = await w.call(s.id, 'get_customer', { id: 1 });
  assert.notEqual(r.status, 'EXECUTED'); assert.match(codesOf(r), /SESSION_EXPIRED/);
  assert.equal(w.crm.calls.length, 0);
});

test('X18 (layer): a token issued before an agent-key rotation is refused at execute (epoch changed)', async () => {
  const w = world(); const s = w.session();
  const a: any = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args: { customer_id: 7, amount: 5 }, idempotencyKey: 'x18', requestId: 'rq-x18-epoch' });
  assert.equal(a.status, 'AUTHORIZED');
  w.fw.rotateAgentKey(w.A.admin, 'orgA', w.agentId);
  const r: any = await w.fw.execute(a.execToken, { customer_id: 7, amount: 5 });
  assert.equal(r.status, 'DENIED'); assert.equal(w.pay.calls.length, 0);
});

test('X21: a provider that deduplicates sequential retries but races concurrent ones is NOT verified P2', async () => {
  let effects = 0; const seen = new Map<string, unknown>();
  const racy: any = { name: 'pay', mode: 'live', validateResult: () => true, async execute(_t: string, _a: any, ctx: any) {
    const k = ctx.stableIdempotencyKey; if (k && seen.has(k)) return seen.get(k);
    await new Promise((r) => setTimeout(r, 5));                                       // check-then-act gap: concurrent calls all pass the check
    effects++; const res = { applied: true }; if (k) seen.set(k, res); return res; } };
  const rep = await verifyProvider(racy, 'issue_refund', (i: number) => ({ customer_id: 7, amount: 5 + i }) as any, { effects: () => effects });
  const c = rep.checks.find((x: any) => x.name === 'P2.concurrent-identical')!;
  assert.equal(c.passed, false, c.detail); assert.equal(rep.checks.find((x: any) => x.name === 'P2.same-key-same-body')!.passed, true);
  assert.notEqual(rep.verifiedClass, 'P2'); assert.notEqual(rep.verifiedClass, 'P1');
});
