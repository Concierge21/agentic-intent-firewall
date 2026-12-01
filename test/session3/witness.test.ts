// Session 3, Priority 5 (criterion 15): external checkpoint witness. Separate key, separate log, separate process.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { Witness, verifyReceipt, verifyWitnessLog } from '../../src/witness/witness.ts';
import { anchorToWitness, verifyWithWitness } from '../../src/witness/anchor.ts';
import { hashOf, hmacHex } from '../../src/crypto.ts';
import { world, SECRET } from '../helpers.ts';

const mk = () => mkdtempSync(join(tmpdir(), 'aif-wit-'));
const local = (w: Witness) => async (cp: any) => w.submit(cp);
async function anchored(n = 3) {
  const wo = world(); const wit = new Witness(mk()); const s = wo.session();
  for (let i = 0; i < n; i++) { await wo.refund(s.id, 3 + i); const r = await anchorToWitness(wo.fw, wo.A.admin, 'orgA', local(wit), wit.publicKeyPem); assert.equal(r.ok, true); }
  return { ...wo, wit };
}
/** An attacker who holds AIF's storage AND its signing key: truncates the audit and re-signs nothing else (the prefix stays valid). */
function truncateWithKey(fw: any, org: string, keep: number) { fw.audit.chains.get(org).splice(keep); }

test('normal operation: checkpoints are witnessed, receipts verify with the PUBLIC key only, cross-verification is clean', async () => {
  const { fw, A, wit } = await anchored(3);
  const v = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.deepEqual(v.problems, []); assert.equal(v.ok, true);
  const receipts = fw.witnessReceipts(A.auditor, 'orgA'); assert.equal(receipts.length, 3);
  assert.ok(receipts.every((r) => verifyReceipt(r, wit.publicKeyPem)));
  assert.ok(v.unanchoredEntries >= 0, 'entries after the last witnessed checkpoint are reported, not hidden');
});

test('an attacker holding AIF storage AND keys truncates the audit: the local chain still verifies, the witness does not', async () => {
  const { fw, A, wit } = await anchored(3);
  const len = fw.audit.query('orgA').length;
  truncateWithKey(fw, 'orgA', Math.floor(len / 2));
  assert.equal(fw.audit.verify('orgA').ok, true, 'a truncated prefix is a valid chain: local verification alone cannot see it');
  const v = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.equal(v.ok, false); assert.match(v.problems.join(' '), /AIF_TRUNCATED_OR_ROLLED_BACK/);
});

test('an attacker with AIF keys rewrites a witnessed entry and re-signs the whole chain: detected as rewritten history', async () => {
  const { fw, A, wit } = await anchored(2);
  const chain = (fw as any).audit.chains.get('orgA');
  // re-sign from entry 3 onward with the real key, as a key-holding administrator could
  let prev = chain[2].prevHash;
  for (let i = 2; i < chain.length; i++) {
    const { hash, sig, ...body } = chain[i];
    const nb = { ...body, prevHash: prev, data: i === 2 ? { ...body.data, tampered: true } : body.data };
    const h = hashOf(nb); chain[i] = { ...nb, hash: h, sig: hmacHex(SECRET, h) }; prev = h;
  }
  assert.equal(fw.audit.verify('orgA').ok, true, 'the re-signed chain verifies locally');
  const v = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.match(v.problems.join(' '), /AIF_HISTORY_REWRITTEN/);
});

test('witness-side tampering: a deleted, altered or rolled-back witness log is detected from the receipts AIF holds', async () => {
  const { fw, A, wit } = await anchored(3);
  const log = wit.fullLog();
  assert.match(verifyWitnessLog(log.filter((e) => e.wseq !== 1)).join(' '), /WITNESS_LOG_GAP|BROKEN_LINK/);
  assert.match(verifyWitnessLog(log.map((e) => (e.wseq === 1 ? { ...e, subject: { ...e.subject, hash: 'f'.repeat(64) } } : e))).join(' '), /WITNESS_LOG_ALTERED/);
  const v = verifyWithWitness(fw, A.auditor, 'orgA', log.slice(0, 1), wit.publicKeyPem);
  assert.match(v.problems.join(' '), /WITNESS_LOG_ROLLED_BACK/);
  // the witness itself refuses to start from a damaged log
  const dir = mk(); const w2 = new Witness(dir); await anchorToWitness(fw, A.admin, 'orgA', local(w2), w2.publicKeyPem); await anchorToWitness(fw, A.admin, 'orgA', local(w2), w2.publicKeyPem);
  const lines = readFileSync(join(dir, 'witness.log'), 'utf8').split('\n').filter(Boolean); writeFileSync(join(dir, 'witness.log'), lines.slice(1).join('\n') + '\n');
  assert.throws(() => new Witness(dir), /WITNESS_LOG_INVALID/);
});

test('replay protection, monotonic sequence, fork refusal', async () => {
  const { fw, A, wit } = await anchored(2);
  const before = wit.fullLog().length;
  const last = wit.fullLog().at(-1)!.subject;
  const again = wit.submit(last); assert.equal(again.ok, true); assert.equal((again as any).replay, true);
  assert.equal(wit.fullLog().length, before, 'a replayed submission adds nothing');
  const older = wit.fullLog()[0].subject;
  const back = wit.submit({ ...older, seq: older.seq, hash: older.hash });
  assert.equal(back.ok, true, 'resubmitting an older checkpoint unchanged is an idempotent replay');
  const roll = wit.submit({ ...older, seq: Math.max(0, last.seq - 1), hash: 'a'.repeat(64) });
  assert.equal(roll.ok, false); assert.match((roll as any).code, /ROLLBACK|FORK/);
  const fork = wit.submit({ ...last, hash: 'b'.repeat(64) }); assert.equal((fork as any).code, 'FORK');
  const v = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.match(v.problems.join(' '), /WITNESS_REFUSED_SUBMISSION/, 'refused submissions are surfaced, not swallowed');
});

test('forged receipts and witness key substitution are rejected', async () => {
  const { fw, A, wit } = await anchored(1);
  const r = fw.witnessReceipts(A.auditor, 'orgA')[0];
  assert.equal(verifyReceipt({ ...r, hash: 'c'.repeat(64) }, wit.publicKeyPem), false);
  const other = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
  assert.equal(verifyReceipt(r, other), false, 'a receipt only verifies under the pinned witness key');
  const evil = new Witness(mk());   // an attacker-run "witness" with its own key
  const res = await anchorToWitness(fw, A.admin, 'orgA', local(evil), wit.publicKeyPem);
  assert.equal(res.ok, false); assert.equal((res as any).code, 'WITNESS_RECEIPT_INVALID');
  assert.throws(() => fw.recordWitnessEvent(A.auditor, 'orgA', { outcome: 'X' }), { code: 'FORBIDDEN' });
});

test('recovery: an unreachable witness is recorded and AIF keeps working; the next anchor restores continuity', async () => {
  const { fw, A, wit, session, refund } = await anchored(1);
  const down = async () => { throw new Error('ECONNREFUSED'); };
  const r = await anchorToWitness(fw, A.admin, 'orgA', down, wit.publicKeyPem);
  assert.equal(r.ok, false); assert.equal((r as any).code, 'WITNESS_UNREACHABLE');
  const s = session(); assert.equal((await refund(s.id, 9)).status, 'EXECUTED', 'enforcement does not depend on the witness being up');
  const v1 = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.ok(v1.unanchoredEntries > 0, 'the unanchored tail is reported');
  assert.equal((await anchorToWitness(fw, A.admin, 'orgA', local(wit), wit.publicKeyPem)).ok, true);
  const v2 = verifyWithWitness(fw, A.auditor, 'orgA', wit.fullLog(), wit.publicKeyPem);
  assert.deepEqual(v2.problems, []); assert.ok(v2.unanchoredEntries < v1.unanchoredEntries);
});

test('separate process: the witness runs as its own process with its own key and directory; AIF anchors over HTTP', async () => {
  const dir = mk(); const port = 19000 + Math.floor(Math.random() * 500);
  const p = spawn(process.execPath, [join(import.meta.dirname, '../../src/witness/server-main.ts'), dir, String(port)], { stdio: ['ignore', 'ignore', 'pipe'] });
  try {
    await new Promise<void>((ok, err) => { p.stderr.on('data', (d) => { if (String(d).includes('listening')) ok(); }); setTimeout(() => err(new Error('witness did not start')), 15000); });
    const base = `http://127.0.0.1:${port}`;
    const { pem } = await (await fetch(`${base}/v1/public-key`)).json() as any;
    const submit = async (cp: any) => (await fetch(`${base}/v1/checkpoints`, { method: 'POST', body: JSON.stringify(cp) })).json() as any;
    const w = world(); const s = w.session(); await w.refund(s.id, 4);
    assert.equal((await anchorToWitness(w.fw, w.A.admin, 'orgA', submit, pem)).ok, true);
    await w.refund(s.id, 5);
    assert.equal((await anchorToWitness(w.fw, w.A.admin, 'orgA', submit, pem)).ok, true);
    const log = ((await (await fetch(`${base}/v1/log`)).json()) as any).entries;
    assert.deepEqual(verifyWithWitness(w.fw, w.A.auditor, 'orgA', log, pem).problems, []);
    // the witness private key never leaves the witness directory, and the AIF side never had it
    assert.ok(readFileSync(join(dir, 'witness-key.pem'), 'utf8').includes('PRIVATE KEY'));
    assert.ok(!JSON.stringify(w.fw.audit.query('orgA')).includes('PRIVATE KEY'));
  } finally { p.kill(); }
});
