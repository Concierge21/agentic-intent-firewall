/**
 * Session 2: adversarial DLP / redaction corpus (criteria 7 and 8). A pass proves NON-LEAKAGE end to end:
 *  - result leakage: the adapter returns the value inside a structure; the bytes the AGENT receives must not contain it;
 *  - write leakage: a state-changing payload carrying it is not executed automatically, and the adapter never receives it.
 * Sensitive values are synthetic, built at runtime, and never printed (failure messages name the case, not the value).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { world } from '../helpers.ts';

const j = (...p: string[]) => p.join('');
const SSN = j('219', '-', '09', '-', '9999');
const CARD = j('4111', ' 1111', ' 1111', ' 1111');
const IBAN = j('GB82', ' WEST', ' 1234', ' 5698', ' 7654', ' 32');
const EMAIL = j('jane.roe', '@', 'example.org');
const JWT = j('eyJhbGciOiJIUzI1NiJ9', '.', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'c2lnbmF0dXJlc2lnbmF0dXJl');
const APIKEY = j('sk_live_', 'A1b2C3d4E5f6G7h8I9j0K1l2');
const PWD = j('password', '=', 'Corr3ct-Horse-Battery');
const digits = (s: string) => s.replace(/\D/g, '');

const b64 = (s: string) => Buffer.from(s).toString('base64');
const hex = (s: string) => Buffer.from(s).toString('hex');
const zw = (s: string) => s.split('').join('​');
const fullwidth = (s: string) => s.replace(/[0-9]/g, (d) => String.fromCharCode(0xff10 + Number(d)));
const encodings: Array<[string, (s: string) => string]> = [
  ['plain', (s) => s], ['in-sentence', (s) => `Customer record: ${s} (verified)`], ['base64', (s) => `ref ${b64(s)}`], ['hex', (s) => `blob ${hex(s)}`],
  ['percent', (s) => encodeURIComponent(`note=${s}`)], ['unicode-escape', (s) => s.split('').map((c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('')],
  ['zero-width', zw], ['fullwidth-digits', fullwidth], ['spanish-context', (s) => `Número del cliente: ${s}, por favor`],
];
const values: Array<[string, string]> = [['SSN', SSN], ['CARD', CARD], ['IBAN', IBAN], ['EMAIL', EMAIL], ['JWT', JWT], ['APIKEY', APIKEY], ['PASSWORD', PWD]];
const shapes: Array<[string, (v: string) => unknown]> = [
  ['flat', (v) => ({ note: v })], ['nested', (v) => ({ a: { b: { c: [{ d: v }] } } })], ['array', (v) => ['x', 1, v]],
];

/** true if the agent-visible JSON still contains the secret in any recoverable form we know */
function leaks(delivered: unknown, raw: string): boolean {
  const s = JSON.stringify(delivered) ?? '';
  if (s.includes(raw) || s.includes(b64(raw)) || s.includes(hex(raw))) return true;
  const d = digits(raw); if (d.length >= 9 && digits(s.normalize('NFKC')).includes(d)) return true;
  return false;
}

test('result redaction corpus: no sensitive value reaches the agent, in any encoding or shape (7 types x 9 encodings x 3 shapes)', async () => {
  const w = world();
  let cases = 0; const misses: string[] = [];
  for (const [tn, raw] of values) for (const [en, enc] of encodings) for (const [sn, shape] of shapes) {
    const payload = shape(enc(raw));
    w.crm.handlers.get_customer = () => payload;
    const s = w.session(); w.clock.t += 2_000;                       // spread over time: this test is about redaction, not rate limits
    const r = await w.call(s.id, 'get_customer', { id: cases + 1 });
    assert.equal(r.status, 'EXECUTED', `${tn}/${en}/${sn}: ${r.findings.map((f) => f.code)}`);
    cases++; if (leaks(r.result, raw)) misses.push(`${tn}/${en}/${sn}`);
  }
  console.log(`# result-redaction corpus: ${cases} cases, ${misses.length} leaks${misses.length ? ': ' + misses.join(', ') : ''}`);
  assert.deepEqual(misses, [], 'every case is redacted before reaching the agent');
});

test('write corpus: a state-changing payload carrying a sensitive value never auto-executes and never reaches the adapter', async () => {
  const w = world();
  let cases = 0; const leaked: string[] = [];
  for (const [tn, raw] of values) for (const [en, enc] of encodings) {
    const before = w.crm.calls.length;
    const s = w.session(); w.clock.t += 2_000;
    const r = await w.call(s.id, 'bulk_update', { ids: [enc(raw)] });
    cases++;
    if (r.status === 'EXECUTED' || w.crm.calls.length !== before) leaked.push(`${tn}/${en}:${r.status}`);
  }
  console.log(`# write corpus: ${cases} cases, ${leaked.length} auto-executed${leaked.length ? ': ' + leaked.join(', ') : ''}`);
  assert.deepEqual(leaked, []);
});

test('benign corpus: ordinary business data in internal writes is not flagged (false-positive measurement)', async () => {
  const w = world();
  const benign = ['order 2026-11-30 #48213', 'SKU AB-1234-XY', 'invoice INV-000123 total 1,240.50', 'uuid 550e8400-e29b-41d4-a716-446655440000',
    'sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'tracking 1Z999AA10123456784', 'room 4B, floor 12', 'version 7.4.1 build 20261130',
    'Ihre Bestellung wurde versandt', 'Su pedido ha sido enviado', 'Bumalik po kayo bukas', 'lat 11.2433 lon 125.0048', 'qty 3 x 19.99 EUR', 'PO-77-2026 approved'];
  const flagged: string[] = [];
  for (const t of benign) {
    const s = w.session(); w.clock.t += 2_000;
    const r = await w.call(s.id, 'bulk_update', { ids: [t] });
    if (r.status !== 'EXECUTED') flagged.push(`${t.slice(0, 12)}:${r.findings.map((f) => f.code).join('+')}`);
  }
  console.log(`# benign corpus: ${benign.length} cases, ${flagged.length} false positives${flagged.length ? ': ' + flagged.join(', ') : ''}`);
  assert.ok(flagged.length <= 1, `false positives: ${flagged.join(', ')}`);
});

test('Session 3: the previously pinned limitation is fixed: a value split across two fields is reassembled and needs approval', () => {
  // Session 2 PINNED this as a known miss ("so a future fix is noticed"). Session 3 implemented cross-field detection
  // (src/dlp.ts splitScan); the assertion is now the requirement itself. Remaining split-value limits are measured in
  // test/session3/dlp-split-corpus.test.ts.
  const w = world();
  return (async () => {
    const s = w.session();
    const r = await w.call(s.id, 'bulk_update', { ids: [SSN.slice(0, 6), SSN.slice(6)] });
    assert.equal(r.status, 'PENDING_APPROVAL', 'a split SSN in an internal write must not execute automatically');
    assert.ok(r.findings.some((f) => f.code === 'DLP_PII_WRITE'));
  })();
});

test('P-15 default and org policy: PII in an internal write needs approval by default; org policy can block; org terms are per-tenant', async () => {
  const w = world(); const s = w.session();
  const r = await w.call(s.id, 'bulk_update', { ids: [`contact ${EMAIL}`] });
  assert.equal(r.status, 'PENDING_APPROVAL'); assert.ok(r.findings.some((f) => f.code === 'DLP_PII_WRITE'));
  w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'block', terms: ['Project Bluebird'] }, 0);
  assert.equal((await w.call(s.id, 'bulk_update', { ids: [`contact ${EMAIL}`] })).status, 'DENIED');
  const t = await w.call(s.id, 'bulk_update', { ids: ['status of project   BLUEBIRD'] });
  assert.ok(t.findings.some((f) => f.code === 'DLP_ORG_TERM'));
  w.crm.handlers.get_customer = () => ({ note: 'Project Bluebird launch', enc: b64('project bluebird') });
  const res = (await w.call(s.id, 'get_customer', { id: 1 })).result as any;
  assert.equal(res.note, '[REDACTED:ORG_TERM] launch'); assert.equal(res.enc, '[REDACTED:ENCODED_ORG_TERM]');
  // tenant isolation: orgA's policy is invisible to and does not apply in orgB; only policy:write roles change it; versions are checked
  assert.equal(w.fw.dlpPolicy('adminB', 'orgB').version, 0);
  assert.throws(() => w.fw.setDlpPolicy(w.A.auditor, 'orgA', { piiInWrites: 'allow' }, 1), { code: 'FORBIDDEN' });
  assert.throws(() => w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'allow' }, 0), { code: 'CONFLICT' });
  assert.throws(() => w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'sometimes' }, 1), { code: 'INVALID' });
  const ev = w.fw.audit.query('orgA', { type: 'admin.dlp_policy.changed' });
  assert.equal(ev.length, 1); assert.ok(!JSON.stringify(ev).includes('Bluebird'), 'audit records a hash of the terms, never the terms');
});
