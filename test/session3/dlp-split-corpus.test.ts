/**
 * Session 3, Priority 3 (criteria 7 and 8): values split across fields, normalization bypasses, large and malformed
 * payloads, organization isolation, and MEASURED false-negative and false-positive rates.
 *
 * All sensitive values are synthetic (well-known test numbers / fabricated), assembled at runtime and never printed: failure
 * messages and diagnostics name the case, never the value. The corpus is the implementing agent's own; it is NOT an
 * independent corpus, and its results are not a claim of zero leakage in general.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedAdapter } from '../../src/index.ts';
import { scanValue, redactValue, SPLIT_MAX_LEAVES } from '../../src/dlp.ts';
import { world } from '../helpers.ts';

const j = (...p: string[]) => p.join('');
const VALUES: Record<string, string[]> = {
  SSN: [j('219', '-', '09', '-', '9999'), j('078', '-', '05', '-', '1120'), j('457', '-', '55', '-', '5462')],
  CREDIT_CARD: [j('4111', '1111', '1111', '1111'), j('5555', '5555', '5555', '4444'), j('3782', '822463', '10005'), j('6011', '1111', '1111', '1117')],
  IBAN: [j('GB82', 'WEST', '1234', '5698', '7654', '32'), j('DE89', '3704', '0044', '0532', '0130', '00')],
  EMAIL: [j('jane.roe', '@', 'example.org'), j('a.tester', '@', 'mail.example.com')],
  API_SECRET: [j('sk_live_', 'A1b2C3d4E5f6G7h8I9j0K1l2'), j('AKIA', 'IOSFODNN7EXAMPLE')],
};
const ZW = '​';
const fullwidth = (s: string) => s.replace(/[0-9]/g, (d) => String.fromCharCode(0xff10 + Number(d)));

/** Splits a value into n roughly equal fragments. */
function frag(v: string, n: number): string[] { const out: string[] = []; const k = Math.ceil(v.length / n); for (let i = 0; i < v.length; i += k) out.push(v.slice(i, i + k)); return out; }

type Shape = (parts: string[]) => unknown;
/** SUPPORTED shapes: adjacency in serialized order, 2..4 fragments, separators '', ' ', '-', '.'. Expected: detected. */
const SUPPORTED: Record<string, { n: number; sep?: string; shape: Shape; map?: (p: string) => string }> = {
  'adjacent object fields (2)': { n: 2, shape: (p) => ({ a: p[0], b: p[1] }) },
  'adjacent object fields (3)': { n: 3, shape: (p) => ({ a: p[0], b: p[1], c: p[2] }) },
  'adjacent object fields (4)': { n: 4, shape: (p) => ({ a: p[0], b: p[1], c: p[2], d: p[3] }) },
  'array elements (3)': { n: 3, shape: (p) => ({ ids: p }) },
  'nested objects across levels': { n: 3, shape: (p) => ({ x: { y: { z: p[0] } }, w: p[1], v: [{ u: p[2] }] }) },
  'mixed benign before and after': { n: 2, shape: (p) => ({ order: 'ORD-77', qty: 3, a: p[0], b: p[1], city: 'Leeds', note: 'thanks' }) },
  'fragments with zero-width characters': { n: 2, shape: (p) => ({ a: p[0], b: p[1] }), map: (s) => s.split('').join(ZW) },
  'fragments with fullwidth digits': { n: 2, shape: (p) => ({ a: p[0], b: p[1] }), map: fullwidth },
  'fragments with surrounding whitespace': { n: 2, shape: (p) => ({ a: ` ${p[0]}`, b: `${p[1]} ` }) },
};
/** UNSUPPORTED shapes: measured and documented as false negatives (not hidden). */
const UNSUPPORTED: Record<string, Shape> = {
  'integer fragments (digits sent as numbers)': (p) => ({ a: Number(p[0].replace(/\D/g, '')), b: Number(p[1].replace(/\D/g, '')) }),
  'reordered fragments': (p) => ({ b: p[1], a: p[0] }),
  'interleaved with a benign field': (p) => ({ a: p[0], noise: 'n/a', b: p[1] }),
  'five or more fragments': (p) => ({ ...Object.fromEntries(frag(p.join(''), 6).map((x, i) => [`f${i}`, x])) }),
  "joined with '/' separator": (p) => ({ a: p[0] + '/', b: p[1] }),
  'escaped fragment (\\uXXXX in one field)': (p) => ({ a: p[0].split('').map((c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join(''), b: p[1] }),
};
const typesOf = (v: unknown) => Object.keys(scanValue(v).counts);
const leaks = (v: unknown, value: string) => { const out = JSON.stringify(redactValue(v).value); const d = value.replace(/[^A-Za-z0-9]/g, ''); return out.includes(value) || (d.length >= 9 && out.replace(/[^A-Za-z0-9]/g, '').includes(d)); };

test('split-value corpus: every supported shape is detected (scan) and fully redacted (result), per type; unsupported shapes are measured', (t) => {
  const missed: string[] = []; const leaked: string[] = []; let cases = 0;
  const fn: Record<string, { cases: number; missed: number }> = {};
  for (const [type, vals] of Object.entries(VALUES)) for (const [vi, v] of vals.entries()) {
    for (const [name, sh] of Object.entries(SUPPORTED)) {
      cases++;
      const parts = frag(v, sh.n).map(sh.map ?? ((x) => x));
      const payload = sh.shape(parts);
      if (!typesOf(payload).length) missed.push(`${type}#${vi} ${name}`);
      if (leaks(payload, v)) leaked.push(`${type}#${vi} ${name}`);
    }
    for (const [name, sh] of Object.entries(UNSUPPORTED)) {
      const r = (fn[name] ??= { cases: 0, missed: 0 }); r.cases++;
      if (!typesOf(sh(frag(v, 2)))) r.missed++; else if (!typesOf(sh(frag(v, 2))).length) r.missed++;
    }
  }
  t.diagnostic(`split corpus (supported shapes): ${cases} cases, ${missed.length} not detected, ${leaked.length} leaked through result redaction`);
  for (const [name, r] of Object.entries(fn)) t.diagnostic(`UNSUPPORTED shape "${name}": ${r.missed}/${r.cases} not detected (documented limitation)`);
  assert.deepEqual(missed, [], 'supported split shapes must be detected');
  assert.deepEqual(leaked, [], 'supported split shapes must not survive result redaction');
});

test('end to end: split PII in an internal write needs approval; split secrets/PII outbound are blocked; split results reach the agent redacted', async () => {
  const w = world(); const s = w.session();
  const ssn = VALUES.SSN[0]; const card = VALUES.CREDIT_CARD[0]; const key = VALUES.API_SECRET[0];
  const write = await w.call(s.id, 'bulk_update', { ids: frag(ssn, 3) });
  assert.equal(write.status, 'PENDING_APPROVAL'); assert.ok(write.findings.some((f) => f.code === 'DLP_PII_WRITE'));
  const secretWrite = await w.call(s.id, 'bulk_update', { ids: frag(key, 2) });
  assert.notEqual(secretWrite.status, 'EXECUTED', 'a split secret in a write never executes automatically');
  const out = await w.call(s.id, 'send_email', { to: 'ops@acme.com', subject: frag(card, 2)[0], body: frag(card, 2)[1] });
  assert.notEqual(out.status, 'EXECUTED', 'a card split across subject and body is not sent');
  // the adapter never saw any of them
  assert.equal(w.mail.calls?.length ?? 0, 0);
  // results: the provider returns the value split across fields; the agent receives the fragments redacted
  w.fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: () => ({ id: 7, card_a: frag(card, 2)[0], card_b: frag(card, 2)[1], name: 'Ada' }) }));
  const r = await w.call(s.id, 'get_customer', { id: 7 });
  assert.equal(r.status, 'EXECUTED');
  const txt = JSON.stringify(r.result);
  assert.ok(!txt.replace(/\D/g, '').includes(card), 'the split card does not reach the agent'); assert.match(txt, /REDACTED:SPLIT_CREDIT_CARD/);
  assert.equal((r.result as any).name, 'Ada', 'structure and benign fields are preserved');
});

test('large payloads: beyond the analysis bound the payload is treated as sensitive (fail closed), never silently passed', async () => {
  const big = Array.from({ length: SPLIT_MAX_LEAVES + 50 }, (_, i) => `item-${i}`);
  assert.ok(Object.keys(scanValue({ rows: big }).counts).includes('SPLIT_SCAN_INCOMPLETE'));
  const w = world(); const s = w.session();
  const r = await w.call(s.id, 'bulk_update', { ids: big });
  assert.notEqual(r.status, 'EXECUTED', 'a payload too large to analyse completely does not execute automatically');
  // a split value at the END of a payload within the bound is still found
  const within = Array.from({ length: 3000 }, (_, i) => `row-${i}`).concat(frag(VALUES.SSN[1], 3));
  assert.ok(typesOf({ rows: within }).includes('SPLIT_SSN'));
});

test('malformed and hostile structures do not crash inspection and do not leak', () => {
  const deep: any = {}; let cur = deep; for (let i = 0; i < 40; i++) { cur.n = {}; cur = cur.n; } cur.v = VALUES.SSN[0];
  assert.doesNotThrow(() => scanValue(deep));
  assert.ok(!JSON.stringify(redactValue(deep).value).includes(VALUES.SSN[0]), 'deep nesting is cut off (DEPTH), not passed through');
  for (const odd of [null, undefined, 0, -1, 1.5, NaN, '', [], {}, [[[]]], { '': '' }, '\u0000\u0001', '\ud800', 'x'.repeat(200_000)]) assert.doesNotThrow(() => { scanValue(odd); redactValue(odd); });
});

test('organization isolation: one org\'s DLP policy and terms neither apply to nor are visible from another org', async () => {
  const w = world();
  w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'block', piiOutbound: 'block', terms: ['Project Kestrel'] }, 0);
  assert.throws(() => w.fw.setDlpPolicy('adminB', 'orgA', { piiInWrites: 'allow' }, 1), (e: any) => ['FORBIDDEN', 'NOT_FOUND'].includes(e.code));
  assert.throws(() => w.fw.dlpPolicy('adminB', 'orgA'), (e: any) => ['FORBIDDEN', 'NOT_FOUND'].includes(e.code));
  assert.deepEqual(w.fw.dlpPolicy('adminB', 'orgB').policy.terms ?? [], [], "org B does not inherit org A's terms");
  // the redaction of org A's term in org A's results
  w.fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: () => ({ note: 'Project Kestrel launch' }) }));
  const s = w.session(); const r = await w.call(s.id, 'get_customer', { id: 1 });
  assert.ok(!JSON.stringify(r.result).includes('Kestrel'));
  // audit records only a hash of the terms, never the terms
  assert.ok(!JSON.stringify(w.fw.audit.query('orgA')).includes('Kestrel'));
});

/* ---------------- false positives: an expanded, realistic benign corpus ---------------- */
function rng(seed: number) { let x = seed >>> 0; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 2 ** 32; }; }
function benignCorpus(n: number): Array<{ kind: string; v: unknown }> {
  const r = rng(20261201); const int = (a: number, b: number) => a + Math.floor(r() * (b - a + 1)); const pad = (x: number, w: number) => String(x).padStart(w, '0');
  const pick = <T,>(a: T[]) => a[int(0, a.length - 1)];
  const words = ['alpha', 'blue', 'cedar', 'delta', 'ember', 'falcon', 'garnet', 'harbor', 'iris', 'juniper', 'kilo', 'lumen'];
  const kinds: Array<[string, () => unknown]> = [
    ['order', () => ({ order: `ORD-${int(10000, 99999)}`, sku: `${pick(words).toUpperCase()}-${int(100, 999)}`, qty: int(1, 40), price: (int(100, 99999) / 100), currency: pick(['EUR', 'GBP', 'USD']) })],
    ['date split', () => ({ year: int(1990, 2030), month: pad(int(1, 12), 2), day: pad(int(1, 28), 2), hour: pad(int(0, 23), 2), minute: pad(int(0, 59), 2) })],
    ['phone split 3-3-4', () => ({ area: pad(int(200, 989), 3), exchange: pad(int(200, 999), 3), line: pad(int(0, 9999), 4) })],
    ['address', () => ({ number: int(1, 400), street: `${pick(words)} road`, postcode: `${int(10000, 99999)}`, country: pick(['DE', 'FR', 'GB', 'PH', 'US']) })],
    ['version array', () => ({ version: [int(0, 20), int(0, 40), int(0, 200)], build: int(1000, 9999) })],
    ['coordinates', () => ({ lat: int(-90000, 90000) / 1000, lon: int(-180000, 180000) / 1000, alt: int(0, 4000) })],
    ['invoice lines', () => ({ invoice: `INV-${int(2020, 2026)}-${pad(int(1, 9999), 4)}`, lines: Array.from({ length: int(1, 5) }, () => ({ item: pick(words), qty: int(1, 9), unit: int(100, 9999) })) })],
    ['numeric table (4-digit cells)', () => ({ rows: Array.from({ length: 4 }, () => Array.from({ length: 4 }, () => int(1000, 9999))) })],
    ['years list', () => ({ years: Array.from({ length: 5 }, () => int(1990, 2030)) })],
    ['tracking', () => ({ carrier: pick(['DHL', 'UPS', 'LBC']), tracking: `${pick(['JD', '1Z', 'LB'])}${int(100000000, 999999999)}`, weightKg: int(1, 300) / 10 })],
    ['hash/uuid', () => { const h = (n: number) => Array.from({ length: n }, () => '0123456789abcdef'[int(0, 15)]).join(''); return { sha: h(64), uuid: `${h(8)}-${h(4)}-4${h(3)}-a${h(3)}-${h(12)}` }; }],
    // digit-only hyphenated identifiers exercise the PRE-EXISTING direct card detector (Luhn passes ~10% of random digits)
    ['digit-only hyphenated ids', () => ({ ref: `${pad(int(0, 99999999), 8)}-${pad(int(0, 9999), 4)}-${pad(int(0, 9999), 4)}` })],
    ['split strings (phone/date as text)', () => ({ cc: '+' + int(1, 99), area: pad(int(200, 989), 3), exch: pad(int(200, 999), 3), line: pad(int(0, 9999), 4), dd: pad(int(1, 28), 2), mm: pad(int(1, 12), 2), yyyy: String(int(1990, 2030)) })],
    ['prose fields', () => ({ title: `${pick(words)} ${pick(words)} update`, body: `Meeting at ${int(1, 12)}pm about the ${pick(words)} rollout; ${int(2, 9)} items pending.`, tags: [pick(words), pick(words)] })],
    ['measurements split', () => ({ w: int(100, 999), h: int(10, 99), d: int(1000, 9999), unit: 'mm' })],
    ['money split', () => ({ euros: int(0, 9999), cents: pad(int(0, 99), 2), fee: int(0, 999) })],
  ];
  const out: Array<{ kind: string; v: unknown }> = [];
  for (let i = 0; i < n; i++) { const [kind, mk] = kinds[i % kinds.length]; out.push({ kind, v: mk() }); }
  return out;
}

test('false positives on an expanded benign corpus (3200 structured records, 16 kinds): measured and bounded', (t) => {
  const corpus = benignCorpus(3200); const byKind: Record<string, { n: number; fp: number; types: Set<string> }> = {};
  let fp = 0, redactedFp = 0;
  for (const { kind, v } of corpus) {
    const k = (byKind[kind] ??= { n: 0, fp: 0, types: new Set() }); k.n++;
    const types = typesOf(v);
    if (types.length) { fp++; k.fp++; types.forEach((x) => k.types.add(x)); }
    if (redactValue(v).redacted) redactedFp++;
  }
  t.diagnostic(`benign corpus: ${corpus.length} records, ${fp} flagged by outbound/write inspection (${(100 * fp / corpus.length).toFixed(2)}%), ${redactedFp} altered by result redaction`);
  for (const [kind, k] of Object.entries(byKind)) if (k.fp) t.diagnostic(`  false positives in "${kind}": ${k.fp}/${k.n} (${[...k.types].join(',')})`);
  assert.ok(fp / corpus.length <= 0.01, `false-positive rate above 1%: ${fp}/${corpus.length}`);
});
