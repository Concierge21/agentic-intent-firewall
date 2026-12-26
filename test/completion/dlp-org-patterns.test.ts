// Roadmap item 4 (criteria 7 and 8): the shapes of an organization's own numbers, and credentials cut into more than four pieces.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { countTerms, redactTerms, scanValue, splitScan, redactValue, termsOf, validateDlpPolicy } from '../../src/dlp.ts';
import { Inspector } from '../../src/agent-room/outbound.ts';
import { fakeSecret, world } from '../helpers.ts';
import { exposures } from '../support/audit-exposure.ts';
const codes = (r: any) => r.findings.map((f: any) => f.code);

test('an organization describes its own numbers; they are held on the way out, also encoded, and hidden in results', async () => {
  const w = world(); w.fw.setDlpPolicy(w.A.admin, 'orgA', { patterns: ['KD-######', '@@ ####-X'] }, 0); const s = w.session().id; const mail = (body: string) => w.call(s, 'send_email', { to: 'sam@acme.com', subject: 'x', body });
  for (const b of ['see KD-104711 please', 'kd-104711', 'K\u0414-104711'.replace('\u0414', 'D'), Buffer.from('customer KD-104711 owes').toString('base64'), 'ref AB 1234-x.']) assert.ok(codes(await mail(b)).includes('DLP_ORG_TERM'), b);
  const calm = world(); calm.fw.setDlpPolicy(calm.A.admin, 'orgA', { patterns: ['KD-######'] }, 0); for (const b of ['KD-10471', 'KD-1047112', 'XKD-104711', 'KD 104711']) assert.equal((await calm.call(calm.session().id, 'send_email', { to: 'sam@acme.com', subject: 'x', body: b })).status, 'EXECUTED', b);
  const q = world(); q.fw.setDlpPolicy(q.A.admin, 'orgA', { patterns: ['KD-######', '@@ ####-X'] }, 0); const sq = q.session().id;
  q.crm.handlers.get_customer = () => ({ id: 7, ref: 'KD-104711', name: 'Ada' }); const r = await q.call(sq, 'get_customer', { id: 7 }); assert.equal((r.result as any).ref, '[REDACTED:ORG_TERM]'); assert.equal((r.result as any).name, 'Ada'); for (const x of [w, q]) { assert.equal(x.fw.audit.verify('orgA').ok, true); assert.deepEqual(exposures(x.fw.audit.exportJsonl('orgA'), '104711'), [], 'the number is nowhere in the record'); } assert.deepEqual(q.fw.agentOutboundPermit(q.apiKey, sq).patterns, ['KD-######', '@@ ####-X']);
});
test('shapes that would find everything, or are no shapes, are refused; matching stays fast', () => {
  for (const p of [['####'], ['######'], ['KD-#'], ['KD-12345'], [' KD-####'], ['K\nD####'], [5], 'KD-####', Array(51).fill('KD-####')]) assert.throws(() => validateDlpPolicy({ patterns: p }), /patterns/, JSON.stringify(p)); assert.deepEqual(validateDlpPolicy({ terms: ['abc'] }), { piiInWrites: 'approve', piiOutbound: 'approve', terms: ['abc'] }, 'an older policy keeps its exact form');
  const t = termsOf(validateDlpPolicy({ patterns: ['(a+)+$-###', 'KD.######'] })); assert.equal(countTerms('(a+)+$-123', t), 1); assert.equal(countTerms('KDx104711', t), 0, 'a dot is a dot'); const t0 = performance.now(); countTerms('KD.10471'.repeat(20_000), termsOf(validateDlpPolicy({ patterns: Array.from({ length: 50 }, (_, i) => `KD.######${i}`) }))); assert.ok(performance.now() - t0 < 5000);
  assert.deepEqual(redactTerms({ 'KD.104711': 1 }, t).value, { '[REDACTED:ORG_TERM]': 1 });
});
test('the agent room looks again when the list changes, even when it stays the same length', () => {
  const i = new Inspector(); const a = termsOf({ terms: ['falcon'] }), b = termsOf({ terms: ['tundra'] }), text = 'about the tundra project and more'; assert.equal(i.text(text, a).text, text); assert.ok(!i.text(text, b).text.includes('tundra')); assert.ok(!i.text('call KD-104711 now', termsOf({ terms: [], patterns: ['KD-######'] })).text.includes('104711'));
});
test('a credential in five to forty pieces is found and removed; ordinary short fields are not', () => {
  const k = fakeSecret(); for (const n of [5, 8, 16, 32]) { const size = Math.ceil(k.length / n), parts = Array.from({ length: Math.ceil(k.length / size) }, (_, i) => k.slice(i * size, (i + 1) * size)); for (const v of [parts, { note: 'my key', a: parts }, parts.map((x) => ({ v: x })), Object.fromEntries(parts.map((x, i) => ['p' + i, x + ' ']))]) { assert.equal(scanValue(v).hasSecrets, true, `${n} ${JSON.stringify(v).slice(0, 80)}`); assert.ok(!Object.values(JSON.parse(JSON.stringify(redactValue(v).value))).flat(3).join('').includes(k)); } }
  for (const v of [{ a: 'risk_live_update', b: 'processing', c: 'completed2025' }, Array.from({ length: 200 }, (_, i) => 'item' + i), ['desk', 'test', 'order', 'mask_test', 'a1', 'b2', 'c3']]) assert.deepEqual(splitScan(v).types, {}, JSON.stringify(v).slice(0, 80));
});
