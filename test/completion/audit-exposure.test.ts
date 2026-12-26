// The check "this number is nowhere in the audit record" (test/support/audit-exposure.ts): it finds real leaks, and digits that random ids contain by chance are no leak.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { OPAQUE, exposures } from '../support/audit-exposure.ts';
import { SECRET, world } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';
const N = '104711', b64 = (s: string) => Buffer.from(s).toString('base64'), hex = (s: string) => Buffer.from(s).toString('hex');
const BACKENDS = [() => ({}), () => ({ backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) })];
/** A real record. With `hidden` the organization described its number, so the engine has to hide it. */
async function record(hidden: boolean, fw: Record<string, unknown> = {}) {
  const w = world({ fw }); if (hidden) w.fw.setDlpPolicy(w.A.admin, 'orgA', { patterns: ['KD-######'] }, 0); const s = w.session().id; w.crm.handlers.get_customer = () => ({ id: 7, ref: 'KD-104711', name: 'Ada' });
  await w.call(s, 'send_email', { to: 'sam@acme.com', subject: 'x', body: 'see KD-104711 please' }); await w.call(s, 'send_email', { to: 'sam@acme.com', subject: 'x', body: 'nothing here' }); await w.call(s, 'get_customer', { id: 7 });
  assert.equal(w.fw.audit.verify('orgA').ok, true); return w.fw.audit.exportJsonl('orgA');
}
const lines = (text: string): any[] => text.split('\n').map((l) => JSON.parse(l)), text = (es: any[]) => es.map((e) => JSON.stringify(e)).join('\n');
/** Every single value of an entry: where it stands, and how to change it. */
function* leaves(v: any, path = ''): Generator<{ path: string; value: unknown; set: (x: unknown) => void }> {
  for (const k of Object.keys(v)) { const p = path ? `${path}.${k}` : k; if (v[k] && typeof v[k] === 'object') yield* leaves(v[k], p); else { const old = v[k]; yield { path: p, value: old, set: (x) => { v[k] = x; } }; v[k] = old; } }
}
/** A value with the form of `like`, always the same one, whose random part contains the number at place `at`. */
const collide = (like: string, at: number) => { const m = like.match(/^(.*?)([0-9a-f]{12,})$/)!, r = '9f3ac5e08b72d614'.repeat(4).slice(0, m[2].length); return m[1] + r.slice(0, at) + N + r.slice(at + N.length); };

test('no false alarm: the digits inside a random id, hash or signature, in every such field and at every place', async () => {
  const es = lines(await record(true)); let n = 0; const fields = new Set<string>(); assert.deepEqual(exposures(text(es), N), []);
  for (const e of es) for (const l of leaves(e)) { if (!OPAQUE[l.path] || l.value === 'GENESIS') continue; fields.add(l.path); const room = String(l.value).match(/[0-9a-f]{12,}$/)![0].length - N.length;
    for (let at = 0; at <= room; at++) { l.set(collide(String(l.value), at)); assert.ok(JSON.stringify(e).includes(N), 'the old search over the whole record would have stopped here'); assert.deepEqual(exposures(JSON.stringify(e), N), [], l.path); n++; } }
  assert.ok(fields.size >= 14 && n > 1000, `${fields.size} fields, ${n} places`); for (const f of ['hash', 'prevHash', 'sig', 'correlationId', 'data.agentId', 'data.sessionId', 'data.executionId']) assert.ok(fields.has(f), f);
});
test('nothing random stands outside these fields, so chance has no other way in; also with SQLite and its keys', async () => {
  for (const fw of BACKENDS) for (const e of lines(await record(true, fw()))) for (const l of leaves(e)) if (/[0-9a-f]{10,}/.test(String(l.value)) && typeof l.value === 'string') assert.ok(OPAQUE[l.path]?.some((r) => r.test(l.value as string)), `${e.type} ${l.path}`);
});
test('a real leak is found: the engine without the rule for this number, and with it nothing', async () => {
  for (const fw of BACKENDS) { const open = exposures(await record(false, fw()), N); assert.ok(open.some((x) => x.endsWith('data.args.body')), open.join()); assert.deepEqual(exposures(await record(true, fw()), N), []); }
});
test('a real leak is found in every field, also as part of a text and as a new field or field name', async () => {
  const es = lines(await record(true)); let n = 0;
  for (const e of es) {
    for (const l of leaves(e)) for (const x of ['KD-104711', N, 'see KD-104711 please', ...(typeof l.value === 'number' ? [104711] : []), [{ a: { b: ['KD-104711'] } }]]) { l.set(x); assert.notDeepEqual(exposures(JSON.stringify(e), N), [], `${e.type} ${l.path}`); n++; }
    for (const x of [{ note: 'KD-104711' }, { 'KD-104711': 1 }, { a: [{ 'x 104711': true }] }]) assert.notDeepEqual(exposures(JSON.stringify({ ...e, data: { ...e.data, extra: x } }), N), []);
  }
  assert.ok(n > 300, String(n)); assert.ok(!exposures(JSON.stringify({ ...es[0], data: { 'KD-104711': 'KD-104711' } }), N).join().includes(N), 'the report itself does not repeat the number');
});
test('a field for ids hides nothing: another form, another place, or only filled up', async () => {
  const e = lines(await record(true)).find((x) => x.type === 'execution')!;
  for (const x of ['agt_104711', 'agt_KD104711abcd', 'agt_104711ABCDEF', 'agt_104711abcdef0', 'x agt_104711abcdef', 'cor_104711abcdef', '104711abcdef', 'agt_104711abcdef\n', 'agt_000000104711', 'agt_104711ffffff']) assert.deepEqual(exposures(JSON.stringify({ ...e, data: { ...e.data, agentId: x } }), N), [`1: data.agentId`], JSON.stringify(x));
  for (const x of ['104711' + '0'.repeat(58), 'KD-104711']) for (const k of ['hash', 'sig', 'prevHash']) assert.deepEqual(exposures(JSON.stringify({ ...e, [k]: x }), N), [`1: ${k}`]);
  const good = 'agt_104711abcdef'; assert.deepEqual(exposures(JSON.stringify({ ...e, data: { ...e.data, agentId: good } }), N), []);
  for (const data of [{ args: { agentId: good } }, { args: { hash: good } }, { other: good }, { agentId: [good] }, { agentId: { id: good } }, { reasons: ['by ' + good] }]) assert.equal(exposures(JSON.stringify({ ...e, data }), N).length, 1, JSON.stringify(data));
});
const wide = [...N].map((c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)).join(''), arabic = [...N].map((c) => String.fromCharCode(0x660 + Number(c))).join(''), bold = [...N].map((c) => String.fromCodePoint(0x1d7ce + Number(c))).join('');
const FORMS: Record<string, unknown> = {
  number: 104711, lower: 'kd-104711', joined: 'KD104711x', longer: '91047112', spaced: '104 711', apart: '1 0 4 7 1 1', dots: '104.711', dashes: '1-0-4-7-1-1', lines: '104\n711', invisible: '104\u200b711', soft: '104\u00ad711', wide, arabic, bold, circled: '\u2460\u24ea\u2463\u2466\u2460\u2460', raised: '\u00b9\u2070\u2074\u2077\u00b9\u00b9', backwards: '117401-DK',
  base64: b64('customer KD-104711 owes'), base64url: Buffer.from('??? KD-104711 >>>').toString('base64url'), base64twice: b64(b64('KD-104711 and more')), base64wide: b64('KD-' + wide), hex: hex('KD-104711'), hexUpper: hex('KD-104711').toUpperCase(), hexSpaced: hex(N).match(/../g)!.join(' '), hexInBase64: b64(hex('KD-104711')),
  percent: '%31%30%34%37%31%31', percentPart: 'KD-104%3711', html: '&#49;&#48;&#52;&#55;&#49;&#49;', htmlHex: '&#x31;04711', escape: '\\u0031\\u00304711', json: JSON.stringify({ ref: 'KD-104711' }),
};
const NESTS: Record<string, (x: unknown) => unknown> = { plain: (x) => x, list: (x) => [[[x]]], object: (x) => ({ a: { b: { c: { d: { e: { f: x } } } } } }), mixed: (x) => [{ ok: 1 }, { list: ['a', { x }] }], text: (x) => `before ${x} after`, glued: (x) => `ref_a${x}`, name: (x) => ({ [String(x)]: true }) };
test('another way of writing it, at any depth, hides nothing', async () => {
  const e = lines(await record(true)).find((x) => x.type === 'decision')!; let n = 0;
  for (const [f, x] of Object.entries(FORMS)) for (const [k, nest] of Object.entries(NESTS)) { assert.notDeepEqual(exposures(JSON.stringify({ ...e, data: { ...e.data, args: nest(x) } }), N), [], `${f}, ${k}`); n++; }
  assert.equal(n, Object.keys(FORMS).length * 7);
});
test('in pieces across neighbouring fields; ordinary values and other numbers are no alarm', async () => {
  const e = lines(await record(true)).find((x) => x.type === 'decision')!, at = (args: unknown) => exposures(JSON.stringify({ ...e, data: { ...e.data, args } }), N);
  for (const x of [['104', '711'], ['1', '0', '4', '7', '1', '1'], [104, 711], { a: 'KD-10', b: '47', c: '11' }, { a: { x: '104' }, b: [{ y: 711 }] }, [b64('KD-104711 owes').slice(0, 9), b64('KD-104711 owes').slice(9)]]) assert.notDeepEqual(at(x), [], JSON.stringify(x));
  for (const x of ['KD-104712', 104710, '10471', ['104', 'x', '711'], '[REDACTED:ORG_TERM]', b64('KD-104712 owes'), hex('KD-104712'), { amount: 1047, id: 7 }]) assert.deepEqual(at(x), [], JSON.stringify(x));
});
test('a record that cannot be read, is empty, or a number too short to look for, is an error and not "nothing found"', () => {
  assert.throws(() => exposures('', N), /empty/); assert.throws(() => exposures('{"a":1', N)); assert.throws(() => exposures('[1]', N), /not a record/); assert.throws(() => exposures('{"a":"KD-104711","a":"x"}', N), /not a record/); assert.throws(() => exposures('{"a":1}', '4711'), /five/);
});
