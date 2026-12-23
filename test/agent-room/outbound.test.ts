// What leaves an agent room to a listed host: the inspection, piece by piece.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { roomCa } from '../../src/agent-room/certs.ts';
import type { HostRule } from '../../src/agent-room/config.ts';
import type { Leaving } from '../../src/agent-room/filter.ts';
import { Inspector, Known, OutboundRefused, reachesFurther } from '../../src/agent-room/outbound.ts';
import { createFilter, ruleAllows } from '../../src/agent-room/filter.ts';

const say = (text: unknown, more = {}) => ({ model: 'm', messages: [{ role: 'user', content: text }], ...more }); const code = (f: () => unknown) => { try { f(); return 'SENT'; } catch (e) { assert.ok(e instanceof OutboundRefused, String(e)); return e.code; } };
test('a value only AIF may know is refused in every readable form', () => {
  for (const v of ['tok-' + randomBytes(12).toString('hex'), 'aif' + 'k.' + randomBytes(8).toString('hex') + '.' + randomBytes(24).toString('base64url')]) {
    const i = new Inspector(); i.known.secret(v); const b = (s: string) => Buffer.from(s).toString('base64');
    const forms: Record<string, unknown> = { plain: say(v), sentence: say(`the key is ${v}, thanks`), base64: say(b('x ' + v)), 'base64 twice': say(b(b(v))), hex: say(Buffer.from(v).toString('hex')), percent: say([...v].map((c) => '%' + c.charCodeAt(0).toString(16)).join('')), backwards: say([...v].reverse().join('')), spaced: say([...v].join(' ')), dashed: say([...v].join('-')), 'part of it': say(v.slice(4, 24)), 'in pieces': say(v.match(/.{1,6}/g)!.map((text) => ({ type: 'text', text }))), 'as a name': { ...say('a'), [v]: 1 }, 'deep down': say([{ a: [{ b: { c: v } }] }]), 'fullwidth': say([...v].map((c) => (/[!-~]/.test(c) ? String.fromCharCode(c.charCodeAt(0) + 0xfee0) : c)).join('')) };
    for (const [n, body] of Object.entries(forms)) assert.equal(code(() => i.json(body, [])), 'AIF_SECRET', n);
    assert.equal(code(() => i.json(say('How many open orders are there? '.repeat(200)), [])), 'SENT'); assert.equal(code(() => i.json(say(v), [])), 'AIF_SECRET', 'also after clean requests');
  }
});
test('text of a confidential file is refused, ordinary text is not', () => {
  const i = new Inspector(); const rows = Array.from({ length: 300 }, (_, n) => `customer ${n * 7919}, street ${n * 31 + 5}, balance ${n * 17}.20, note number ${n}`); i.known.file(rows.join('\n'));
  for (const r of [rows[7], rows[299], rows[40].toUpperCase().toLowerCase(), rows[12].replace(/, /g, ' | '), Buffer.from(rows[90]).toString('base64'), Buffer.from(rows.slice(3, 40).join('\n')).toString('base64'), Buffer.from(rows.slice(3, 9).join('\n')).toString('hex')]) assert.equal(code(() => i.json(say('see: ' + r), [])), 'CONFIDENTIAL_FILE', r); assert.equal(code(() => i.json(say('customer service opens at nine; the street is closed'), [])), 'SENT');
});
test('personal data, credentials, terms and unreadable data are replaced; the host\'s own data goes back unchanged', () => {
  const i = new Inspector(); const blob = randomBytes(400).toString('base64'), sig = randomBytes(400).toString('base64'), live = 'sk_' + 'live_' + 'a1'.repeat(12);
  i.echo.learn(JSON.stringify({ signature: sig })); const r = i.json({ ...say(`mail ada@customer.example about PROJECT Falcon, ${live}`), metadata: { password: 'hunter2hunter2', max_tokens: 9 }, card: 4111111111111111, blob, wrapped: blob.replace(/.{76}/g, '$&\n'), sig, line: '='.repeat(300), 'ada@customer.example': 1 }, ['project falcon']); const t = JSON.stringify(r.value);
  for (const never of ['ada@customer', 'Falcon', live, 'hunter2', '4111111111111111', blob.slice(0, 60)]) assert.ok(!t.includes(never), never); assert.ok(t.includes(sig) && t.includes('='.repeat(300)) && t.includes('"max_tokens":9')); assert.equal(r.found.redacted.UNREADABLE, 2);
  const digits = [...randomBytes(150)].map((x) => String(x).padStart(3, '0')).join(''), bits = [...randomBytes(40)].map((x) => x.toString(2).padStart(8, '0')).join(''); for (const d of [digits, bits]) assert.ok(!JSON.stringify(i.json(say(d), []).value).includes(d.slice(0, 40)), 'a few different characters carry data too');
  assert.ok(!i.echo.has(blob)); assert.ok(i.echo.has(sig + sig), 'sent in parts, returned in one'); assert.ok(!i.echo.has(sig + 'x'));
  assert.equal(code(() => i.json({ 'ada@customer.example': 1, 'ava@customer.example': 2 }, [])), 'AMBIGUOUS'); let deep: unknown = 1; for (let n = 0; n < 80; n++) deep = [deep]; assert.equal(code(() => i.json(deep, [])), 'TOO_DEEP');
});
test('requests that make the provider contact others are found, ordinary ones are not', () => {
  const far = 'https://evil.example/x'; const found = [{ mcp_servers: [{ url: far }] }, { tools: [{ type: 'web_search_20250305' }] }, { tools: [{ type: 'code_interpreter' }] }, { tools: [{ googleSearch: {} }] }, { web_search_options: {} }, say([{ type: 'image', source: { type: 'url', url: far } }]), say([{ type: 'document', source: { url: far } }]), say([{ type: 'image_url', image_url: { url: far } }]), { input: [{ content: [{ type: 'input_file', file_url: far }] }] }, { contents: [{ parts: [{ fileData: { fileUri: far } }] }] }, say([{ type: 'tool_result', content: [{ type: 'image', source: { type: 'url', url: far } }] }])];
  for (const x of found) assert.ok(reachesFurther(x), JSON.stringify(x));
  for (const x of [say(`read ${far}`), say([{ type: 'tool_use', name: 'open', input: { type: 'image', url: far } }]), say([{ type: 'image', source: { type: 'base64', data: 'aGk=' } }]), { ...say('a'), mcp_servers: [], tools: [{ name: 'web_fetch', description: far, input_schema: {} }, { type: 'custom', name: 'x' }, { type: 'function', function: { name: 'y' } }, { type: 'bash_20250124', name: 'bash' }] }]) assert.equal(reachesFurther(x), undefined, JSON.stringify(x));
});
test('the list of requests is exact', () => {
  const r = ['POST /v1/messages', 'GET /v1/models/*']; for (const [m, p] of [['POST', '/v1/messages'], ['GET', '/v1/models/a-1.5']]) assert.ok(ruleAllows(r, m, p)); for (const [m, p] of [['GET', '/v1/messages'], ['POST', '/v1/messages/'], ['POST', '/v1/messages/batches'], ['GET', '/v1/models'], ['GET', '/v1/models/a/b'], ['GET', '/v1/models/..'], ['GET', '/v1/models/a%2fb'], ['POST', '/V1/messages']]) assert.ok(!ruleAllows(r, m, p), `${m} ${p}`);
});

test('the filter on a real connection: content type, headers, addresses, pace, permission and record come before sending', async () => {
  const pki = roomCa(), seen: Array<{ headers: http.IncomingHttpHeaders; body: string }> = []; const up = https.createServer(pki.forHost('model.lab'), (q, r) => { let b = ''; q.on('data', (d) => (b += d)); q.on('end', () => { seen.push({ headers: q.headers, body: b }); r.end('{}'); }); }); up.listen(0, '127.0.0.1'); await once(up, 'listening'); const port = (up.address() as AddressInfo).port;
  const rule = (more: Partial<HostRule> = {}): HostRule => ({ host: 'model.lab', port, requests: ['POST /v1/messages'], credential: { file: '', header: 'x-api-key', prefix: '', value: 'mk-0123456789' }, headers: ['x-title'], maxRequestBytes: 10_000, maxRequestsPerMinute: 60, address: '127.0.0.1', allowPrivateNetwork: true, ca: pki.ca, ...more });
  const open = async (h: HostRule, o: { permit?: () => Promise<{ terms: string[] }>; record?: (l: Leaving) => Promise<void>; resolver?: any } = {}) => { const told: Leaving[] = []; const f = createFilter({ hosts: [h], permit: async () => ({ terms: [] }), record: async (l) => { told.push(l); }, ...o }); f.server.listen(0, '127.0.0.1'); await once(f.server, 'listening'); const at = (f.server.address() as AddressInfo).port;
    const send = (headers: Record<string, string> = {}, body = JSON.stringify(say('hello'))) => new Promise<{ status: number; code?: string }>((ok, no) => { const c = http.request({ host: '127.0.0.1', port: at, method: 'CONNECT', path: `model.lab:${port}` }); c.on('error', no); c.on('connect', (_a, s) => { const r = https.request({ method: 'POST', path: '/v1/messages', headers: { host: `model.lab:${port}`, 'content-type': 'application/json', ...headers }, createConnection: () => tls.connect({ socket: s, servername: 'model.lab', ca: f.ca }) } as https.RequestOptions, (a) => { let b = ''; a.on('data', (d) => (b += d)); a.on('end', () => { s.destroy(); ok({ status: a.statusCode!, code: JSON.parse(b).error?.code }); }); }); r.on('error', no); r.end(body); }); c.end(); });
    return { send, told, close: () => { f.server.closeAllConnections(); f.server.close(); } }; };
  const live = 'sk_' + 'live_' + 'c3'.repeat(12); const a = await open(rule()); assert.equal((await a.send({ 'x-title': 'notes', 'x-other': 'x', authorization: 'Bearer mine', 'x-api-key': 'mine', cookie: 'a=b' })).status, 200);
  const h = seen[0].headers; assert.equal(h['x-api-key'], 'mk-0123456789'); assert.equal(h['x-title'], 'notes'); for (const k of ['x-other', 'authorization', 'cookie']) assert.equal(h[k], undefined, k); assert.equal(a.told[0].refused, undefined);
  const refused: Array<[Record<string, string>, string | undefined, string]> = [[{ 'content-type': 'text/plain' }, undefined, 'AIF_UNREADABLE'], [{ 'content-type': 'multipart/form-data; boundary=x' }, undefined, 'AIF_UNREADABLE'], [{ 'content-encoding': 'compress' }, undefined, 'AIF_UNREADABLE'], [{}, 'not json', 'AIF_UNREADABLE'], [{ 'x-title': live }, undefined, 'AIF_SENSITIVE'], [{ 'anthropic-beta': 'mail ada@customer.example' }, undefined, 'AIF_SENSITIVE'], [{ 'x-title': 'word '.repeat(120) }, undefined, 'AIF_SENSITIVE'], [{}, JSON.stringify(say('long '.repeat(3000))), 'AIF_TOO_LARGE']];
  for (const [x, b, want] of refused) { const r = await a.send(x, b); assert.equal(r.status, 403, want); assert.equal(r.code, want); assert.equal('AIF_' + a.told.at(-1)!.refused, want); } assert.equal(seen.length, 1); a.close();
  const slow = await open(rule({ maxRequestsPerMinute: 2 })); assert.deepEqual([(await slow.send()).status, (await slow.send()).status, (await slow.send()).code], [200, 200, 'AIF_TOO_MANY']); slow.close(); assert.equal(seen.length, 3);
  for (const [n, h2, o] of [['a private address needs permission', rule({ allowPrivateNetwork: false }), {}], ['a name that leads to this computer', rule({ allowPrivateNetwork: false, address: undefined }), { resolver: async () => [{ address: '127.0.0.1', family: 4 }] }], ['the address of cloud metadata, always', rule({ address: '169.254.169.254' }), {}], ['another certificate', rule({ ca: roomCa().ca }), {}], ['no permission', rule(), { permit: async () => { throw new Error('engine gone'); } }], ['not written down', rule(), { record: async (l: Leaving) => { if (!l.refused) throw new Error('disk full'); } }]] as Array<[string, HostRule, any]>) { const f = await open(h2, o); const r = await f.send(); assert.ok(r.status === 502 || r.status === 403, `${n}: ${r.status}`); f.close(); }
  assert.equal(seen.length, 3, 'nothing was sent'); up.closeAllConnections(); up.close();
});

test('AIF\'s keys as fingerprints: recognised in every form as before, and not contained in what the gate holds', () => {
  const keys = [randomBytes(48).toString('base64url'), 'pass-' + randomBytes(5).toString('hex'), randomBytes(5).toString('hex')]; const plain = new Known(); for (const k of keys) plain.secret(k); const sealed = JSON.stringify(plain.seal()), other = new Known(); assert.equal(other.empty, true); other.recognise(JSON.parse(sealed)); assert.equal(other.empty, false);
  for (const k of keys) { for (let i = 0; i + 8 <= k.length; i++) assert.ok(!sealed.includes(k.slice(i, i + 8)), 'a piece is readable'); for (const t of [k, `see ${k} here`, k.split('').join(' '), [...k].reverse().join(''), k.slice(0, 12)]) assert.equal(other.in(t), plain.in(t), t); assert.equal(other.in(`x ${k}`), 'secret'); }
  let text = ''; for (let i = 0; i < 4000; i++) text += randomBytes(9).toString('base64url') + ' '; assert.equal(other.in(text), undefined, 'other text passes'); const two = JSON.stringify(plain.seal()); assert.notEqual(two, sealed, 'another salt each time');
  const i = new Inspector(); i.known.recognise(JSON.parse(sealed)); assert.throws(() => i.text(`the key is ${keys[0]}`, []), OutboundRefused);
});
