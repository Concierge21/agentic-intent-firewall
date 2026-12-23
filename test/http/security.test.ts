/**
 * Batch 3: HTTP edge security. Malformed and hostile input, size and time limits, headers, CORS, rate limiting (per source,
 * per credential, failure throttling, login edge limit), trusted proxies and spoofed X-Forwarded-For, error and log hygiene.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { PW, apiWorld, call } from './harness.ts';
import type { AW } from './harness.ts';

const raw = (port: number, data: string, waitMs = 3000): Promise<string> => new Promise((resolve) => {
  const s = net.connect(port, '127.0.0.1'); let out = '';
  s.on('data', (d) => (out += d)); s.on('error', () => {}); s.on('close', () => resolve(out));
  s.write(data); setTimeout(() => { s.destroy(); resolve(out); }, waitMs);
});
const nested = (n: number) => '['.repeat(n) + ']'.repeat(n);

test('hostile and malformed bodies are refused before reaching the engine (400/413/415), and nothing changes', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    const t = await w.login('adminA'); const policy0 = w.fw.policies.current('orgA').version;
    const P = (rawBody: string, headers: Record<string, string> = {}) => w.req('POST', '/v1/policies', { token: t, rawBody, headers: { 'content-type': 'application/json', ...headers } });
    const cases: Array<[string, Record<string, string>, number, string?]> = [
      ['{"rules": [], "note": "x"', {}, 400, 'malformed JSON'], ['{"rules": [], "note": "x", "extra": 1}', {}, 400, 'unexpected field'],
      ['{"rules": [], "note": "x", "__proto__": {"admin": true}}', {}, 400, "forbidden key '__proto__'"], ['{"rules": [{"constructor": {"prototype": {}}}], "note": "x"}', {}, 400, 'forbidden key'],
      [`{"rules": ${nested(40)}, "note": "x"}`, {}, 400, 'nested too deeply'], ['{"rules": "not-an-array", "note": "x"}', {}, 400, 'must be an array'],
      ['{"rules": [], "note": 5}', {}, 400, 'must be a string'], ['{"rules": [], "note": "a\\u0000b"}', {}, 400, 'control characters'], ['[]', {}, 400, 'must be an object'],
      ['{"rules": [], "note": "x"}', { 'content-type': 'text/plain' }, 415], ['{"rules": [], "note": "x"}', { 'content-type': 'application/json; charset=latin1' }, 415],
      [`{"rules": [], "note": "${'x'.repeat(70_000)}"}`, {}, 413], ['{"rules": [{"id": "r", "effect": "ALLOW_EVERYTHING", "priority": 1, "conditions": []}], "note": "x", "confirmPassword": "' + PW.adminA + '"}', {}, 400, 'bad effect'],
    ];
    for (const [b, h, st, msg] of cases) {
      const r = await P(b, h); assert.equal(r.status, st, `${b.slice(0, 50)} -> ${r.status} ${r.text.slice(0, 120)}`);
      if (msg) assert.ok(JSON.stringify(r.json.error).includes(msg), `${msg}: ${JSON.stringify(r.json.error)}`);
    }
    const invalidUtf8 = await new Promise<number>((res) => {
      const s = net.connect(w.addr.port, '127.0.0.1'); const body = Buffer.concat([Buffer.from('{"rules": [], "note": "'), Buffer.from([0xff, 0xfe]), Buffer.from('"}')]);
      s.write(`POST /v1/policies HTTP/1.1\r\nhost: x\r\nauthorization: Bearer ${t}\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n`); s.write(body);
      let out = ''; s.on('data', (d) => (out += d)); s.on('close', () => res(Number(out.split(' ')[1])));
    });
    assert.equal(invalidUtf8, 400);
    const chunked = await raw(w.addr.port, `POST /v1/policies HTTP/1.1\r\nhost: x\r\nauthorization: Bearer ${t}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n` + Array.from({ length: 80 }, () => '400\r\n' + 'x'.repeat(1024) + '\r\n').join('') + '0\r\n\r\n');
    assert.match(chunked, /^HTTP\/1\.1 413/, 'an oversized CHUNKED body (no content-length) is cut off at the limit');
    assert.equal(w.fw.policies.current('orgA').version, policy0, 'no policy was published');
    assert.equal((await P(JSON.stringify({ rules: [], note: 'valid', confirmPassword: PW.adminA }))).status, 201, 'a valid request still works');
  } finally { await w.close(); }
});

test('paths, ids, query strings, methods, headers and URL limits are validated (injection strings never reach SQL as anything but rejected input)', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    const t = await w.login('auditorA'); const G = (p: string, h: Record<string, string> = {}) => w.req('GET', p, { token: t, headers: h });
    for (const p of ["/v1/executions/jti_'%20OR%20'1'='1", '/v1/executions/' + encodeURIComponent("jti_x'; DROP TABLE audit;--"), '/v1/executions/JTI_000000000000000000000000', '/v1/executions/jti_00000000000000000000000g', '/v1/agents/..%2F..%2Fetc%2Fpasswd'])
      assert.ok([400, 404].includes((await G(p)).status), p);
    assert.equal((await G('/v1/executions/' + encodeURIComponent("jti_x'; DROP TABLE audit;--"))).json.error.code, 'INVALID_REQUEST');
    assert.equal((await G('/v1/executions?state=EVERYTHING')).status, 400); assert.equal((await G('/v1/executions?state=UNKNOWN&state=FAILED')).status, 400, 'duplicate');
    assert.equal((await G('/v1/executions?sort=1')).status, 400, 'unknown parameter'); assert.equal((await G('/v1/audit?limit=abc')).status, 400); assert.equal((await G('/v1/audit?limit=999999')).status, 400);
    assert.equal((await G('/v1/audit?type=' + encodeURIComponent("decision' OR 1=1 --"))).status, 200, 'a hostile filter value is a bound parameter: no rows, no error');
    assert.equal((await G('/v1/' + 'a'.repeat(2100))).status, 414);
    assert.equal((await w.req('DELETE', '/v1/policies/current', { token: t })).status, 405); assert.equal((await w.req('DELETE', '/v1/policies/current', { token: t })).headers.allow, 'GET');
    assert.equal((await G('/v1/nothing-here')).status, 404); assert.equal((await G('/v2/health')).status, 404);
    assert.match(await raw(w.addr.port, 'GET /v1/health HTTP/1.1\r\nhost: x\r\nx-big: ' + 'y'.repeat(20_000) + '\r\n\r\n'), /^HTTP\/1\.1 431/);
    assert.match(await raw(w.addr.port, 'GARBAGE\r\n\r\n'), /^HTTP\/1\.1 400/);
    assert.match(await raw(w.addr.port, 'GET http://evil.example/v1/health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n'), /^HTTP\/1\.1 400/, 'absolute-form targets are refused');
    const s = await w.as('adminA'); void s; await w.login('adminA');
    const inj = "'); DROP TABLE audit; --  <script>alert(1)</script>";
    const r = await w.as('adminA').post('/v1/sessions', { intentContract: { objective: 'test fixture contract', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'test fixture: the test program is the agent and reads nothing else' }, agentId: w.agentId, instruction: inj }); assert.equal(r.status, 201);
    assert.equal(w.fw.registry.sessions.get(r.json.data.sessionId)!.instruction, inj, 'stored literally');
    assert.equal((await G('/v1/audit/verify')).json.data.ok, true); assert.ok(w.backend!.db.get("SELECT 1 AS x FROM sqlite_master WHERE name='audit'"));
    assert.equal(r.headers['content-type'], 'application/json; charset=utf-8');
  } finally { await w.close(); }
});

test('every response carries the security headers; errors never contain stack traces, SQL or paths; an internal failure is a generic 5xx with a correlation id', async () => {
  const w = await apiWorld({ backend: 'sqlite' });
  try {
    const t = await w.login('auditorA');
    const rs = [await w.req('GET', '/v1/health'), await w.req('GET', '/v1/audit/verify', { token: t }), await w.req('GET', '/v1/audit/verify'), await w.req('GET', '/v1/x'), await w.req('POST', '/v1/auth/login', { rawBody: '{', headers: { 'content-type': 'application/json' } })];
    for (const r of rs) {
      for (const [k, v] of Object.entries({ 'x-content-type-options': 'nosniff', 'cache-control': 'no-store', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer' })) assert.equal(r.headers[k], v, `${k} on ${r.status}`);
      assert.match(String(r.headers['content-security-policy']), /default-src 'none'/); assert.match(String(r.headers['x-correlation-id']), /^req_[0-9a-f]{24}$/);
      assert.equal(r.headers['x-powered-by'], undefined); assert.equal(r.headers.server, undefined); assert.equal(r.headers['access-control-allow-origin'], undefined);
    }
    w.backend!.db.raw.close();                                                        // the database disappears under the running server
    const broken = [await w.req('GET', '/v1/audit/verify', { token: t }), await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: 'whatever-password' } }), await w.req('GET', '/v1/health')];
    for (const r of broken) {
      assert.ok(r.status >= 500, `fails closed: ${r.status}`); assert.ok(!/SQLITE|sqlite|at \w+ \(|\/home\/|\.ts:|stack|database is/i.test(r.text), r.text);
      if (r.json.error) assert.match(r.json.correlationId, /^req_/);
    }
    assert.equal(broken[1].status === 200, false, 'never authenticated while the store is down');
  } finally { await w.close().catch(() => {}); }
});

test('CORS: no cross-origin access by default; only configured exact origins get CORS headers; preflight from anyone else is refused', async () => {
  const w = await apiWorld({ backend: 'memory', api: { corsOrigins: ['https://console.example.com'] } });
  try {
    const pre = (origin?: string) => w.req('OPTIONS', '/v1/audit', { headers: { ...(origin ? { origin } : {}), 'access-control-request-method': 'GET' } });
    const ok = await pre('https://console.example.com'); assert.equal(ok.status, 204); assert.equal(ok.headers['access-control-allow-origin'], 'https://console.example.com');
    assert.equal(ok.headers['access-control-allow-credentials'], undefined, 'no cookies are used; credentials mode is never enabled');
    for (const o of ['https://evil.example', 'https://console.example.com.evil.example', 'null', undefined]) { const r = await pre(o); assert.equal(r.status, 403, String(o)); assert.equal(r.headers['access-control-allow-origin'], undefined); }
    const simple = await w.req('GET', '/v1/health', { headers: { origin: 'https://evil.example' } }); assert.equal(simple.headers['access-control-allow-origin'], undefined);
  } finally { await w.close(); }
});

test('rate limits: per source address, per credential, failed-authentication throttling, and a login edge limit that costs no Argon2 work', async () => {
  const w = await apiWorld({ backend: 'memory', api: { rate: { perIpPerMinute: 60, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6 } } });
  try {
    let n = 0, r; do { r = await w.req('GET', '/v1/health'); n++; } while (r.status === 200 && n < 100);
    assert.equal(r.status, 429); assert.ok(n >= 15 && n <= 17, `burst of 15 then refused (got ${n})`); assert.ok(Number(r.headers['retry-after']) >= 1);
  } finally { await w.close(); }
  const c = await apiWorld({ backend: 'memory', api: { rate: { perIpPerMinute: 1e6, perCredentialPerMinute: 20, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6 } } });
  try {
    const a = await c.login('auditorA'); const b = await c.login('analystA');
    let n = 0, r; do { r = await c.req('GET', '/v1/auth/session', { token: a }); n++; } while (r.status === 200 && n < 50);
    assert.equal(r.status, 429); assert.ok(n <= 6, `per credential (got ${n})`);
    assert.equal((await c.req('GET', '/v1/auth/session', { token: b })).status, 200, 'another credential from the same source is unaffected');
    let m = 0; do { r = await c.agent().get('/v1/agent/approvals/apr_0000000000000000'); m++; } while (r.status !== 429 && m < 50);
    assert.equal(r.status, 429, 'agents are limited per agent too');
  } finally { await c.close(); }
  const f = await apiWorld({ backend: 'memory', api: { rate: { perIpPerMinute: 1e6, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 4, authFailuresPerIpPerMinute: 5 } } });
  try {
    const good = await f.login('auditorA');
    for (let i = 0; i < 5; i++) assert.equal((await f.req('GET', '/v1/auth/session', { token: 'aift.tok_000000000000000000.' + String(i).repeat(43) })).status, 401);
    const blocked = await f.req('GET', '/v1/auth/session', { token: good });
    assert.equal(blocked.status, 429, 'after 5 failed authentications the source is throttled, before any credential lookup');
    const d0 = f.hasher.stats.derived; const L = () => f.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'analystA', password: 'guess-password-1' } });
    const codes = [(await L()).status, (await L()).status, (await L()).status];
    assert.deepEqual(codes, [401, 429, 429], 'login edge limit (burst 2 incl. the earlier login)'); assert.equal(f.hasher.stats.derived - d0, 1, 'refused logins did no Argon2 work');
  } finally { await f.close(); }
});

test('trusted proxies: X-Forwarded-For is used only from a configured proxy peer; a client cannot spoof its way past per-source limits', async () => {
  const spoof = await apiWorld({ backend: 'memory', api: { rate: { perIpPerMinute: 8, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6 } } });
  try {
    let n = 0, r; do { r = await spoof.req('GET', '/v1/health', { headers: { 'x-forwarded-for': `198.51.100.${n}` } }); n++; } while (r.status === 200 && n < 30);
    assert.equal(r.status, 429, 'rotating X-Forwarded-For does not help: the peer address is used'); assert.ok(spoof.logs.filter((l) => l.event === 'request').every((l) => l.source === '127.0.0.1'));
  } finally { await spoof.close(); }
  const prox = await apiWorld({ backend: 'memory', api: { trustProxy: ['127.0.0.1'], rate: { perIpPerMinute: 24, perCredentialPerMinute: 1e6, loginPerIpPerMinute: 1e6, authFailuresPerIpPerMinute: 1e6 } } });
  try {
    for (let i = 0; i < 6; i++) assert.equal((await prox.req('GET', '/v1/health', { headers: { 'x-forwarded-for': '203.0.113.7' } })).status, 200);
    for (let i = 0; i < 6; i++) assert.equal((await prox.req('GET', '/v1/health', { headers: { 'x-forwarded-for': '203.0.113.8' } })).status, 200, 'a different client behind the proxy has its own budget');
    await prox.req('GET', '/v1/health', { headers: { 'x-forwarded-for': '10.9.9.9, 203.0.113.9' } });
    const srcs = prox.logs.filter((l) => l.event === 'request').map((l) => l.source);
    assert.ok(srcs.includes('203.0.113.7') && srcs.includes('203.0.113.8')); assert.equal(srcs.at(-1), '203.0.113.9', 'the rightmost address the trusted proxy added, not a client-written one');
    await prox.req('GET', '/v1/health', { headers: { 'x-forwarded-for': 'not-an-ip' } }); assert.equal(prox.logs.filter((l) => l.event === 'request').at(-1)!.source, '127.0.0.1', 'garbage falls back to the peer');
  } finally { await prox.close(); }
});

test('slow clients cannot hold the server: incomplete headers or bodies are cut off by the request timeouts', async () => {
  const w: AW = await apiWorld({ backend: 'memory', api: { timeouts: { headersMs: 400, requestMs: 800, checkMs: 100 } } });
  try {
    const t0 = Date.now(); const out = await raw(w.addr.port, 'GET /v1/health HTTP/1.1\r\nhost: x\r\n', 5000);
    assert.ok(Date.now() - t0 < 3000, 'closed by the server'); assert.ok(out === '' || /^HTTP\/1\.1 408/.test(out), out.slice(0, 40));
    const t1 = Date.now(); const out2 = await raw(w.addr.port, 'POST /v1/auth/login HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{"orgId"', 5000);
    assert.ok(Date.now() - t1 < 3000); assert.ok(out2 === '' || /^HTTP\/1\.1 (408|400)/.test(out2), out2.slice(0, 40));
    assert.equal((await call(w.base, 'GET', '/v1/health')).status, 200, 'the server is still serving');
  } finally { await w.close(); }
});

test('a request whose body is still arriving when the server has already answered gets exactly ONE clean response (no stray 400 after it)', async () => {
  const w = await apiWorld({ backend: 'memory' });
  try {
    for (let i = 0; i < 5; i++) {
      // node's client sends a CHUNKED body after the headers; the server answers 401 before reading it (the original failure)
      const r = await new Promise<{ status?: number; err?: string }>((resolve) => {
        const q = http.request({ host: '127.0.0.1', port: w.addr.port, method: 'GET', path: '/v1/auth/session', headers: { connection: 'close', 'content-type': 'application/json' } },
          (res) => { res.resume(); res.on('end', () => resolve({ status: res.statusCode })); });
        q.on('error', (e) => resolve({ err: e.message })); q.write('{}'); q.end();
      });
      assert.deepEqual(r, { status: 401 }, `round ${i}`);
    }
  } finally { await w.close(); }
});
