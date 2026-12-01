// Session 3 (criterion 9): the egress client validates the connection it actually makes (DNS, rebinding, redirects).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { egressFetch, validateDestination, EgressFetchAdapter } from '../../src/egress.ts';
import { world } from '../helpers.ts';

async function server(handler: http.RequestListener) {
  const hits: string[] = []; const s = http.createServer((q, r) => { hits.push(`${q.headers.host}${q.url}`); handler(q, r); });
  await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok)); return { port: (s.address() as any).port, hits, close: () => s.close() };
}
const LOCAL_ONLY = (a: string) => a === '127.0.0.1';                   // tests treat 127.0.0.1 as "the public address"
const fixed = (m: Record<string, string[]>) => { const calls: string[] = []; const r = async (h: string) => { calls.push(h); return (m[h] ?? []).map((a) => ({ address: a, family: (a.includes(':') ? 6 : 4) as 4 | 6 })); }; return Object.assign(r, { calls }); };
const code = async (p: Promise<unknown>) => { try { await p; return 'OK'; } catch (e: any) { return e.code ?? e.message; } };

test('deny by default: a host that is not allowlisted is refused before any connection', async () => {
  const s = await server((_q, r) => r.end('x'));
  assert.equal(await code(egressFetch(`http://evil.example:${s.port}/`, {}, { allowHosts: ['api.partner.example'], resolver: fixed({ 'evil.example': ['127.0.0.1'] }), addressAllowed: LOCAL_ONLY })), 'EGRESS_NOT_ALLOWLISTED');
  assert.equal(s.hits.length, 0); s.close();
});

test('DNS: private, metadata, mixed and v4-mapped answers are refused (default policy); nip.io-style names are caught', async () => {
  const allow = ['*.example', '127.0.0.1.nip.io', 'mixed.example'];
  const r = fixed({ 'int.example': ['10.0.0.5'], 'meta.example': ['169.254.169.254'], 'mixed.example': ['93.184.216.34', '192.168.1.10'], 'mapped.example': ['::ffff:127.0.0.1'], '127.0.0.1.nip.io': ['127.0.0.1'], 'v6local.example': ['fd00::1'] });
  for (const h of ['int.example', 'meta.example', 'mixed.example', 'mapped.example', '127.0.0.1.nip.io', 'v6local.example'])
    assert.equal(await code(validateDestination(`https://${h}/`, { allowHosts: allow, resolver: r })), 'EGRESS_PRIVATE_ADDRESS', h);
  assert.equal(await code(validateDestination('https://nx.example/', { allowHosts: allow, resolver: fixed({}) })), 'EGRESS_DNS_FAILED');
  // literal forms normalised by the URL parser (decimal, hex, octal) are checked as addresses
  for (const u of ['http://2130706433/', 'http://0x7f.1/', 'http://017700000001/']) assert.equal(await code(validateDestination(u, { allowHosts: ['127.0.0.1'] })), 'EGRESS_PRIVATE_ADDRESS', u);
});

test('rebinding: the connection is pinned to the address that was validated; a later, different answer is never used', async () => {
  const s = await server((_q, r) => r.end('pinned-ok'));
  let n = 0; const calls: string[] = [];
  const rebinding = async (h: string) => { calls.push(h); return n++ === 0 ? [{ address: '127.0.0.1', family: 4 as const }] : [{ address: '10.9.9.9', family: 4 as const }]; };
  const res = await egressFetch(`http://svc.example:${s.port}/data`, {}, { allowHosts: ['svc.example'], resolver: rebinding, addressAllowed: LOCAL_ONLY });
  assert.equal(res.body, 'pinned-ok'); assert.deepEqual(res.connectedTo, ['127.0.0.1']); assert.equal(calls.length, 1, 'resolved exactly once for the hop');
  assert.equal(s.hits[0], `svc.example:${s.port}/data`, 'the Host header still names the hostname (TLS SNI likewise)'); s.close();
});

test('redirects: every hop is re-validated; metadata, private and non-allowlisted targets are refused; chains are bounded', async () => {
  let s2port = 0;
  const s = await server((q, r) => {
    const to: Record<string, string> = { '/meta': 'http://169.254.169.254/latest/meta-data/', '/other': `http://not-allowed.example:${s2port}/`, '/ok': `http://b.example:${s2port}/final`, '/loop': '/loop' };
    r.writeHead(302, { location: to[q.url ?? ''] ?? '/' }).end();
  });
  const s2 = await server((_q, r) => r.end('final-ok')); s2port = s2.port;
  const o = { allowHosts: ['a.example', 'b.example', '169.254.169.254'], resolver: fixed({ 'a.example': ['127.0.0.1'], 'b.example': ['127.0.0.1'], 'not-allowed.example': ['127.0.0.1'] }), addressAllowed: LOCAL_ONLY };
  assert.equal(await code(egressFetch(`http://a.example:${s.port}/meta`, {}, o)), 'EGRESS_PRIVATE_ADDRESS');
  assert.equal(await code(egressFetch(`http://a.example:${s.port}/other`, {}, o)), 'EGRESS_NOT_ALLOWLISTED');
  assert.equal(await code(egressFetch(`http://a.example:${s.port}/loop`, {}, o)), 'EGRESS_TOO_MANY_REDIRECTS');
  const ok = await egressFetch(`http://a.example:${s.port}/ok`, {}, o);
  assert.equal(ok.body, 'final-ok'); assert.equal(ok.connectedTo.length, 2);
  assert.equal(s2.hits.filter((h) => h.startsWith('not-allowed')).length, 0, 'the refused hop was never contacted');
  s.close(); s2.close();
});

test('schemes and credentials in URLs are refused', async () => {
  for (const [u, c] of [['file:///etc/passwd', 'EGRESS_SCHEME'], ['ftp://a.example/x', 'EGRESS_SCHEME'], ['gopher://a.example/', 'EGRESS_SCHEME'], ['https://user:pw@a.example/', 'EGRESS_CREDENTIALS_IN_URL'], ['not a url', 'EGRESS_BAD_URL']])
    assert.equal(await code(validateDestination(u, { allowHosts: ['a.example'] })), c, u);
});

test('end to end: what syntactic inspection cannot see (an allowlisted https name that RESOLVES to a private address) is refused at the connection, before connecting', async () => {
  const s = await server((_q, r) => r.end('{"hello":"world"}'));
  try {
    const w = world(); const resolver = fixed({ 'docs.acme.com': ['10.1.2.3'] });
    w.fw.registerAdapter(new EgressFetchAdapter('net', () => ['docs.acme.com'], { resolver }));   // DEFAULT address policy: public only
    const sess = w.session();
    const r = await w.call(sess.id, 'fetch_url', { url: 'https://docs.acme.com/internal' });
    assert.notEqual(r.status, 'EXECUTED');
    assert.match(JSON.stringify(r), /EGRESS_PRIVATE_ADDRESS/, 'refused by the egress client, after passing syntactic inspection');
    assert.equal(resolver.calls.length, 1, 'the inspection passed and the egress client resolved the name');
    // a destination outside the org allowlist is refused (by inspection or the egress client) without any connection
    const bad = await w.call(sess.id, 'fetch_url', { url: `https://evil.example/exfil` });
    assert.notEqual(bad.status, 'EXECUTED'); assert.equal(s.hits.length, 0);
  } finally { s.close(); }
});
