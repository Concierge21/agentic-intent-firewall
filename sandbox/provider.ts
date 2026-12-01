/**
 * Session 3 sandbox: a synthetic DOWNSTREAM PROVIDER (stands in for a CRM/payments/mail API). Listens on 0.0.0.0:PORT in the
 * HOST network namespace, requires a bearer token that only AIF holds, deduplicates by Idempotency-Key, and logs every request
 * (including refused ones) so the test can prove what reached it and from where. Synthetic data only.
 * usage: node sandbox/provider.ts <port> <tokenFile> <ledger.jsonl> <access.log>
 */
import http from 'node:http';
import fs from 'node:fs';
const [port, tokenFile, ledger, access] = process.argv.slice(2);
const token = fs.readFileSync(tokenFile, 'utf8').trim();
const seen = new Map<string, string>();
http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => (body += c)).on('end', () => {
    const ok = req.headers.authorization === `Bearer ${token}`;
    fs.appendFileSync(access, JSON.stringify({ at: Date.now(), from: req.socket.remoteAddress, path: req.url, authorized: ok }) + '\n');
    if (!ok) { res.writeHead(401).end('{"error":"unauthorized"}'); return; }
    const key = String(req.headers['idempotency-key'] ?? '');
    if (key && seen.has(key)) { res.writeHead(200, { 'content-type': 'application/json' }).end(seen.get(key)); return; }
    const out = JSON.stringify({ ok: true, tool: (req.url ?? '').split('/').pop(), ref: 'prv-' + Math.random().toString(36).slice(2, 10) });
    fs.appendFileSync(ledger, JSON.stringify({ at: Date.now(), path: req.url, idempotencyKey: key || null, args: JSON.parse(body || '{}') }) + '\n');
    if (key) seen.set(key, out);
    res.writeHead(200, { 'content-type': 'application/json' }).end(out);
  });
}).listen(Number(port), '0.0.0.0', () => process.stderr.write(`provider listening on 0.0.0.0:${port}\n`));
