/**
 * Session 3 (criterion 15): the witness as a SEPARATE PROCESS with its own directory and key.
 * usage: node src/witness/server-main.ts <witness dir> <port>   (listens on 127.0.0.1 only)
 * POST /v1/checkpoints {checkpoint} -> {receipt} | 409 {code}; GET /v1/log -> entries; GET /v1/public-key -> {pem, id}
 */
import http from 'node:http';
import { Witness } from './witness.ts';
const [dir, port] = process.argv.slice(2);
const w = new Witness(dir);
http.createServer((req, res) => {
  const send = (code: number, o: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(o)); };
  let body = ''; req.on('data', (c) => { body += c; if (body.length > 65536) req.destroy(); }).on('end', () => {
    try {
      if (req.method === 'GET' && req.url === '/v1/public-key') return send(200, { pem: w.publicKeyPem, id: w.id });
      if (req.method === 'GET' && req.url === '/v1/log') return send(200, { entries: w.fullLog() });
      if (req.method === 'POST' && req.url === '/v1/checkpoints') { const r = w.submit(JSON.parse(body)); return r.ok ? send(200, r) : send(409, r); }
      send(404, { error: 'not found' });
    } catch (e) { send(400, { error: (e as Error).message }); }
  });
}).listen(Number(port), '127.0.0.1', () => process.stderr.write(`witness ${w.id} listening on 127.0.0.1:${port}\n`));
