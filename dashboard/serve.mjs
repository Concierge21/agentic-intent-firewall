/**
 * AIF Command Center: dashboard server.
 *  - Batch 7.1A: serves ./public (static, read-only, GET/HEAD, path-traversal safe, strict CSP).
 *  - Batch 7.2: when AIF_API_URL is set, also forwards a FIXED ALLOWLIST of read-only AIF API routes (plus login /
 *    logout) to that backend on the same origin, so the browser needs no CORS and the AIF API needs no configuration
 *    change. Everything else under /v1 is refused here with 405, so the dashboard cannot issue write operations.
 *    The proxy stores nothing, adds no credentials, never logs headers, bodies, query strings or tokens, and replaces
 *    any client-supplied X-Forwarded-For with the real peer address (honoured by AIF only if AIF_TRUST_PROXY lists this host).
 *  - Batch 7.3: the allowlist also forwards the seven read-only GET /v1/monitor/* views.
 *  - Batch 7.4: exactly ONE write route: POST /v1/approvals/apr_<16 hex>/decision, with its own checks here (JSON content
 *    type, 2 KiB cap, exact body shape incl. the REQUIRED expectedBindingHash, re-serialised canonical body, bearer
 *    present). Every POST must be same-origin (Origin / Sec-Fetch-Site). AIF still enforces authentication, RBAC,
 *    tenant isolation, separation of duties, state, binding and single decision; this server adds no authority.
 *  - Second factor: three more POSTs (start, confirm, remove) that act ONLY on the signed-in account, with the same checks.
 * Usage: [AIF_API_URL=http://127.0.0.1:8787] node dashboard/serve.mjs [port]      (default port 4173, binds 127.0.0.1)
 */
import http from 'node:http';
import { isIP } from 'node:net';
import { timingSafeEqual } from 'node:crypto';
import https from 'node:https';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(fileURLToPath(new URL('.', import.meta.url)), 'public');
const PORT = Number(process.argv[2] || process.env.PORT || 4173);
const TYPES = { '.html':'text/html; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.css':'text/css; charset=utf-8',
  '.svg':'image/svg+xml', '.json':'application/json; charset=utf-8', '.ico':'image/x-icon', '.map':'application/json' };
const SECURITY = {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

/* ---- Batch 7.2 proxy configuration ---- */
let API = null;
if (process.env.AIF_API_URL) {
  const u = new URL(process.env.AIF_API_URL);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('AIF_API_URL must be http(s)');
  if (u.username || u.password || (u.pathname !== '/' && u.pathname !== '') || u.search) throw new Error('AIF_API_URL must be a bare origin, e.g. http://127.0.0.1:8787');
  API = u;
}
/** Host runtime v1: when set, ONLY the host's front door may use this server (it sends this token), and the client address it reports is used. */
const GATE = process.env.AIF_DASHBOARD_GATE_TOKEN || null; delete process.env.AIF_DASHBOARD_GATE_TOKEN;
const fromGate = (req) => { const h = Buffer.from(String(req.headers['x-aif-gate'] || '')), g = Buffer.from(GATE); return h.length === g.length && timingSafeEqual(h, g); };
const clientIp = (req) => { const v = GATE ? String(req.headers['x-aif-client-ip'] || '') : ''; return isIP(v) ? v : (req.socket.remoteAddress || '').replace(/^::ffff:/, ''); };
const TIMEOUT_MS = Number(process.env.AIF_PROXY_TIMEOUT_MS || 15_000);
const BODY_LIMIT = 16 * 1024;
const ID = '[A-Za-z0-9_-]{1,80}';
/** The ONLY API routes the dashboard may reach. Read-only GETs, plus the existing admin login/logout. */
const ALLOW = [
  ['GET', /^\/v1\/health$/], ['GET', /^\/v1\/auth\/session$/], ['GET', /^\/v1\/status$/],
  ['GET', /^\/v1\/audit$/], ['GET', /^\/v1\/audit\/verify$/], ['GET', /^\/v1\/incidents$/],
  ['GET', /^\/v1\/approvals$/], ['GET', new RegExp(`^/v1/approvals/${ID}$`)],
  ['GET', /^\/v1\/executions$/], ['GET', new RegExp(`^/v1/executions/${ID}$`)],
  ['GET', new RegExp(`^/v1/agents/${ID}$`)], ['GET', /^\/v1\/policies\/current$/],
  // Batch 7.3: read-only monitoring views (GET only; the AIF API enforces their permissions)
  ['GET', /^\/v1\/monitor\/(agents|decisions|finance|approvals|executions|incidents|audit)$/],
  ['POST', /^\/v1\/auth\/login$/], ['POST', /^\/v1\/auth\/logout$/],
  // Batch 7.4: the only write route besides one's own second factor (human approval decisions), validated below before it is forwarded
  ['POST', /^\/v1\/approvals\/apr_[0-9a-f]{16}\/decision$/],
  // the caller's own second factor, validated below as well
  ['POST', /^\/v1\/auth\/second-factor\/(start|confirm|remove)$/],
];
const DECISION = /^\/v1\/approvals\/apr_[0-9a-f]{16}\/decision$/;
const SECOND = /^\/v1\/auth\/second-factor\/(start|confirm|remove)$/;
const DECISION_LIMIT = 2560;
const CODE = /^[A-Za-z0-9 -]{6,40}$/;
const badPassword = (p) => typeof p !== 'string' || p.length < 1 || p.length > 1024;
const parsed = (buf) => { try { const v = JSON.parse(buf.toString('utf8')); return v && typeof v === 'object' && !Array.isArray(v) ? v : undefined; } catch { return undefined; } };
/** Exact bodies: confirm { code }; start and remove { confirmPassword, confirmCode? }. */
function secondBody(path, buf) {
  const v = parsed(buf); if (!v) return { err: 'body must be a JSON object' }; const confirm = path.endsWith('/confirm'); const fields = confirm ? ['code'] : ['confirmPassword', 'confirmCode'];
  if (Object.keys(v).some((k) => !fields.includes(k))) return { err: 'unexpected field' };
  if (confirm ? v.code === undefined : badPassword(v.confirmPassword)) return { err: confirm ? 'code is required' : 'confirmPassword is required' };
  const c = confirm ? v.code : v.confirmCode; if (c !== undefined && (typeof c !== 'string' || !CODE.test(c))) return { err: 'the code has a wrong form' };
  return { body: JSON.stringify(confirm ? { code: c } : { confirmPassword: v.confirmPassword, ...(c !== undefined ? { confirmCode: c } : {}) }) };
}
/** Browser requests must come from this dashboard's own origin (non-browser clients send neither header). */
function sameOrigin(req) {
  const sfs = req.headers['sec-fetch-site'];
  if (sfs !== undefined && sfs !== 'same-origin' && sfs !== 'none') return false;
  const o = req.headers.origin;
  if (o === undefined) return true;
  try { const u = new URL(o); return (u.protocol === 'http:' || u.protocol === 'https:') && u.host === req.headers.host; } catch { return false; }
}
/** Exact decision body: { decision, expectedBindingHash, reason?, password?, code? } (password: required by AIF to approve). Returns the canonical JSON to forward, or an error message. */
function decisionBody(buf) {
  let v; try { v = JSON.parse(buf.toString('utf8')); } catch { return { err: 'body is not valid JSON' }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { err: 'body must be a JSON object' };
  for (const k of Object.keys(v)) if (!['decision', 'expectedBindingHash', 'reason', 'password', 'code'].includes(k)) return { err: `unexpected field: ${String(k).slice(0, 40)}` };
  if (v.decision !== 'APPROVED' && v.decision !== 'REJECTED') return { err: 'decision must be APPROVED or REJECTED' };
  if (typeof v.expectedBindingHash !== 'string' || !/^[0-9a-f]{64}$/.test(v.expectedBindingHash)) return { err: 'expectedBindingHash (64 lowercase hex) is required' };
  if (v.reason !== undefined && (typeof v.reason !== 'string' || v.reason.length > 1000)) return { err: 'reason must be a string of at most 1000 characters' };
  if (v.password !== undefined && (typeof v.password !== 'string' || v.password.length < 1 || v.password.length > 1024)) return { err: 'password must be a string of 1 to 1024 characters' };
  if (v.code !== undefined && (typeof v.code !== 'string' || !CODE.test(v.code))) return { err: 'the code has a wrong form' };
  return { body: JSON.stringify({ decision: v.decision, expectedBindingHash: v.expectedBindingHash, ...(v.reason !== undefined ? { reason: v.reason } : {}), ...(v.password !== undefined ? { password: v.password } : {}), ...(v.code !== undefined ? { code: v.code } : {}) }) };
}
const allowed = (method, path) => ALLOW.some(([m, re]) => m === method && re.test(path));
const log = (e) => { if (process.env.AIF_DASHBOARD_LOG !== '0') console.log(JSON.stringify({ t: new Date().toISOString(), ...e })); };

function jsonError(res, status, code, message) {
  if (res.headersSent) { res.destroy(); return; }
  res.writeHead(status, { ...SECURITY, 'content-type': 'application/json; charset=utf-8' }).end(JSON.stringify({ ok: false, error: { code, message } }));
}

async function proxy(req, res, path, search) {
  const t0 = Date.now();
  if (!API) return jsonError(res, 503, 'NO_BACKEND', 'this dashboard server has no AIF backend configured (set AIF_API_URL)');
  if (!allowed(req.method, path)) { log({ ev: 'proxy.refused', method: req.method, path }); return jsonError(res, 405, 'NOT_ALLOWED_BY_DASHBOARD', 'this API route is not forwarded by the dashboard (fixed allowlist)'); }
  if (req.method === 'POST' && !sameOrigin(req)) { log({ ev: 'proxy.refused', method: req.method, path, reason: 'cross-origin' }); return jsonError(res, 403, 'CROSS_ORIGIN_REFUSED', 'cross-origin requests are refused'); }
  const isSecond = req.method === 'POST' && SECOND.test(path); const isDecision = isSecond || (req.method === 'POST' && DECISION.test(path));   // both: strict checks
  if (isDecision) {
    if (!/^application\/json(\s*;|$)/i.test(String(req.headers['content-type'] || ''))) return jsonError(res, 415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json');
    if (typeof req.headers.authorization !== 'string' || !/^Bearer \S+$/.test(req.headers.authorization)) return jsonError(res, 401, 'UNAUTHENTICATED', 'sign in first');
  }
  const limit = isDecision ? DECISION_LIMIT : BODY_LIMIT;
  const chunks = []; let n = 0;
  try {
    for await (const c of req) { n += c.length; if (n > limit) return jsonError(res, 413, 'PAYLOAD_TOO_LARGE', 'request body too large'); chunks.push(c); }
  } catch { return jsonError(res, 400, 'BAD_REQUEST', 'request aborted'); }
  if (isDecision) {
    const d = isSecond ? secondBody(path, Buffer.concat(chunks)) : decisionBody(Buffer.concat(chunks));
    if (d.err) { log({ ev: 'proxy.refused', method: req.method, path, reason: isSecond ? 'second factor body' : 'decision body' }); return jsonError(res, 400, isSecond ? 'INVALID_BODY' : 'INVALID_DECISION_BODY', d.err); }
    chunks.length = 0; chunks.push(Buffer.from(d.body)); n = chunks[0].length;        // forward the canonical body, never the raw bytes
  }
  const headers = { accept: 'application/json', 'x-forwarded-for': clientIp(req) };
  if (typeof req.headers.authorization === 'string') headers.authorization = req.headers.authorization;
  if (req.method === 'POST' && n > 0) { headers['content-type'] = 'application/json'; headers['content-length'] = String(n); }
  const target = new URL(path + (search || ''), API);
  const up = (API.protocol === 'https:' ? https : http).request(target, { method: req.method, headers, timeout: TIMEOUT_MS }, (r) => {
    const out = [];
    r.on('data', (d) => out.push(d));
    r.on('end', () => {
      const body = Buffer.concat(out);
      const h = { ...SECURITY, 'content-type': r.headers['content-type'] || 'application/json; charset=utf-8', 'content-length': String(body.length) };
      if (r.headers['retry-after']) h['retry-after'] = r.headers['retry-after'];
      if (!res.headersSent) res.writeHead(r.statusCode || 502, h).end(body);
      log({ ev: 'proxy', method: req.method, path, status: r.statusCode, ms: Date.now() - t0 });
    });
    r.on('error', () => jsonError(res, 502, 'BAD_GATEWAY', 'the AIF backend closed the connection'));
  });
  up.on('timeout', () => { up.destroy(new Error('timeout')); });
  up.on('error', (e) => { const to = String(e && e.message) === 'timeout'; log({ ev: 'proxy.fail', method: req.method, path, reason: to ? 'timeout' : 'unreachable' }); jsonError(res, to ? 504 : 502, to ? 'BACKEND_TIMEOUT' : 'BACKEND_UNREACHABLE', to ? 'the AIF backend did not answer in time' : 'the AIF backend cannot be reached'); });
  up.end(n ? Buffer.concat(chunks) : undefined);
}

const server = http.createServer(async (req, res) => {
  try {
    if (GATE && !fromGate(req)) { jsonError(res, 403, 'GATE_ONLY', 'open AIF through its front door'); return; }
    const raw = req.url || '/';
    const q = raw.indexOf('?'); const rawPath = q < 0 ? raw : raw.slice(0, q); const search = q < 0 ? '' : raw.slice(q);
    let path;
    try { path = decodeURIComponent(rawPath); } catch { res.writeHead(400, SECURITY).end('bad request'); return; }
    if (path === '/v1' || path.startsWith('/v1/')) { await proxy(req, res, rawPath, search); return; }
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { allow: 'GET, HEAD' }).end(); return; }
    if (path === '/dashboard-config.json') {            // tells the page whether a live backend is configured; no secrets, no URL
      res.writeHead(200, { ...SECURITY, 'content-type': 'application/json; charset=utf-8' }).end(JSON.stringify({ liveBackend: !!API })); return;
    }
    if (path === '/' || path.endsWith('/')) path += 'index.html';
    const full = normalize(join(ROOT, path));
    if (full !== ROOT && !full.startsWith(ROOT + sep)) { res.writeHead(403).end('forbidden'); return; }       // no traversal outside ./public
    const body = await readFile(full);
    res.writeHead(200, { ...SECURITY, 'content-type': TYPES[extname(full)] || 'application/octet-stream' });
    res.end(req.method === 'HEAD' ? undefined : body);
  } catch { if (!res.headersSent) res.writeHead(404, { 'content-type': 'text/plain' }).end('not found'); }
});
server.listen(PORT, '127.0.0.1', () => {
  const a = server.address();
  console.log(`AIF Command Center → http://127.0.0.1:${a.port}  (${API ? `live backend: proxying the read-only allowlist to ${API.origin}` : 'demo only: no AIF_API_URL set'})`);
});
