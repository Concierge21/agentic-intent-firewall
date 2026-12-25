// Several AIF processes on one database, one credential. Waits for the go file, then does one thing with it.
import fs from 'node:fs'; import { createPrivateKey } from 'node:crypto';
import { Firewall, SimulatedAdapter } from '../../src/index.ts'; import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts'; import { openSqliteBackend } from '../../src/sqlite/index.ts';
const c = JSON.parse(process.argv[2]); const fw = new Firewall({ signingKey: c.key, backend: openSqliteBackend({ path: c.path, key: c.key, busyTimeoutMs: 20_000 }) }); let paid = 0;
fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: () => { paid++; return { ok: true }; } })); fw.registerAdapter(new SimulatedAdapter('crm', { get_customer: (a) => ({ id: a.id }) })); fw.backend.credentials.get(c.credentialId);
console.log('READY'); while (!fs.existsSync(c.goFile)) await new Promise((r) => setTimeout(r, 1));
const held = c.jwk && Object.assign(Object.create(HeldKey.prototype), { key: createPrivateKey({ key: c.jwk, format: 'jwk' }), publicKey: c.jwk.x }) as HeldKey; let r: unknown;
if (c.do === 'renew') { const n = new HeldKey(), p = { publicKey: n.publicKey, possession: n.possession(c.credentialId) }; try { const x = fw.renewAgent(held.proof(c.credentialId, 'renew', PAYLOAD.of(p), Date.now()), p); r = { ok: x.credentialId, jwk: (n as any).key.export({ format: 'jwk' }) }; } catch (e) { r = { code: (e as any).code }; } }
else if (c.do === 'send') { const o = await fw.submit({ ...c.req, apiKey: c.proof }); r = { status: o.status, code: o.findings[0]?.code, paid }; }
else if (c.do === 'loop') { let n = 0, code = ''; const end = Date.now() + 8000; while (Date.now() < end) { const q = { apiKey: '', sessionId: c.sessionId, tool: 'get_customer', args: { id: ++n } }; const at = Date.now(); const o = await fw.submit({ ...q, apiKey: held.proof(c.credentialId, 'submit', PAYLOAD.submit(q), Date.now()) }); if (o.status !== 'EXECUTED') { code = o.findings[0]?.code; break; } r = { lastStart: at }; if (n === 2) console.log('WORKING'); } r = { ...(r as object), n, code, stopped: Date.now() }; }
fw.close(); console.log('RESULT ' + JSON.stringify(r));
