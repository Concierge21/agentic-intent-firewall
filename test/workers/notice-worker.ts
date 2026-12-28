// One AIF process for test/security/notice-recovery.test.ts. It can be made to stop, as by a power cut (SIGKILL to itself), at one exact point of a delivery.
import { SimulatedAdapter } from '../../src/index.ts'; import { openSqliteBackend } from '../../src/sqlite/index.ts'; import { Firewall } from '../support/agent-client.ts'; import { WebhookNotifier } from '../../src/notifier.ts'; import { SECRET } from '../helpers.ts';
const c = JSON.parse(process.argv[2]) as { path: string; url?: string; urlB?: string; do: 'ask' | 'recover' | 'wait'; stop?: string; skew?: number; apiKey?: string; sessionId?: string; n?: number; attempts?: number };
const say = (k: string, x: unknown = '') => process.stdout.write(`${k} ${JSON.stringify(x)}\n`); const die = () => { process.kill(process.pid, 'SIGKILL'); };
const backend = openSqliteBackend({ path: c.path, key: SECRET }), hook = (url: string, orgId: string) => new WebhookNotifier({ url, secret: 'webhook-secret-0123456789', orgId, attempts: c.attempts ?? 1, backoffMs: 5, timeoutMs: 10_000 });
const N = backend.notices, before = (name: 'add' | 'claim' | 'settle', after = false) => { const f = (N as any)[name].bind(N); (N as any)[name] = (...x: any[]) => { if (!after) die(); const r = f(...x); if (after) die(); return r; }; };
if (c.stop === 'in the transaction') before('add', true); if (c.stop === 'before the first attempt') before('claim'); if (c.stop === 'after the claim, before anything is sent') { const f = backend.txDurable; let armed = false; const cl = N.claim.bind(N); N.claim = (...x) => { armed = true; return cl(...x); }; backend.txDurable = async (fn: any) => { const r = await f(fn); if (armed) die(); return r as any; }; }
if (c.stop === 'after the answer, before it is written down') before('settle');
const fw = new Firewall({ signingKey: SECRET, now: () => Date.now() + (c.skew ?? 0), backend, notifier: [...(c.url ? [hook(c.url, 'orgA')] : []), ...(c.urlB ? [hook(c.urlB, 'orgB')] : [])] } as any);
fw.registerAdapter(new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) })); fw.attestProviderClass('pay', 'P2', 'test fixture: stub double, not a provider evaluation');
say('READY');
if (c.do === 'ask') { const r = await fw.submit({ apiKey: c.apiKey!, sessionId: c.sessionId!, tool: 'issue_refund', args: { customer_id: 104711, amount: 450.75 }, requestId: 'crash-request-' + (c.n ?? 1), idempotencyKey: 'crash-request-' + (c.n ?? 1) } as any); say('RESULT', { status: r.status, approvalId: r.approvalId }); if (c.stop === 'after everything') die(); }
if (c.do === 'recover') say('RESULT', await fw.recoverNotices());
if (c.do === 'wait') { await new Promise((ok) => setTimeout(ok, 3000)); say('RESULT', N.list('orgA', 50).map((x) => x.state)); }
fw.close(); process.exit(0);
