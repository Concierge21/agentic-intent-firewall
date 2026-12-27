/** NTF-1 as it was on `main` (18b1e07). Run it against that version: node --no-warnings audit/2026-12-27-ntf1/probe-before.ts <folder of a checkout>. All data is invented; nothing is sent. */
import path from 'node:path'; import { pathToFileURL } from 'node:url';
const root = path.resolve(process.argv[2] ?? '.'), load = (f: string) => import(pathToFileURL(path.join(root, f)).href);
const { world } = await load('test/helpers.ts'), { WebhookNotifier } = await load('src/notifier.ts'), { sendAlert } = await load('src/host/queue.ts');
const VALUES = ['104711', '450.75', 'acme.com', 'Ada Example', 'KD-', 'EXTRA'], shown = (t: string) => VALUES.filter((v) => t.includes(v)), out: Array<Record<string, unknown>> = [];
let raw: any, body = ''; const hook = new WebhookNotifier({ url: 'https://hook.example/x', secret: 'webhook-secret-0123456789', orgId: 'orgA', fetchImpl: (async (_u: unknown, o: any) => { body = o.body; return new Response('', { status: 200 }); }) as any });
const custom = { name: 'custom', mode: 'live', orgId: 'orgA', notify: async (a: any) => { raw = a; return hook.notify(a); } };
const run = async (name: string, contract: any, tool: string, args: any) => { const w = world({ fw: { notifier: custom }, contract: { objective: 'Help customers with refunds', allowedKinds: ['read', 'financial', 'disclose', 'write', 'destructive'], ...contract } }); raw = undefined; body = ''; const r = await w.call(w.session().id, tool, args, { idempotencyKey: 'k1' }); out.push({ case: name, status: r.status, webhook: shown(body), customNotifier: shown(JSON.stringify(raw ?? '')) }); };
const ask = { onDeviation: 'REQUIRE_APPROVAL' };
await run('ordinary approval', {}, 'issue_refund', { customer_id: 104711, amount: 450.75 });
await run('deviation: amount', { ...ask, maxAmountPerAction: 100 }, 'issue_refund', { customer_id: 104711, amount: 450.75 });
await run('deviation: destination', { ...ask, destinations: ['other.org'] }, 'send_email', { to: 'sam@acme.com', subject: 'x', body: 'to Ada Example' });
await run('deviation: customer number', { ...ask, resources: ['x:*'] }, 'delete_user', { user_id: 104711 });
{ let seen = ''; await sendAlert({ id: 'd', kind: 'alert.webhook', payload: { type: 'aif.x', text: 'Ada Example owes 450.75', extra: 'EXTRA' }, createdAt: Date.now(), attempts: 0, nextAt: 0, lastError: null }, 'https://hook.example/x', 's'.repeat(32), (async (_u: unknown, o: any) => { seen = o.body; return { ok: true, status: 200 }; }) as any).catch((e: Error) => { seen = 'refused: ' + e.name; }); out.push({ case: 'Host Manager: any text and field in a waiting alert', webhook: shown(seen) }); }
console.log(JSON.stringify(out, null, 1));
