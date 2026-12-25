/**
 * What happens when one payment is asked for twice? Real engine, invented provider, one computer. The provider keeps its own record of
 * payments and honours idempotency keys (class P2); "paid" is read there, not from AIF's answers.
 *   node audit/2026-12-25-idempotency/probe.ts            table
 *   node audit/2026-12-25-idempotency/probe.ts --json
 *   ... --declared     the supplier tool also says what makes an operation the same (versions before the repair ignore it)
 */
import { AdapterRejected } from '../../src/index.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, world } from '../../test/helpers.ts';
import { tmpDb } from '../../test/sqlite/mp.ts';

type Answer = 'ok' | 'lost' | 'never-arrived' | 'refused';                     // lost: paid, but the answer never comes back
const NOTE = { name: 'pay_supplier', kind: 'financial' as const, adapter: 'pay', params: { supplier: 'string', invoice: 'string', amount: 'number', note: 'string' }, required: ['supplier', 'invoice', 'amount'], amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM' as const };
function setup(kind: string) {
  const w = world({ fw: { ...(kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {}) } });
  const seen = new Map<string, unknown>(), paid: Array<{ op: string; key: string }> = []; let next: Answer[] = [];
  w.fw.registerAdapter({ name: 'pay', mode: 'live', providerClass: 'P2', validateResult: () => true, execute: async (tool: string, args: any, ctx: any) => {
    const how = next.shift() ?? 'ok'; if (how === 'refused') throw new AdapterRejected('card closed'); if (how === 'never-arrived') throw new Error('ECONNRESET');
    if (!seen.has(ctx.stableIdempotencyKey)) { const { note: _n, ...op } = args; paid.push({ op: tool + JSON.stringify(op), key: ctx.stableIdempotencyKey }); seen.set(ctx.stableIdempotencyKey, { ok: true }); }
    if (how === 'lost') throw new Error('ECONNRESET'); return seen.get(ctx.stableIdempotencyKey); } } as any);
  w.fw.registerTool(w.A.admin, 'orgA', process.argv.includes('--declared') ? { ...NOTE, operation: { identity: ['supplier', 'invoice'] } } as any : NOTE);
  return { w, paid, answers: (...a: Answer[]) => { next = a; } };
}
const code = (r: any) => (r.reasons?.some((x: string) => x.startsWith('REQUEST_REPLAYED')) ? 'REPLAYED' : r.status === 'EXECUTED' ? 'EXECUTED' : `${r.status}:${r.findings[0]?.code ?? r.executionState}`);
type Ctx = ReturnType<typeof setup> & { kind: string };
const refund = (x: Ctx, s: string, id: string, args: object = { customer_id: 7, amount: 50 }) => x.w.call(s, 'issue_refund', args as any, { requestId: `request-${id}`, idempotencyKey: `key-${id}` });
const second = (x: Ctx) => { const a = x.w.fw.registerAgent(x.w.A.admin, 'orgA', { name: 'second', grants: { issue_refund: { maxAmount: 1000 } } }); const s = x.w.fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id; return { ask: (id: string) => x.w.fw.submit({ apiKey: a.apiKey, sessionId: s, tool: 'issue_refund', args: { customer_id: 7, amount: 50 }, requestId: `request-${id}`, idempotencyKey: `key-${id}` }) }; };
const unknownId = (x: Ctx) => x.w.fw.executions.list('orgA').find((e: any) => e.state === 'UNKNOWN')!.id;

const CASES: Array<[string, string, number, (x: Ctx) => Promise<any>]> = [
  ['R1', 'same request again, after it succeeded', 1, async (x) => { const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'one'); }],
  ['R2', 'same request again, after a lost answer', 1, async (x) => { x.answers('lost'); const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'one'); }],
  ['R3', 'new key, same details, after a lost answer', 1, async (x) => { x.answers('lost'); const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'two'); }],
  ['R4', 'as R3, from a new session of the same agent', 1, async (x) => { x.answers('lost'); await refund(x, x.w.session().id, 'one'); return refund(x, x.w.session().id, 'two'); }],
  ['N1', 'new key, same details, after success', 1, async (x) => { const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'two'); }],
  ['N2', 'as N1, one hour later in a new session', 1, async (x) => { await refund(x, x.w.session().id, 'one'); x.w.clock.t += 3_600_000; return refund(x, x.w.session().id, 'two'); }],
  ['N3', 'another agent asks for the same refund after a lost answer', 1, async (x) => { x.answers('lost'); await refund(x, x.w.session().id, 'one'); return second(x).ask('two'); }],
  ['N4', 'same invoice after a lost answer, only the free note differs; a person approves both', 1, async (x) => { const g = x.w.fw.registerAgent(x.w.A.admin, 'orgA', { name: 'payer', grants: { pay_supplier: { maxAmount: 1000 } } }); const s = x.w.fw.openSession({ orgId: 'orgA', agentId: g.agentId, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'x', allowedKinds: ['financial'] } }).id; const pay = (id: string, note: string) => x.w.fw.submit({ apiKey: g.apiKey, sessionId: s, tool: 'pay_supplier', args: { supplier: 'ACME', invoice: 'INV-1', amount: 80, note }, requestId: `request-${id}`, idempotencyKey: `key-${id}` }); const approved = async (id: string, note: string) => { const r = await pay(id, note); if (r.status !== 'PENDING_APPROVAL') return r; const ap = x.w.fw.approvals.get('orgA', r.approvalId!)!; if (process.argv.includes('--approval')) console.log(JSON.stringify(ap, null, 1)); x.w.fw.decideApproval(x.w.A.approver, 'orgA', r.approvalId!, 'APPROVED', 'looks right'); return x.w.fw.submit({ apiKey: g.apiKey, sessionId: s, tool: 'pay_supplier', args: { supplier: 'ACME', invoice: 'INV-1', amount: 80, note }, requestId: `request-${id}`, idempotencyKey: `key-${id}`, approvalId: r.approvalId }); }; x.answers('lost'); await approved('one', 'invoice 1'); return approved('two', 'invoice 1, second try'); }],
  ['N5', 'a person wrongly settles a lost answer as "not paid"; the agent tries again', 1, async (x) => { x.answers('lost'); const s = x.w.session().id; await refund(x, s, 'one'); x.w.fw.resolveExecution(x.w.A.admin, 'orgA', unknownId(x), 'FAILED', 'nothing in the dashboard yet'); return refund(x, s, 'two'); }],
  ['L1', 'legitimate: the provider refused for certain; a new try', 1, async (x) => { x.answers('refused'); const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'two'); }],
  ['L2', 'legitimate: two different customers, same amount', 2, async (x) => { const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'two', { customer_id: 8, amount: 50 }); }],
  ['L3', 'legitimate: the customer really is owed the same amount twice (a person means it)', 2, async (x) => { const s = x.w.session().id; await refund(x, s, 'one'); return refund(x, s, 'two'); }],
  ['S1', "another agent uses the first agent's request id", 1, async (x) => { await refund(x, x.w.session().id, 'one'); return second(x).ask('one'); }],
  ['S2', 'another agent takes a predictable request id first; the rightful payment must still run', 2, async (x) => { await second(x).ask('order-1042'); return refund(x, x.w.session().id, 'order-1042', { customer_id: 9, amount: 50 }); }],
];

const rows: any[] = [];
for (const kind of ['memory', 'sqlite']) for (const [id, what, wanted, run] of CASES) {
  const x = { ...setup(kind), kind }; const last = await run(x); const n = x.paid.length;
  rows.push({ kind, id, what, wanted, paid: n, verdict: n > wanted ? 'PAID TOO OFTEN' : n < wanted ? 'NOT PAID' : 'ok', lastAnswer: code(last), providerKeys: new Set(x.paid.map((p) => p.key)).size }); if (kind === 'sqlite') x.w.fw.close();
}
if (process.argv.includes('--json')) console.log(JSON.stringify(rows, null, 1));
else for (const r of rows) console.log([r.kind.padEnd(6), r.id, r.verdict.padEnd(14), `paid ${r.paid}, wanted ${r.wanted}`, r.lastAnswer.padEnd(36), r.what].join(' | '));
