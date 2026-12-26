/** One agent, one tool that moves money, one that sends mail: what AIF allows, refuses and holds for a person. Run: node examples/01-basic-guard/index.ts */
import assert from 'node:assert/strict';
import { Firewall, SimulatedAdapter, defaultRules } from '../../src/index.ts';
import { agentIn } from '../../src/owner/protocol.ts';

// 1. The owner's side: an organization, its people, its tools and the rules.
const fw = new Firewall({ signingKey: 'example-only-signing-key-0123456789' });
const pay = new SimulatedAdapter('pay', { issue_refund: (a) => ({ refunded: a.amount }) }), mail = new SimulatedAdapter('mail');
fw.registerAdapter(pay); fw.registerAdapter(mail);
fw.registry.createOrg('shop', 'Example Shop', { trustedDomains: ['shop.example'] });
fw.registry.addUser('shop', 'admin', 'ORG_ADMIN'); fw.registry.addUser('shop', 'owner', 'SECURITY_ENGINEER'); fw.registry.addUser('shop', 'boss', 'APPROVER');
fw.registerTool('admin', 'shop', { name: 'issue_refund', kind: 'financial', adapter: 'pay', params: { order: 'number', amount: 'number' }, amountField: 'amount', outputTrust: 'TRUSTED_SYSTEM',
  operation: { identity: ['order'], reference: ['order'], currency: 'EUR' } });      // what identifies a payment: without it a payment tool pays nothing
fw.registerTool('admin', 'shop', { name: 'send_email', kind: 'disclose', adapter: 'mail', params: { to: 'string', body: 'string' }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' });
fw.publishPolicy('admin', 'shop', defaultRules(), 'example');       // refunds above 100 need a person
const { agentId } = fw.registerAgent('admin', 'shop', { name: 'support-bot', grants: { issue_refund: { maxAmount: 1000 }, send_email: {} } });

// 2. A session is one task. The contract says what belongs to it, whatever the agent is told later.
const session = fw.openSession({ orgId: 'shop', agentId, userId: 'owner', instruction: 'Settle order 5',
  intentContract: { objective: 'Settle order 5', allowedTools: ['issue_refund', 'send_email'], maxAmountPerAction: 500, destinations: ['shop.example'] } });
const agent = agentIn(fw, { ticket: fw.issueAgentTicket('owner', 'shop', session.id).ticket });
let n = 0;
const call = async (tool: string, args: Record<string, unknown>, approvalId?: string) => {
  const o = await agent.submit({ apiKey: '', sessionId: session.id, tool, args, requestId: `example-${++n}`, idempotencyKey: `example-${n}`, approvalId });
  const rules = o.findings.map((f) => f.code); console.log(`${tool} ${JSON.stringify(args)} -> ${o.status} ${rules.join(', ')}`); return { ...o, rules };
};

// 3. Allowed: inside the contract and below the limit.
assert.equal((await call('issue_refund', { order: 5, amount: 40 })).status, 'EXECUTED');
// 4. Refused: more than the contract allows, and a look-alike address. Neither reaches the outside system.
const tooMuch = await call('issue_refund', { order: 5, amount: 900 }); assert.equal(tooMuch.status, 'DENIED'); assert.ok(tooMuch.rules.includes('INTENT_AMOUNT'));
const elsewhere = await call('send_email', { to: 'help@shop.example.evil.example', body: 'Order list' }); assert.equal(elsewhere.status, 'DENIED'); assert.ok(elsewhere.rules.includes('INTENT_DESTINATION'));
assert.equal(pay.calls.length, 1); assert.equal(mail.calls.length, 0);
// 5. Held: a person approves exactly this call. The approval fits no other amount and works once.
const held = await call('issue_refund', { order: 5, amount: 300 }); assert.equal(held.status, 'PENDING_APPROVAL');
fw.decideApproval('boss', 'shop', held.approvalId!, 'APPROVED', 'checked the order');
assert.notEqual((await call('issue_refund', { order: 5, amount: 301 }, held.approvalId)).status, 'EXECUTED');
assert.equal((await call('issue_refund', { order: 5, amount: 300 }, held.approvalId)).status, 'EXECUTED');
assert.notEqual((await call('issue_refund', { order: 5, amount: 300 }, held.approvalId)).status, 'EXECUTED');
assert.deepEqual(pay.calls.map((c) => c.args.amount), [40, 300]);
// 6. Everything is in the signed record: every request with its decision.
const decisions = fw.queryAudit('admin', 'shop', { type: 'decision' }).map((e) => e.data.decision);
console.log('recorded decisions:', decisions.join(', '));
assert.equal(decisions.length, n); assert.deepEqual(decisions.slice(0, 4), ['ALLOW', 'BLOCK', 'BLOCK', 'REQUIRE_APPROVAL']);
assert.equal(fw.verifyAudit('admin', 'shop').ok, true); fw.close(); console.log('01-basic-guard: ok');
