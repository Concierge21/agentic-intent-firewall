// Session 3 (criterion 14, D-S3-4): an UNMODIFIED MCP client (no _meta) gets stable derived request ids: an identical retry is
// answered with the stored outcome (one provider effect), and idempotency-keyed tools work without client changes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpGateway } from '../../src/mcp/gateway.ts';
import { world } from '../helpers.ts';

async function connect(w: ReturnType<typeof world>, sessionId: string) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  await createMcpGateway(w.fw, { apiKey: w.apiKey, sessionId }).connect(a);
  const c = new Client({ name: 'plain-client', version: '1' }); await c.connect(b); return c;
}
const outcome = (r: any) => r._meta?.['aif/outcome'] ?? {};

test('no _meta: identical calls share a derived id; the retry replays the stored outcome and the provider sees one effect', async () => {
  const w = world(); const s = w.session(); const c = await connect(w, s.id);
  const r1 = await c.callTool({ name: 'bulk_update', arguments: { ids: [5] } });
  const r2 = await c.callTool({ name: 'bulk_update', arguments: { ids: [5] } });
  assert.equal(outcome(r1).requestIdSource, 'derived'); assert.equal(outcome(r1).requestId, outcome(r2).requestId);
  assert.equal(outcome(r2).status, 'EXECUTED'); assert.equal(w.crm.calls.filter((x) => x.tool === 'bulk_update').length, 1);
  const r3 = await c.callTool({ name: 'bulk_update', arguments: { ids: [6] } });
  assert.notEqual(outcome(r3).requestId, outcome(r1).requestId, 'a different operation gets a different id');
  assert.equal(w.crm.calls.filter((x) => x.tool === 'bulk_update').length, 2);
});

test('no _meta: a tool that requires an idempotency key works (derived key); an explicit client id still wins', async () => {
  const w = world(); const s = w.session(); const c = await connect(w, s.id);
  const r = await c.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5 } });
  assert.equal(outcome(r).status, 'EXECUTED', JSON.stringify(r.content)); assert.equal(w.pay.calls.length, 1);
  const again = await c.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5 } });
  assert.equal(w.pay.calls.length, 1, 'the identical refund is not paid twice');
  assert.equal(outcome(again).status, 'EXECUTED');
  const explicit = await c.callTool({ name: 'issue_refund', arguments: { customer_id: 7, amount: 5 }, _meta: { 'aif/requestId': 'client-chosen-0001', 'aif/idempotencyKey': 'client-chosen-0001' } });
  assert.equal(outcome(explicit).requestIdSource, 'client'); assert.equal(outcome(explicit).requestId, 'client-chosen-0001');
});
