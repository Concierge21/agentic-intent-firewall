/** A tool behind AIF's MCP gateway, and why a copied credential is worth nothing. In one process, no network. Run: node examples/02-mcp-wrapper/index.ts */
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Firewall, SimulatedAdapter, defaultRules } from '../../src/index.ts';
import { HeldKey, PAYLOAD } from '../../src/agent-proof.ts';
import { DEFAULT_CREDENTIAL_TTL_MS, PROOF_WINDOW_MS } from '../../src/credentials.ts';
import { sha256 } from '../../src/crypto.ts';
import { createMcpGateway } from '../../src/mcp/gateway.ts';
import { agentIn } from '../../src/owner/protocol.ts';

const clock = { t: Date.now() }, now = () => clock.t;
const fw = new Firewall({ signingKey: 'example-only-signing-key-0123456789', now }), crm = new SimulatedAdapter('crm', { get_order: (a) => ({ id: a.id, state: 'shipped' }) });
fw.registerAdapter(crm); fw.registry.createOrg('shop', 'Example Shop', {});
fw.registry.addUser('shop', 'admin', 'ORG_ADMIN'); fw.registry.addUser('shop', 'owner', 'SECURITY_ENGINEER');
for (const name of ['get_order', 'delete_order']) fw.registerTool('admin', 'shop', { name, kind: name === 'get_order' ? 'read' : 'destructive', adapter: 'crm', params: { id: 'number' }, outputTrust: 'TRUSTED_SYSTEM' });
fw.publishPolicy('admin', 'shop', defaultRules(), 'example');
const { agentId } = fw.registerAgent('admin', 'shop', { name: 'order-bot', grants: { get_order: {} } });
const session = fw.openSession({ orgId: 'shop', agentId, userId: 'owner', instruction: 'Look up orders', intentContract: { objective: 'Look up orders', allowedKinds: ['read'] } });
const agent = agentIn(fw, { ticket: fw.issueAgentTicket('owner', 'shop', session.id).ticket, now });

// 1. An ordinary MCP client. The gateway signs each call with the session's short-lived credential.
const [a, b] = InMemoryTransport.createLinkedPair(), server = createMcpGateway(agent, { sessionId: session.id }), client = new Client({ name: 'example', version: '1.0.0' });
await Promise.all([server.connect(b), client.connect(a)]);
assert.deepEqual((await client.listTools()).tools.map((t) => t.name), ['get_order']);       // only what was granted
const order: any = await client.callTool({ name: 'get_order', arguments: { id: 5 } }); console.log('get_order through MCP ->', order.content[0].text);
assert.equal(order.isError, undefined); assert.match(order.content[0].text, /shipped/);
const gone: any = await client.callTool({ name: 'delete_order', arguments: { id: 5 } }); console.log('delete_order through MCP ->', gone.content[0].text.slice(0, 60));
assert.equal(gone.isError, true); await client.close();

// 2. What crosses the wire is a proof for one request, signed by a key that stays with its holder. Somebody who copies it gets nothing.
const key = new HeldKey(), ticket = fw.issueAgentTicket('owner', 'shop', session.id).ticket;
const credential = fw.enrollAgent(ticket, { publicKey: key.publicKey, possession: key.possession(sha256(ticket)) });
const request = (id: number) => ({ apiKey: '', sessionId: session.id, tool: 'get_order', args: { id }, requestId: `signed-request-${id}` });
const sign = (r: ReturnType<typeof request>) => key.proof(credential.credentialId, 'submit', PAYLOAD.submit(r), clock.t);
const send = async (what: string, proof: string, r: ReturnType<typeof request>) => { const o = await fw.submit({ ...r, apiKey: proof }), code = o.findings.map((f) => f.code).join(', '); console.log(`${what} -> ${o.status} ${code}`); return `${o.status} ${code}`.trim(); };
const proof = sign(request(6)), kept = sign(request(8));
assert.equal(await send('a signed request', proof, request(6)), 'EXECUTED');
assert.equal(await send('the same proof again', proof, request(6)), 'DENIED PROOF_REPLAYED');
assert.equal(await send('a proof for order 6 on order 7', sign(request(6)), request(7)), 'DENIED PROOF_MISMATCH');
clock.t += PROOF_WINDOW_MS + 1; assert.equal(await send('a proof kept for later', kept, request(8)), 'DENIED PROOF_STALE');
clock.t += DEFAULT_CREDENTIAL_TTL_MS; assert.equal(await send('a fresh proof of an expired credential', sign(request(9)), request(9)), 'DENIED CREDENTIAL_EXPIRED');
assert.deepEqual(crm.calls.map((c) => c.args.id), [5, 6]); fw.close(); console.log('02-mcp-wrapper: ok');
