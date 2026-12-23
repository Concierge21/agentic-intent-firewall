/**
 * Session 2 (criterion 14 groundwork): a standards-based MCP gateway. An MCP host (agent framework) connects to THIS server
 * instead of to the tools; every tools/call is a Firewall.submit() with the agent's AIF identity, so the full enforcement
 * path applies (contract, request identity, taint, DLP, destinations, approvals, breakers, audit, redaction).
 *
 * Identity: the gateway process is started with ONE agent key and ONE session (env AIF_AGENT_KEY / AIF_SESSION_ID or
 * options). The agent host holds only the MCP connection; tool credentials live inside AIF's adapters.
 *
 * Request identity: MCP has no stable per-operation id. A client MAY send params._meta["aif/requestId"] (stable across its
 * own retries). Session 3 (criterion 14, D-S3-4): otherwise the id is DERIVED from (session, tool, canonical arguments), so an
 * unmodified MCP client that repeats an identical call gets the stored outcome instead of a second execution, and tools that
 * require an idempotency key work without client changes (the derived id is used as that key). A client that genuinely wants
 * to repeat an identical operation must send its own aif/requestId. (Before Session 3 every call got a random id: a client
 * retry was a NEW request, and refunds were refused for lack of an idempotency key.)
 *
 * What this does NOT prove by itself: that an agent has no other route to the tools. That is a deployment property
 * (network egress, credential custody) and needs the sandbox proof required by criterion 14.
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { createHash } from 'node:crypto';
import { canonical } from '../crypto.ts';
import type { AgentEngine } from '../owner/protocol.ts';

const JSON_TYPE: Record<string, string> = { string: 'string', number: 'number', boolean: 'boolean', object: 'object', array: 'array' };

export interface McpGatewayOptions { /** ignored by a CredentialedEngine, which signs each call itself */ apiKey?: string; sessionId: string; name?: string }

export function createMcpGateway(fw: AgentEngine, o: McpGatewayOptions): Server {
  const server = new Server({ name: o.name ?? 'aif-mcp-gateway', version: '0.1.0' }, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    // discovery = exactly the tools this agent is granted (and the session allows), as AIF knows them
    const tools = await fw.agentToolCatalog(o.apiKey ?? '', o.sessionId);
    return {
      tools: tools.map((t) => ({
        name: t.name,
        description: `${t.kind} operation via AIF${t.sensitivity ? ` (${t.sensitivity})` : ''}. Every call is authorized, inspected and audited by the Agentic Intent Firewall.`,
        inputSchema: { type: 'object' as const, properties: Object.fromEntries(Object.entries(t.params).map(([k, v]) => [k, { type: JSON_TYPE[v] ?? 'string' }])), required: t.required ?? Object.keys(t.params), additionalProperties: false },
      })),
    };
  });

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const meta = (req.params as any)._meta ?? {};
    const supplied = typeof meta['aif/requestId'] === 'string' ? meta['aif/requestId'] : undefined;
    const derived = 'mcp.' + createHash('sha256').update(`${o.sessionId}\0${req.params.name}\0${canonical(req.params.arguments ?? {})}`).digest('hex').slice(0, 40);
    const requestId = supplied ?? derived;
    const idemSupplied = typeof meta['aif/idempotencyKey'] === 'string' ? meta['aif/idempotencyKey'] : undefined;
    const out = await fw.submit({ apiKey: o.apiKey ?? '', sessionId: o.sessionId, tool: req.params.name, args: (req.params.arguments ?? {}) as Record<string, unknown>, requestId,
      idempotencyKey: idemSupplied ?? (supplied ? undefined : derived), approvalId: typeof meta['aif/approvalId'] === 'string' ? meta['aif/approvalId'] : undefined });
    const summary = { status: out.status, decision: out.decision, correlationId: out.correlationId, requestId, requestIdSource: supplied ? 'client' : 'derived', executionState: out.executionState, approvalId: out.approvalId,
      reasons: out.reasons, findings: out.findings.map((f) => ({ code: f.code, detail: f.detail })) };
    if (out.status === 'EXECUTED') return { content: [{ type: 'text' as const, text: JSON.stringify(out.result ?? null) }], structuredContent: undefined, _meta: { 'aif/outcome': summary } };
    return { isError: true, content: [{ type: 'text' as const, text: `AIF ${out.status}: ${out.explanation}` }], _meta: { 'aif/outcome': summary } };
  });
  return server;
}
