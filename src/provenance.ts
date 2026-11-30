import type { AuditEntry } from './audit.ts';

export interface PNode { id: string; type: 'instruction' | 'session' | 'external_content' | 'proposed_action' | 'policy_evaluation' | 'decision' | 'approval' | 'execution'; label: string; trust?: string; data: Record<string, unknown> }
export interface PEdge { from: string; to: string; relation: string; evidence: 'observed' | 'inferred' }
export interface ProvenanceGraph { nodes: PNode[]; edges: PEdge[]; legend: Record<'observed' | 'inferred', string> }

/**
 * Builds the Intent Provenance Graph for one session from the tamper-evident audit chain.
 * 'observed' edges were recorded by AIF at the time. 'inferred' edges come from session-level taint: AIF
 * cannot observe which retrieved content actually influenced the model, only that the agent had seen it.
 */
export function buildGraph(entries: AuditEntry[], sessionId: string): ProvenanceGraph {
  const nodes = new Map<string, PNode>(); const edges: PEdge[] = [];
  const node = (n: PNode) => { nodes.set(n.id, n); };
  const edge = (from: string, to: string, relation: string, evidence: PEdge['evidence']) => { edges.push({ from, to, relation, evidence }); };
  const mine = entries.filter((e) => e.data.sessionId === sessionId);
  const sid = `session:${sessionId}`;
  const opened = mine.find((e) => e.type === 'session.opened');
  node({ id: sid, type: 'session', label: `Agent session ${sessionId}`, data: { agentId: opened?.data.agentId, userId: opened?.data.userId, scopeTools: opened?.data.scopeTools } });
  if (opened) {
    node({ id: `instruction:${sessionId}`, type: 'instruction', label: 'Owner instruction (hash only)', trust: 'OWNER', data: { instructionHash: opened.data.instructionHash, userId: opened.data.userId } });
    edge(`instruction:${sessionId}`, sid, 'initiated', 'observed');
  }
  const ingests = mine.filter((e) => e.type === 'provenance.ingest');
  for (const e of ingests) {
    node({ id: `content:${e.seq}`, type: 'external_content', label: String(e.data.source), trust: String(e.data.trust), data: { contentHash: e.data.contentHash, injectionSignals: e.data.injectionSignals, injectionScore: e.data.injectionScore } });
    edge(`content:${e.seq}`, sid, 'entered the session', 'observed');
  }
  for (const d of mine.filter((e) => e.type === 'decision')) {
    const a = `action:${d.correlationId}`, p = `policy:${d.correlationId}`, dec = `decision:${d.correlationId}`;
    node({ id: a, type: 'proposed_action', label: String(d.data.tool), data: { argsHash: d.data.argsHash, resource: d.data.resource, args: d.data.args } });
    edge(sid, a, 'agent proposed', 'observed');
    node({ id: p, type: 'policy_evaluation', label: `Policy v${d.data.policyVersion}`, data: { matchedRules: d.data.matchedRules, risk: d.data.risk, riskScore: d.data.riskScore, riskFactors: d.data.riskFactors } });
    edge(a, p, 'evaluated against', 'observed');
    node({ id: dec, type: 'decision', label: String(d.data.decision), data: { status: d.data.status, reasons: d.data.reasons, findings: d.data.findings } });
    edge(p, dec, 'produced', 'observed');
    const prov = d.data.provenance as { tainted?: boolean } | undefined;
    if (prov?.tainted) for (const c of ingests) if (c.seq < d.seq && (nodes.get(`content:${c.seq}`)?.trust === 'UNTRUSTED_EXTERNAL')) edge(`content:${c.seq}`, a, 'may have influenced (session-level taint)', 'inferred');
    for (const r of entries.filter((e) => e.type === 'approval.requested' && e.correlationId === d.correlationId)) {
      const an = `approval:${r.data.approvalId}`;
      node({ id: an, type: 'approval', label: `Approval ${r.data.approvalId}`, data: { tool: r.data.tool, expiresAt: r.data.expiresAt, impact: r.data.impact } });
      edge(dec, an, 'suspended pending', 'observed');
    }
    if (d.data.approvalId && d.data.status === 'AUTHORIZED') {
      const an = `approval:${d.data.approvalId}`;
      if (nodes.has(an)) edge(an, dec, 'covered this exact operation', 'observed');
    }
    for (const x of entries.filter((e) => (e.type === 'execution' || e.type === 'exec.rejected') && e.correlationId === d.correlationId)) {
      const xn = `execution:${x.seq}`;
      node({ id: xn, type: 'execution', label: String(x.data.status ?? x.data.code), data: { adapterMode: x.data.adapterMode, resultHash: x.data.resultHash, error: x.data.error } });
      edge(dec, xn, 'led to', 'observed');
    }
  }
  for (const r of entries.filter((e) => e.type === 'approval.decided')) {
    const n = nodes.get(`approval:${r.data.approvalId}`);
    if (n) n.data = { ...n.data, decision: r.data.decision, decidedBy: r.data.by, reason: r.data.reason };
  }
  return { nodes: [...nodes.values()], edges, legend: { observed: 'Recorded by AIF at the time it happened.', inferred: 'Derived from session-level taint; AIF cannot observe model-internal causation.' } };
}
