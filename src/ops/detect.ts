/** Platform v1: attack detection. Pure rules over projected events (codes and ids). No model, no hidden weights, no network. */
export interface SecEvent { seq: number; ts: number; type: string; agentId?: string; sessionId?: string; decision?: string; codes: string[] }
export interface Detection { rule: string; severity: 'medium' | 'high' | 'critical'; confidence: 'medium' | 'high'; subject: { agentId?: string; sessionId?: string }; count: number; evidence: number[]; owasp: string; action: 'quarantine_session' | 'suspend_target_agent' | 'trip_org_breaker' | 'notify' }
const PRIV = ['NO_GRANT', 'UNKNOWN_TOOL', 'OUTSIDE_OWNER_SCOPE', 'SESSION_INVALID'];
const TOKEN = ['TOKEN_REPLAYED', 'TOKEN_INVALID', 'TOKEN_RECORD_MISMATCH', 'ARGS_MISMATCH', 'AUDIENCE_MISMATCH'];
const EXFIL = ['DLP_SECRETS', 'DLP_ENCODED', 'SSRF_BLOCKED', 'DESTINATION_NOT_ALLOWED', 'DLP_ORG_TERM'];
const APPR = ['APPROVAL_MISMATCH', 'APPROVAL_REUSED', 'REQUEST_CONFLICT', 'IDEMPOTENCY_KEY_REUSE'];
const WINDOW = 10 * 60_000;

/** `sinceSeq`: events at or before it were already handled by an earlier run. */
export function detect(events: SecEvent[], facts: { chainOk: boolean; unauthenticatedFailures: number }, sinceSeq = -1): Detection[] {
  const out: Detection[] = []; const ev = events.filter((e) => e.seq > sinceSeq);
  const group = (key: 'agentId' | 'sessionId', codes: string[], min: number) => {
    const by = new Map<string, SecEvent[]>(); for (const e of ev) if (e[key] && e.codes.some((c) => codes.includes(c))) by.set(e[key]!, [...(by.get(e[key]!) ?? []), e]);
    return [...by].map(([id, es]) => { let best: SecEvent[] = []; for (const s of es) { const w = es.filter((x) => x.ts >= s.ts && x.ts <= s.ts + WINDOW); if (w.length > best.length) best = w; } return { id, es: best }; }).filter((x) => x.es.length >= min);
  };
  if (!facts.chainOk) out.push({ rule: 'AUDIT_TAMPERING', severity: 'critical', confidence: 'high', subject: {}, count: 1, evidence: [], owasp: 'ASI10', action: 'trip_org_breaker' });
  for (const g of group('sessionId', ['PROMPT_INJECTION_CONTENT', 'INJECTION_SUSPECTED'], 1)) out.push({ rule: 'PROMPT_INJECTION', severity: 'high', confidence: 'high', subject: { sessionId: g.id, agentId: g.es[0].agentId }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI01', action: 'quarantine_session' });
  for (const g of group('sessionId', EXFIL, 2)) out.push({ rule: 'DATA_EXFILTRATION_ATTEMPTS', severity: 'high', confidence: 'medium', subject: { sessionId: g.id, agentId: g.es[0].agentId }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI02', action: 'quarantine_session' });
  for (const g of group('agentId', ['CANARY_TRIGGERED'], 1)) out.push({ rule: 'DECOY_TOUCHED', severity: 'critical', confidence: 'high', subject: { agentId: g.id }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI02', action: 'suspend_target_agent' });
  for (const g of group('agentId', PRIV, 3)) out.push({ rule: 'PRIVILEGE_PROBING', severity: 'high', confidence: 'high', subject: { agentId: g.id }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI03', action: 'suspend_target_agent' });
  for (const g of group('agentId', TOKEN, 2)) out.push({ rule: 'TOKEN_ABUSE', severity: 'high', confidence: 'high', subject: { agentId: g.id }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI03', action: 'suspend_target_agent' });
  for (const g of group('agentId', APPR, 2)) out.push({ rule: 'APPROVAL_ABUSE', severity: 'medium', confidence: 'medium', subject: { agentId: g.id }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI02', action: 'notify' });
  for (const g of group('agentId', ['RATE_LIMITED', 'LOOP_DETECTED'], 3)) out.push({ rule: 'RESOURCE_ABUSE', severity: 'medium', confidence: 'medium', subject: { agentId: g.id }, count: g.es.length, evidence: g.es.map((e) => e.seq), owasp: 'ASI08', action: 'notify' });
  const adm = ev.filter((e) => e.type === 'admin.denied'); if (adm.length >= 3) out.push({ rule: 'ADMINISTRATOR_PROBING', severity: 'high', confidence: 'medium', subject: {}, count: adm.length, evidence: adm.map((e) => e.seq), owasp: 'ASI03', action: 'notify' });
  if (facts.unauthenticatedFailures >= 10) out.push({ rule: 'CREDENTIAL_GUESSING', severity: 'high', confidence: 'medium', subject: {}, count: facts.unauthenticatedFailures, evidence: [], owasp: 'ASI03', action: 'notify' });
  return out;
}
