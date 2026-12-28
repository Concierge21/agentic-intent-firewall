import { hashOf, hmacHex, randomId, randomSecret, safeEqual, sha256 } from '../crypto.ts';
import type { Keyring } from '../keyring.ts';
import { redact } from '../audit.ts';
import type { AuditEntry } from '../audit.ts';
import { applyDecision, type ApprovalKeys, bindingOf, boundFields, checkApproval } from '../approvals.ts';
import type { Approval, ApprovalCheck, ApprovalStatus, BindingInput } from '../approvals.ts';
import { TRANSITIONS } from '../executions.ts';
import type { BeginResult, ExecutionRecord } from '../executions.ts';
import { OPERATION_MOVES, operationStateAfter } from '../operations.ts';
import type { Evidence, HistoryGap, OperationRecord, OperationState, Reconciliation } from '../operations.ts';
import { validateRules } from '../policy.ts';
import type { PolicyVersion } from '../policy.ts';
import type { AgentCredentialRecord, AgentTicket, CounterPort, CredentialPort, CredentialWhere, DlpPolicyPort, IntentPort, NoticePort, OutgoingPort, StoredNotice } from '../ports.ts';
import type { DlpPolicy } from '../dlp.ts';
import type { DispatchResult, IntentEntry, IntentJournalPort, IntentState } from '../eij.ts';
import type { SessionUsage, StoredContract } from '../intent.ts';
import type { AgentTaint, AdminCredential, AdminTokenRecord, ApprovalPort, AuditPort, AuthPort, SecondFactor, DirectoryPort, IncidentPort, LedgerPort, MapLike, PolicyPort, SpendIdemPort, ThrottleResult, ThrottleScope } from '../ports.ts';
import { checkPasswordHash, checkTokenRecord, checkSecondFactor } from '../auth-store.ts';
import { PERMISSIONS, buildOrg, mintAgent, normalizeTool, parseAgentKey } from '../registry.ts';
import { AifError, UNSEEN } from '../types.ts';
import type { AgentRecord, ExecState, Incident, OrgRecord, Permission, Role, SessionRecord, ToolSpec, UserRecord } from '../types.ts';
import type { Db } from './db.ts';

/*
 * SECURITY NOTE ON SQL: every value reaches SQLite as a bound parameter. The only text interpolated into SQL is
 * (a) constant table names inside this file, (b) a list of "?" placeholders whose COUNT depends on a fixed array
 * length, and (c) fixed json_extract paths. No caller-supplied string is ever concatenated into a statement.
 */
type Row = Record<string, any>;
const J = JSON.stringify, P = (s: any) => JSON.parse(s as string);
const DAY = 86_400_000;
const micro = (x: number) => Math.round(x * 1e6);                  // spend is tracked in integer micro-units: no float drift across reserve/release
function deepFreeze<T>(o: T): T { if (o && typeof o === 'object' && !Object.isFrozen(o)) { Object.freeze(o); Object.values(o).forEach(deepFreeze); } return o; }

/* ------------------------------------------------------------------ directory */
const orgOf = (r: Row): OrgRecord => ({ id: r.id, name: r.name, suspended: r.suspended === 1, trustedDomains: P(r.trusted_domains), defaults: P(r.defaults), riskMapping: P(r.risk_mapping) });
const agentOf = (r: Row): AgentRecord => ({ id: r.id, orgId: r.org_id, name: r.name, keyHash: r.key_hash, status: r.status, epoch: Number(r.epoch), grants: P(r.grants), limits: P(r.limits), environment: r.environment, keyIssuedAt: r.key_issued_at ?? undefined });
const sessionOf = (r: Row): SessionRecord => ({ id: r.id, orgId: r.org_id, agentId: r.agent_id, userId: r.user_id, instruction: r.instruction, scopeTools: r.scope_tools ? P(r.scope_tools) : undefined, tainted: r.tainted === 1, injectionSuspected: r.injection_suspected === 1, taintSources: P(r.taint_sources), createdAt: Number(r.created_at), expiresAt: Number(r.expires_at) });

export class SqliteRegistry implements DirectoryPort {
  orgs: MapLike<OrgRecord>; users: MapLike<UserRecord>; agents: MapLike<AgentRecord>; sessions: MapLike<SessionRecord>;
  private db: Db;
  constructor(db: Db) {
    this.db = db;
    const mk = <T>(table: 'orgs' | 'users' | 'agents' | 'sessions', map: (r: Row) => T): MapLike<T> => ({
      get: (id) => { const r = db.get<Row>(`SELECT * FROM ${table} WHERE id=?`, id); return r ? map(r) : undefined; },
      has: (id) => db.get(`SELECT 1 AS x FROM ${table} WHERE id=?`, id) !== undefined,
    });
    this.orgs = mk('orgs', orgOf); this.agents = mk('agents', agentOf); this.sessions = mk('sessions', sessionOf);
    this.users = mk<UserRecord>('users', (r) => ({ id: r.id, orgId: r.org_id, role: r.role as Role }));
  }
  createOrg(id: string, name: string, opts: Parameters<DirectoryPort['createOrg']>[2] = {}): OrgRecord {
    if (this.orgs.has(id)) throw new AifError('CONFLICT', 'organization exists');
    const o = buildOrg(id, name, opts);
    this.db.run('INSERT INTO orgs (id,name,suspended,trusted_domains,defaults,risk_mapping) VALUES (?,?,0,?,?,?)', id, name, J(o.trustedDomains), J(o.defaults), J(o.riskMapping));
    return o;
  }
  addUser(orgId: string, id: string, role: Role): UserRecord {
    if (!this.orgs.has(orgId)) throw new AifError('NOT_FOUND', 'organization');
    if (this.users.has(id)) throw new AifError('CONFLICT', 'user id taken');
    this.db.run('INSERT INTO users (id, org_id, role) VALUES (?,?,?)', id, orgId, role);
    return { id, orgId, role };
  }
  assertCan(userId: string, orgId: string, perm: Permission): UserRecord {
    const u = this.users.get(userId);
    if (!u || u.orgId !== orgId || !PERMISSIONS[u.role]?.has(perm)) throw new AifError('FORBIDDEN', `not permitted: ${perm}`);
    return u;
  }
  registerTool(orgId: string, spec: ToolSpec): ToolSpec {
    if (!this.orgs.has(orgId)) throw new AifError('NOT_FOUND', 'organization');
    const s = normalizeTool(spec);
    this.db.run('INSERT INTO tools (org_id,name,spec) VALUES (?,?,?) ON CONFLICT(org_id,name) DO UPDATE SET spec=excluded.spec', orgId, s.name, J(s));
    return s;
  }
  tools(orgId: string): ToolSpec[] { return this.db.all<Row>('SELECT spec FROM tools WHERE org_id=? ORDER BY name', orgId).map((r) => P(r.spec)); }
  tool(orgId: string, name: string): ToolSpec | undefined { const r = this.db.get<Row>('SELECT spec FROM tools WHERE org_id=? AND name=?', orgId, String(name)); return r ? P(r.spec) : undefined; }
  registerAgent(orgId: string, p: Parameters<DirectoryPort['registerAgent']>[1]) {
    for (const t of Object.keys(p.grants)) if (!this.tool(orgId, t)) throw new AifError('INVALID', `grant for unregistered tool '${t}'`);
    const m = mintAgent(orgId, p);
    this.db.run('INSERT INTO agents (id,org_id,name,key_hash,status,epoch,grants,limits,environment) VALUES (?,?,?,?,?,?,?,?,?)', m.agent.id, orgId, m.agent.name, m.agent.keyHash, 'active', 1, J(m.agent.grants), J(m.agent.limits), m.agent.environment);
    return m;
  }
  rotateKey(agent: AgentRecord): string {
    const secret = randomSecret();
    if (this.db.run('UPDATE agents SET key_hash=?, epoch=epoch+1 WHERE id=?', sha256(secret), agent.id) !== 1) throw new AifError('NOT_FOUND', 'agent');
    return `aifk.${agent.id}.${secret}`;
  }
  authenticate(apiKey: string): AgentRecord | null {
    const k = parseAgentKey(apiKey); if (!k) return null;
    const a = this.agents.get(k.id);
    if (!a || a.status === 'revoked') return null;
    return safeEqual(a.keyHash, sha256(k.secret)) ? a : null;
  }
  openSession(p: Parameters<DirectoryPort['openSession']>[0], now: number): SessionRecord {
    const a = this.agents.get(p.agentId);
    if (!a || a.orgId !== p.orgId) throw new AifError('NOT_FOUND', 'agent');
    const s: SessionRecord = { id: randomId('ses', 8), orgId: p.orgId, agentId: p.agentId, userId: p.userId, instruction: p.instruction, scopeTools: p.scopeTools, tainted: false, injectionSuspected: false, taintSources: [], createdAt: now, expiresAt: now + p.ttlMs };
    this.db.run('INSERT INTO sessions (id,org_id,agent_id,user_id,instruction,scope_tools,tainted,injection_suspected,taint_sources,created_at,expires_at) VALUES (?,?,?,?,?,?,0,0,?,?,?)', s.id, s.orgId, s.agentId, s.userId, s.instruction, s.scopeTools ? J(s.scopeTools) : null, '[]', now, s.expiresAt);
    return s;
  }
  setAgentStatus(agentId: string, status: AgentRecord['status'], bumpEpoch: boolean): void {
    if (this.db.run('UPDATE agents SET status=?, epoch=epoch+? WHERE id=?', status, bumpEpoch ? 1 : 0, agentId) !== 1) throw new AifError('NOT_FOUND', 'agent');
  }
  setKeyIssuedAt(agentId: string, ts: number): void { this.db.run('UPDATE agents SET key_issued_at=? WHERE id=?', ts, agentId); }
  /** Batch 7.3 (read-only): the agents of one organization (uses idx_agents_org). */
  listAgents(orgId: string): AgentRecord[] { return this.db.all<Row>('SELECT * FROM agents WHERE org_id=? ORDER BY id', orgId).map(agentOf); }
  setOrgSuspended(orgId: string, on: boolean): void { if (this.db.run('UPDATE orgs SET suspended=? WHERE id=?', on, orgId) !== 1) throw new AifError('NOT_FOUND', 'organization'); }
  taintSession(sessionId: string, source: string, injection: boolean): void {
    // ONE statement: the append and the flag change are atomic even with concurrent writers
    const n = this.db.run(`UPDATE sessions SET tainted=1, taint_sources=json_insert(taint_sources,'$[#]',?), injection_suspected=(injection_suspected OR ?) WHERE id=?`, source, injection, sessionId);
    if (n !== 1) throw new AifError('NOT_FOUND', 'session');
  }
  agentTaint(s: SessionRecord): AgentTaint {
    const l = this.db.all<Row>('SELECT id, tainted, injection_suspected i, json_array_length(taint_sources) n, (SELECT count(*) FROM json_each(taint_sources) WHERE value<>?) seen FROM sessions WHERE agent_id=? AND (id=? OR (tainted=1 AND expires_at>=?))', UNSEEN, s.agentId, s.id, s.createdAt);
    return { tainted: l.some((x) => x.tainted === 1), injectionSuspected: l.some((x) => x.i === 1), marks: l.reduce((n, x) => n + Number(x.n), 0), from: l.filter((x) => x.tainted === 1 && x.id !== s.id).map((x) => x.id), unseenOnly: l.every((x) => Number(x.seen) === 0) };
  }
  endSessionsOf(orgId: string, agentId: string, now: number): number { return this.db.run('UPDATE sessions SET expires_at=? WHERE agent_id=? AND org_id=? AND expires_at>?', now, agentId, orgId, now); }
  endSession(orgId: string, sessionId: string, now: number): void { if (this.db.run('UPDATE sessions SET expires_at=min(expires_at,?) WHERE id=? AND org_id=?', now, sessionId, orgId) !== 1) throw new AifError('NOT_FOUND', 'session'); }
  resumeSession(orgId: string, sessionId: string, mark: string, until: number): void {
    const n = this.db.run(`UPDATE sessions SET expires_at=max(expires_at,?), taint_sources=json_insert(taint_sources,'$[#]',?) WHERE id=? AND org_id=?`, until, mark, sessionId, orgId);
    if (n !== 1) throw new AifError('NOT_FOUND', 'session');
  }
}

/* ------------------------------------------------------------------ policies */
export class SqlitePolicies implements PolicyPort {
  private db: Db; private cache = new Map<string, PolicyVersion>();
  constructor(db: Db) { this.db = db; }
  private empty(orgId: string): PolicyVersion { return deepFreeze({ orgId, version: 0, rules: [], note: 'none', changedBy: 'system', ts: 0, prevHash: 'GENESIS', hash: 'GENESIS' }); }
  private map(r: Row): PolicyVersion { return deepFreeze({ orgId: r.org_id, version: Number(r.version), rules: P(r.rules), note: r.note, changedBy: r.changed_by, ts: Number(r.ts), prevHash: r.prev_hash, hash: r.hash }); }
  current(orgId: string): PolicyVersion {
    const head = this.db.get<Row>('SELECT version, hash FROM policy_versions WHERE org_id=? ORDER BY version DESC LIMIT 1', orgId);
    if (!head) return this.empty(orgId);
    const c = this.cache.get(orgId);
    if (c && c.hash === head.hash) return c;                       // a publish by ANOTHER process changes the head hash, so the cache cannot go stale
    const v = this.map(this.db.get<Row>('SELECT * FROM policy_versions WHERE org_id=? AND version=?', orgId, head.version)!);
    this.cache.set(orgId, v); return v;
  }
  publish(orgId: string, rules: unknown, changedBy: string, note: string, now: number): PolicyVersion {
    const valid = validateRules(rules);
    return this.db.tx(() => {
      const last = this.db.get<Row>('SELECT version, hash FROM policy_versions WHERE org_id=? ORDER BY version DESC LIMIT 1', orgId);
      const body = { orgId, version: last ? Number(last.version) + 1 : 1, rules: valid, note, changedBy, ts: now, prevHash: last ? last.hash : 'GENESIS' };
      const hash = hashOf(body);
      this.db.run('INSERT INTO policy_versions (org_id,version,rules,note,changed_by,ts,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?)', orgId, body.version, J(valid), note, changedBy, now, body.prevHash, hash);
      return deepFreeze({ ...body, hash });
    });
  }
  history(orgId: string): PolicyVersion[] { return this.db.all<Row>('SELECT * FROM policy_versions WHERE org_id=? ORDER BY version', orgId).map((r) => this.map(r)); }
  verify(orgId: string): boolean {
    let prev = 'GENESIS';
    for (const v of this.history(orgId)) { const { hash, ...body } = v; if (v.prevHash !== prev || hashOf(body) !== hash) return false; prev = hash; }
    return true;
  }
}

/* ------------------------------------------------------------------ approvals */
const approvalOf = (r: Row): Approval => ({
  id: r.id, orgId: r.org_id, agentId: r.agent_id, sessionId: r.session_id, requestedBy: r.requested_by, tool: r.tool, args: P(r.args),
  policyVersion: Number(r.policy_version), dedupeKey: r.dedupe_key, bindingHash: r.binding_hash, status: r.status as ApprovalStatus,
  createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), decidedBy: r.decided_by ?? undefined, decidedAt: r.decided_at ?? undefined,
  reason: r.reason ?? undefined, sig: r.sig ?? undefined, summary: P(r.summary),
});
export class SqliteApprovals implements ApprovalPort {
  private db: Db; private key: ApprovalKeys;
  constructor(db: Db, key: Buffer | string, keyring?: Keyring) { this.db = db; this.key = { root: key, keyring }; }
  create(b: BindingInput & { requestedBy: string; summary: Approval['summary'] }, now: number, ttlMs: number): Approval {
    return this.db.tx(() => {
      const bound = boundFields(b); const dedupeKey = hashOf(bound);
      this.db.run(`UPDATE approvals SET status='EXPIRED' WHERE dedupe_key=? AND status='PENDING' AND expires_at<=?`, dedupeKey, now);
      const ex = this.db.get<Row>(`SELECT * FROM approvals WHERE dedupe_key=? AND status='PENDING'`, dedupeKey);
      if (ex) return approvalOf(ex);
      const expiresAt = now + ttlMs, id = randomId('apr', 8), bindingHash = bindingOf(bound, expiresAt);
      this.db.run(`INSERT INTO approvals (id,org_id,agent_id,session_id,requested_by,tool,args,policy_version,dedupe_key,binding_hash,status,created_at,expires_at,summary) VALUES (?,?,?,?,?,?,?,?,?,?,'PENDING',?,?,?)`,
        id, b.orgId, b.agentId, b.sessionId, b.requestedBy, b.tool, J(b.args), b.policyVersion, dedupeKey, bindingHash, now, expiresAt, J(b.summary));
      return approvalOf(this.db.get<Row>('SELECT * FROM approvals WHERE id=?', id)!);
    });
  }
  get(orgId: string, id: string): Approval | undefined { const r = this.db.get<Row>('SELECT * FROM approvals WHERE id=? AND org_id=?', id, orgId); return r ? approvalOf(r) : undefined; }
  list(orgId: string, status?: ApprovalStatus): Approval[] {
    const rows = status ? this.db.all<Row>('SELECT * FROM approvals WHERE org_id=? AND status=? ORDER BY created_at, rowid', orgId, status) : this.db.all<Row>('SELECT * FROM approvals WHERE org_id=? ORDER BY created_at, rowid', orgId);
    return rows.map(approvalOf);
  }
  decide(approvalId: string, approver: UserRecord, decision: 'APPROVED' | 'REJECTED', reason: string, now: number): Approval {
    return this.db.tx(() => {
      const r = this.db.get<Row>('SELECT * FROM approvals WHERE id=?', approvalId);
      if (!r || r.org_id !== approver.orgId) throw new AifError('NOT_FOUND', 'approval');
      const a = approvalOf(r);
      applyDecision(this.key, a, approver, decision, reason, now);          // the SAME pure rules as the in-memory store
      // compare-and-set: two approvers racing (even in different processes) => exactly one UPDATE changes a row
      const n = this.db.run(`UPDATE approvals SET status=?, decided_by=?, decided_at=?, reason=?, sig=? WHERE id=? AND status='PENDING'`, a.status, a.decidedBy, a.decidedAt, a.reason, a.sig, approvalId);
      if (n !== 1) throw new AifError('INVALID_STATE', 'approval was decided concurrently');
      return a;
    });
  }
  validate(orgId: string, id: string, cur: BindingInput, now: number): ApprovalCheck {
    const a = this.get(orgId, id);
    const r = checkApproval(this.key, a, cur, now);
    if (!r.ok && r.expire && a) this.db.run(`UPDATE approvals SET status='EXPIRED' WHERE id=? AND status='APPROVED'`, id);
    return r;
  }
  /** Compare-and-set. SQLite serializes writers, so of any number of processes exactly one UPDATE changes the row. */
  consume(id: string, orgId?: string): boolean {
    return orgId === undefined
      ? this.db.run(`UPDATE approvals SET status='CONSUMED' WHERE id=? AND status='APPROVED'`, id) === 1
      : this.db.run(`UPDATE approvals SET status='CONSUMED' WHERE id=? AND org_id=? AND status='APPROVED'`, id, orgId) === 1;
  }
  revoke(orgId: string, id: string): boolean { return this.db.run(`UPDATE approvals SET status='REVOKED' WHERE id=? AND org_id=? AND status IN ('PENDING','APPROVED')`, id, orgId) === 1; }
  revokeOpen(orgId: string, agentId?: string): number {
    return agentId
      ? this.db.run(`UPDATE approvals SET status='REVOKED' WHERE org_id=? AND agent_id=? AND status IN ('PENDING','APPROVED')`, orgId, agentId)
      : this.db.run(`UPDATE approvals SET status='REVOKED' WHERE org_id=? AND status IN ('PENDING','APPROVED')`, orgId);
  }
}

/* ------------------------------------------------------------------ audit */
const entryOf = (r: Row): AuditEntry => ({ seq: Number(r.seq), ts: Number(r.ts), orgId: r.org_id, type: r.type, correlationId: r.correlation_id, data: P(r.data), prevHash: r.prev_hash, hash: r.hash, sig: r.sig });
export class SqliteAudit implements AuditPort {
  private db: Db; private key: Buffer | string; private kr?: Keyring;
  constructor(db: Db, key: Buffer | string, keyring?: Keyring) { this.db = db; this.key = key; this.kr = keyring; }
  append(orgId: string, type: string, correlationId: string, data: Record<string, unknown>, now: number): AuditEntry {
    return this.db.tx(() => {     // read-last + insert under the write lock: concurrent processes cannot fork the chain
      const last = this.db.get<Row>('SELECT seq, hash FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 1', orgId);
      const body = { seq: last ? Number(last.seq) + 1 : 0, ts: now, orgId, type, correlationId, data: redact(data) as Record<string, unknown>, prevHash: last ? last.hash : 'GENESIS' };
      const hash = hashOf(body); const sig = this.kr ? this.kr.signAudit(hash) : hmacHex(this.key, hash);
      this.db.run('INSERT INTO audit (org_id,seq,ts,type,correlation_id,data,prev_hash,hash,sig) VALUES (?,?,?,?,?,?,?,?,?)', orgId, body.seq, now, type, correlationId, J(body.data), body.prevHash, hash, sig);
      return { ...body, hash, sig };
    });
  }
  verify(orgId: string) {
    let prev = 'GENESIS', i = 0;
    for (const r of this.db.all<Row>('SELECT * FROM audit WHERE org_id=? ORDER BY seq', orgId)) {
      const e = entryOf(r); const { hash, sig, ...body } = e;
      if (e.seq !== i) return { ok: false, checked: i, brokenAt: i, reason: 'missing entry (sequence gap)' };
      if (e.prevHash !== prev) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'broken hash link' };
      if (hashOf(body) !== hash) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'entry content altered' };
      if (this.kr) { const v = this.kr.verifyAudit(hash, sig, e.ts); if (!v.ok) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: v.reason }; }
      else if (!safeEqual(sig, hmacHex(this.key, hash))) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'invalid signature' };
      prev = hash; i++;
    }
    return { ok: true, checked: i };
  }
  head(orgId: string) { const r = this.db.get<Row>('SELECT seq, hash, sig FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 1', orgId); return r ? { seq: Number(r.seq), hash: r.hash, sig: r.sig } : null; }
  query(orgId: string, f: Parameters<AuditPort['query']>[1] = {}): AuditEntry[] {
    const w: string[] = ['org_id=?']; const p: any[] = [orgId];
    if (f.type) { w.push('type=?'); p.push(f.type); }
    if (f.correlationId) { w.push('correlation_id=?'); p.push(f.correlationId); }
    if (f.from !== undefined) { w.push('ts>=?'); p.push(f.from); }
    if (f.to !== undefined) { w.push('ts<=?'); p.push(f.to); }
    if (f.agentId) { w.push(`json_extract(data,'$.agentId')=?`); p.push(f.agentId); }
    if (f.tool) { w.push(`json_extract(data,'$.tool')=?`); p.push(f.tool); }
    if (f.decision) { w.push(`json_extract(data,'$.decision')=?`); p.push(f.decision); }
    return this.db.all<Row>(`SELECT * FROM audit WHERE ${w.join(' AND ')} ORDER BY seq`, ...p).map(entryOf);
  }
  exportJsonl(orgId: string): string { return this.query(orgId).map((e) => JSON.stringify(e)).join('\n'); }
  _unsafeChain(orgId: string): AuditEntry[] { return this.query(orgId); }
}

/* ------------------------------------------------------------------ operations: also read by the rollback guard, which keeps a copy outside the database */
const evidenceRows = (db: Db, id: string): Reconciliation[] => db.all<Row>('SELECT * FROM reconciliations WHERE execution_id=? ORDER BY seq', id).map((e) => ({ outcome: e.outcome, source: e.source, reference: e.reference, checkedAt: Number(e.checked_at), note: e.note, by: e.by_user, at: Number(e.at) }));
export function operationRow(db: Db, r: Row): OperationRecord {
  const e = db.get<Row>('SELECT * FROM reconciliations WHERE execution_id=? ORDER BY seq DESC LIMIT 1', r.execution_id);
  return { executionId: r.execution_id, orgId: r.org_id, tool: r.tool, opKey: r.op_key, occurrence: Number(r.occurrence), attempt: Number(r.attempt), providerKey: r.provider_key ?? undefined, detailsHash: r.details_hash, amount: r.amount ?? undefined, currency: r.currency ?? undefined, args: r.args ? P(r.args) : undefined,
    agentId: r.agent_id, sessionId: r.session_id, workspace: r.workspace ?? undefined, requestId: r.request_id ?? undefined, approvalId: r.approval_id ?? undefined, contractVersion: r.contract_version ?? undefined, origin: r.origin, state: r.state as OperationState, openedAt: Number(r.opened_at), updatedAt: Number(r.updated_at),
    ...(r.answer ? { answer: r.answer as string } : {}), ...(e ? { evidence: { outcome: e.outcome, source: e.source, reference: e.reference, checkedAt: Number(e.checked_at), note: e.note, by: e.by_user, at: Number(e.at) } } : {}) };
}
const gapRow = (r: Row): HistoryGap => ({ id: r.id, orgId: r.org_id, reason: r.reason, knownUntil: Number(r.known_until), foundAt: Number(r.found_at), ...(r.closed_at !== null ? { closedAt: Number(r.closed_at), closedBy: r.closed_by, evidence: P(r.evidence) } : {}) });
/** What the history outside the database keeps of it. */
export function historyEntry(db: Db, kind: string, id: string): HistoryEntry | undefined {
  if (kind === 'gap') { const g = db.get<Row>('SELECT * FROM history_gaps WHERE id=?', id); return g && { gap: gapRow(g) }; }
  const r = db.get<Row>('SELECT * FROM operations WHERE execution_id=?', id); if (!r) return undefined; const { evidence: _e, ...operation } = operationRow(db, r); return { operation, evidence: evidenceRows(db, id) };
}
export type HistoryEntry = { gap: HistoryGap } | { operation: OperationRecord; evidence: Reconciliation[] };

/* ------------------------------------------------------------------ execution ledger / replay guard */
export class SqliteLedger implements LedgerPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  private event(id: string, state: ExecState, at: number, detail?: string): void {
    this.db.run('INSERT INTO execution_events (exec_id, seq, state, at, detail) VALUES (?, (SELECT COALESCE(MAX(seq)+1, 0) FROM execution_events WHERE exec_id=?), ?, ?, ?)', id, id, state, at, detail);
  }
  private rec(r: Row): ExecutionRecord {
    const history = this.db.all<Row>('SELECT state, at, detail FROM execution_events WHERE exec_id=? ORDER BY seq', r.id).map((e) => ({ state: e.state as ExecState, at: Number(e.at), ...(e.detail !== null ? { detail: e.detail as string } : {}) }));
    return {
      id: r.id, orgId: r.org_id, agentId: r.agent_id, sessionId: r.session_id, tool: r.tool, argsHash: r.args_hash, sideEffecting: r.side_effecting === 1,
      amount: r.amount ?? undefined, idemKey: r.idem_key ?? undefined, approvalId: r.approval_id ?? undefined, correlationId: r.correlation_id, state: r.state as ExecState,
      authorizedAt: Number(r.authorized_at), expiresAt: Number(r.expires_at), startedAt: r.started_at ?? undefined, finishedAt: r.finished_at ?? undefined, detail: r.detail ?? undefined, history,
    };
  }
  open(r: Parameters<LedgerPort['open']>[0], o?: Parameters<LedgerPort['open']>[1]): void {
    this.db.tx(() => {
      this.db.run(`INSERT INTO executions (id,org_id,agent_id,session_id,tool,args_hash,side_effecting,amount,idem_key,approval_id,correlation_id,state,authorized_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'PENDING',?,?)`,
        r.id, r.orgId, r.agentId, r.sessionId, r.tool, r.argsHash, r.sideEffecting, r.amount, r.idemKey, r.approvalId, r.correlationId, r.authorizedAt, r.expiresAt);
      this.event(r.id, 'PENDING', r.authorizedAt);
      if (o) { const { keys, ...x } = o; this.putOperation({ ...x, executionId: r.id, orgId: r.orgId, tool: r.tool, agentId: r.agentId, sessionId: r.sessionId, amount: r.amount, approvalId: r.approvalId, origin: 'aif', state: 'OPEN', openedAt: r.authorizedAt, updatedAt: r.authorizedAt }, keys); }
    });
  }
  private putOperation(o: OperationRecord, keys: readonly string[]): void {
    this.db.run(`INSERT INTO operations (execution_id,org_id,tool,op_key,occurrence,attempt,provider_key,details_hash,amount,currency,args,agent_id,session_id,workspace,request_id,approval_id,contract_version,origin,state,opened_at,updated_at,answer) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      o.executionId, o.orgId, o.tool, o.opKey, o.occurrence, o.attempt, o.providerKey, o.detailsHash, o.amount, o.currency, o.args && J(o.args), o.agentId, o.sessionId, o.workspace, o.requestId, o.approvalId, o.contractVersion, o.origin, o.state, o.openedAt, o.updatedAt, o.answer);
    this.fileUnder(o.orgId, o.executionId, keys); this.db.guard?.touch('operation', o.executionId);
  }
  private fileUnder(orgId: string, id: string, keys: readonly string[]): void { for (const k of new Set(keys)) this.db.run('INSERT OR IGNORE INTO operation_keys (org_id,key,execution_id) VALUES (?,?,?)', orgId, k, id); }
  private op = (r: Row): OperationRecord => operationRow(this.db, r);
  operationsUnder(orgId: string, keys: readonly string[]): Array<{ key: string; record: OperationRecord }> {
    return keys.flatMap((k) => this.db.all<Row>(`SELECT o.rowid AS n, o.* FROM operation_keys x CROSS JOIN operations o ON o.execution_id=x.execution_id WHERE x.org_id=? AND x.key=? AND o.org_id=x.org_id AND o.state <> 'NOT_SENT'`, orgId, k).map((r) => ({ key: k, r })))
      .sort((a, b) => Number(a.r.opened_at) - Number(b.r.opened_at) || Number(a.r.n) - Number(b.r.n)).map((x) => ({ key: x.key, record: this.op(x.r) }));
  }
  operationOf(executionId: string): OperationRecord | undefined { const r = this.db.get<Row>('SELECT * FROM operations WHERE execution_id=?', executionId); return r ? this.op(r) : undefined; }
  listOperations(orgId: string, f: { tool?: string; state?: OperationState; limit: number }): OperationRecord[] {
    return this.db.all<Row>(`SELECT * FROM operations WHERE org_id=? ${f.tool ? 'AND tool=?' : ''} ${f.state ? 'AND state=?' : ''} ORDER BY updated_at DESC, rowid DESC LIMIT ?`, ...[orgId, f.tool, f.state].filter((x): x is string => !!x), f.limit).map(this.op);
  }
  addOperation(r: OperationRecord, keys: readonly string[]): boolean { return this.db.tx(() => { if (this.operationOf(r.executionId)) return false; this.putOperation(r, keys); return true; }); }
  moveOperation(executionId: string, to: OperationState, now: number): boolean {
    return this.db.tx(() => { const o = this.operationOf(executionId); if (!o || !OPERATION_MOVES[o.state].includes(to)) return false; this.settle(executionId, to, now); return true; });
  }
  operationAnswered(executionId: string, answer: string): void { this.db.tx(() => { if (this.db.run('UPDATE operations SET answer=? WHERE execution_id=? AND answer IS NULL', answer, executionId)) this.db.guard?.touch('operation', executionId); }); }
  addEvidence(executionId: string, e: Reconciliation): void {
    this.db.tx(() => {
      if (this.db.run('INSERT INTO reconciliations (org_id,execution_id,outcome,source,reference,checked_at,note,by_user,at) SELECT org_id,execution_id,?,?,?,?,?,?,? FROM operations WHERE execution_id=?', e.outcome, e.source, e.reference, e.checkedAt, e.note, e.by, e.at, executionId) !== 1) throw new Error('no such operation');
      this.db.guard?.touch('operation', executionId);
    });
  }
  evidenceOf(executionId: string): Reconciliation[] { return evidenceRows(this.db, executionId); }
  filed(orgId: string, tool: string, contract: string): boolean { return this.db.get('SELECT 1 AS x FROM operation_contracts WHERE org_id=? AND tool=? AND contract=?', orgId, tool, contract) !== undefined; }
  file(orgId: string, tool: string, contract: string, keysFor: (r: OperationRecord) => readonly string[]): number {
    return this.db.tx(() => {
      const l = this.db.all<Row>('SELECT * FROM operations WHERE org_id=? AND tool=?', orgId, tool); for (const r of l) this.fileUnder(orgId, r.execution_id, keysFor(this.op(r)));
      this.db.run('DELETE FROM operation_contracts WHERE org_id=? AND tool=?', orgId, tool); this.db.run('INSERT INTO operation_contracts (org_id,tool,contract) VALUES (?,?,?)', orgId, tool, contract); return l.length;
    });
  }
  openGap(g: HistoryGap): void { this.db.tx(() => { this.db.run('INSERT INTO history_gaps (id,org_id,reason,known_until,found_at,closed_at,closed_by,evidence) VALUES (?,?,?,?,?,?,?,?)', g.id, g.orgId, g.reason, g.knownUntil, g.foundAt, g.closedAt, g.closedBy, g.evidence && J(g.evidence)); this.db.guard?.touch('gap', g.id); }); }
  gaps(orgId: string): HistoryGap[] { return this.db.all<Row>('SELECT * FROM history_gaps WHERE org_id=? ORDER BY found_at, id', orgId).map(gapRow); }
  closeGap(orgId: string, id: string, by: string, evidence: Evidence & { note: string }, now: number): boolean {
    return this.db.tx(() => { if (this.db.run('UPDATE history_gaps SET closed_at=?, closed_by=?, evidence=? WHERE org_id=? AND id=? AND closed_at IS NULL', now, by, J(evidence), orgId, id) !== 1) return false; this.db.guard?.touch('gap', id); return true; });
  }
  /** Always inside the transaction that moved the execution. The trigger refuses an illegal move, which then rolls back both. */
  private settle(id: string, to: OperationState, now: number): void { if (to !== 'OPEN' && this.db.run('UPDATE operations SET state=?, updated_at=? WHERE execution_id=? AND state<>?', to, now, id, to)) this.db.guard?.touch('operation', id); }
  has(id: string): boolean { return this.db.get('SELECT 1 AS x FROM executions WHERE id=?', id) !== undefined; }
  get(id: string): ExecutionRecord | undefined { const r = this.db.get<Row>('SELECT * FROM executions WHERE id=?', id); return r ? this.rec(r) : undefined; }
  list(orgId: string, state?: ExecState): ExecutionRecord[] {
    const rows = state ? this.db.all<Row>('SELECT * FROM executions WHERE org_id=? AND state=? ORDER BY authorized_at, rowid', orgId, state) : this.db.all<Row>('SELECT * FROM executions WHERE org_id=? ORDER BY authorized_at, rowid', orgId);
    return rows.map((r) => this.rec(r));
  }
  /**
   * THE authority to call an adapter. One UPDATE ... WHERE state='PENDING' AND not expired: of N concurrent callers, in any
   * number of processes, SQLite lets exactly one change the row; every other caller sees 0 changes and learns why.
   */
  begin(id: string, now: number): BeginResult {
    return this.db.tx(() => {
      if (this.db.run(`UPDATE executions SET state='EXECUTING', started_at=? WHERE id=? AND state='PENDING' AND expires_at>?`, now, id, now) === 1) { this.event(id, 'EXECUTING', now); return 'ok' as const; }
      const r = this.db.get<Row>('SELECT state FROM executions WHERE id=?', id);
      if (!r) return 'unknown_token' as const;
      return r.state !== 'PENDING' ? 'replayed' as const : 'expired' as const;
    });
  }
  transition(id: string, to: ExecState, from: ExecState[], now: number, detail?: string, nothingSent?: boolean): boolean {
    return this.db.tx(() => {
      const r = this.db.get<Row>('SELECT state FROM executions WHERE id=?', id);
      if (!r || !from.includes(r.state as ExecState)) return false;
      if (!TRANSITIONS[r.state as ExecState].includes(to)) throw new Error(`illegal execution transition ${r.state} -> ${to}`);
      const terminal = to === 'SUCCEEDED' || to === 'FAILED';
      // compare-and-set on the state we just read
      const n = this.db.run(`UPDATE executions SET state=?, finished_at=CASE WHEN ? THEN ? ELSE finished_at END, started_at=CASE WHEN ? = 'EXECUTING' THEN ? ELSE started_at END, detail=COALESCE(?, detail) WHERE id=? AND state=?`, to, terminal, now, to, now, detail, id, r.state);
      if (n !== 1) return false;
      this.event(id, to, now, detail); this.settle(id, operationStateAfter(r.state as ExecState, to, nothingSent), now); return true;
    });
  }
  blocking(orgId: string, agentId: string, tool: string, argsHash: string): ExecutionRecord | undefined {
    const r = this.db.get<Row>(`SELECT * FROM executions WHERE org_id=? AND agent_id=? AND tool=? AND args_hash=? AND side_effecting=1 AND state IN ('PENDING','EXECUTING','UNKNOWN') ORDER BY (state='UNKNOWN') DESC, rowid LIMIT 1`, orgId, agentId, tool, argsHash);
    return r ? this.rec(r) : undefined;
  }
  hasExpiredPending(now: number): boolean { return this.db.get(`SELECT 1 AS x FROM executions WHERE state='PENDING' AND expires_at<=? LIMIT 1`, now) !== undefined; }
  expirePending(now: number): ExecutionRecord[] {
    return this.db.tx(() => {
      const out: ExecutionRecord[] = [];
      for (const r of this.db.all<Row>(`SELECT id FROM executions WHERE state='PENDING' AND expires_at<=? ORDER BY expires_at, rowid LIMIT 500`, now))
        if (this.db.run(`UPDATE executions SET state='FAILED', finished_at=?, detail='authorization expired unused' WHERE id=? AND state='PENDING'`, now, r.id) === 1) {
          this.event(r.id, 'FAILED', now, 'authorization expired unused'); this.settle(r.id, 'NOT_SENT', now); out.push(this.get(r.id)!);
        }
      return out;
    });
  }
  recoverStale(olderThan: number, now: number): ExecutionRecord[] {
    return this.db.tx(() => {
      const out: ExecutionRecord[] = [];
      for (const r of this.db.all<Row>(`SELECT id FROM executions WHERE state='EXECUTING' AND started_at<? ORDER BY started_at, rowid LIMIT 500`, olderThan)) {
        const d = 'recovered: execution was interrupted before its outcome was recorded';
        if (this.db.run(`UPDATE executions SET state='UNKNOWN', detail=? WHERE id=? AND state='EXECUTING'`, d, r.id) === 1) { this.event(r.id, 'UNKNOWN', now, d); this.settle(r.id, 'UNKNOWN', now); out.push(this.get(r.id)!); }
      }
      return out;
    });
  }
  prune(now: number, retentionMs: number): number { return this.db.run(`DELETE FROM executions WHERE state IN ('SUCCEEDED','FAILED') AND finished_at < ?`, now - retentionMs); }
}

/* ------------------------------------------------------------------ spend reservations + idempotency keys */
export class SqliteSpendIdem implements SpendIdemPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  // B4-F6: read as REAL: node:sqlite refuses to return an INTEGER above 2^53 as a number, which made every later decision for the agent fail
  spentToday(agentId: string, now: number): number { const r = this.db.get<Row>('SELECT CAST(micro AS REAL) AS micro FROM spend WHERE agent_id=? AND day=?', agentId, Math.floor(now / DAY)); return r ? Number(r.micro) / 1e6 : 0; }
  reserve(agentId: string, amount: number, now: number, limit?: number): boolean {
    const day = Math.floor(now / DAY), m = micro(amount);
    return this.db.tx(() => {
      this.db.run('INSERT OR IGNORE INTO spend (agent_id, day, micro) VALUES (?,?,0)', agentId, day);
      // the limit check and the increment are ONE statement: there is no window in which two reservations can both fit
      const n = limit !== undefined
        ? this.db.run('UPDATE spend SET micro = micro + ? WHERE agent_id=? AND day=? AND micro + ? <= ?', m, agentId, day, m, micro(limit))
        : this.db.run('UPDATE spend SET micro = micro + ? WHERE agent_id=? AND day=?', m, agentId, day);
      return n === 1;
    });
  }
  release(agentId: string, amount: number, now: number): void { this.db.run('UPDATE spend SET micro = MAX(0, micro - ?) WHERE agent_id=? AND day=?', micro(amount), agentId, Math.floor(now / DAY)); }
  idemLookup(orgId: string, agentId: string, key: string): string | undefined { return this.db.get<Row>('SELECT args_hash FROM idempotency WHERE org_id=? AND agent_id=? AND key=?', orgId, agentId, key)?.args_hash; }
  /** Strict INSERT: a duplicate key violates the PRIMARY KEY and throws, which rolls the whole commit back (uniqueness enforced by the database). */
  idemRecord(orgId: string, agentId: string, key: string, argsHash: string): void { this.db.run('INSERT INTO idempotency (org_id,agent_id,key,args_hash,created_at) VALUES (?,?,?,?,?)', orgId, agentId, key, argsHash, Date.now()); }
}

/* ------------------------------------------------------------------ incidents */
export class SqliteIncidents implements IncidentPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  add(i: Incident): void {
    this.db.run('INSERT INTO incidents (id,org_id,category,severity,agent_id,session_id,correlation_id,summary,containment,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)', i.id, i.orgId, i.category, i.severity, i.agentId, i.sessionId, i.correlationId, i.summary, J(i.containment), i.status, i.createdAt);
  }
  list(orgId: string): Incident[] {
    return this.db.all<Row>('SELECT * FROM incidents WHERE org_id=? ORDER BY created_at, rowid', orgId).map((r) => ({
      id: r.id, orgId: r.org_id, category: r.category, severity: r.severity, agentId: r.agent_id ?? undefined, sessionId: r.session_id ?? undefined,
      correlationId: r.correlation_id, summary: r.summary, containment: P(r.containment), status: r.status, createdAt: Number(r.created_at),
    }));
  }
}

/* ------------------------------------------------------------------ administrator authentication (Batch 3; migrations 4 + 5) */
const credOf = (r: Row): AdminCredential => ({ userId: r.user_id, orgId: r.org_id, passwordHash: r.password_hash, createdAt: Number(r.created_at), updatedAt: Number(r.updated_at), disabledAt: r.disabled_at ?? undefined, disabledBy: r.disabled_by ?? undefined });
const tokOf = (r: Row): AdminTokenRecord => ({ id: r.id, orgId: r.org_id, userId: r.user_id, tokenHash: r.token_hash, label: r.label, createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), revokedAt: r.revoked_at ?? undefined, revokedBy: r.revoked_by ?? undefined, lastUsedAt: r.last_used_at ?? undefined });

export class SqliteAuth implements AuthPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  credential(userId: string): AdminCredential | undefined { const r = this.db.get<Row>('SELECT * FROM admin_credentials WHERE user_id=?', String(userId)); return r ? credOf(r) : undefined; }
  setPassword(orgId: string, userId: string, passwordHash: string, now: number): void {
    checkPasswordHash(passwordHash);
    this.db.tx(() => {
      const u = this.db.get<Row>('SELECT org_id FROM users WHERE id=?', userId);
      if (!u || u.org_id !== orgId) throw new AifError('NOT_FOUND', 'user');
      const c = this.db.get<Row>('SELECT disabled_at, created_at FROM admin_credentials WHERE user_id=?', userId);
      if (c && c.disabled_at !== null) throw new AifError('CONFLICT', 'credential is disabled');
      if (c) this.db.run('UPDATE admin_credentials SET password_hash=?, updated_at=MAX(?, created_at) WHERE user_id=? AND org_id=? AND disabled_at IS NULL', passwordHash, now, userId, orgId);
      else this.db.run('INSERT INTO admin_credentials (user_id, org_id, password_hash, created_at, updated_at) VALUES (?,?,?,?,?)', userId, orgId, passwordHash, now, now);
    });
  }
  disableCredential(orgId: string, userId: string, by: string, now: number): boolean {
    return this.db.run('UPDATE admin_credentials SET disabled_at=MAX(?, created_at), disabled_by=? WHERE user_id=? AND org_id=? AND disabled_at IS NULL', now, by, userId, orgId) === 1;
  }
  issueToken(t: Omit<AdminTokenRecord, 'revokedAt' | 'revokedBy' | 'lastUsedAt'>): void {
    checkTokenRecord(t);
    try { this.db.run('INSERT INTO admin_tokens (id, org_id, user_id, token_hash, label, created_at, expires_at) VALUES (?,?,?,?,?,?,?)', t.id, t.orgId, t.userId, t.tokenHash, t.label, t.createdAt, t.expiresAt); }
    catch (e) { if (/FOREIGN KEY/.test(String((e as Error).message))) throw new AifError('NOT_FOUND', 'user'); throw e; }
  }
  activeToken(id: string, now: number, idleMs?: number): AdminTokenRecord | undefined {
    // revocation, expiry and idle timeout are conditions OF THE QUERY: a row that fails any of them is never returned
    const r = idleMs === undefined
      ? this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND revoked_at IS NULL AND expires_at > ?', String(id), now)
      : this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND revoked_at IS NULL AND expires_at > ? AND COALESCE(last_used_at, created_at) > ?', String(id), now, now - idleMs);
    return r ? tokOf(r) : undefined;
  }
  getToken(orgId: string, id: string): AdminTokenRecord | undefined { const r = this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND org_id=?', String(id), orgId); return r ? tokOf(r) : undefined; }
  touchToken(id: string, now: number, minIntervalMs: number): void {
    // cheap read first: a write (and its rollback-anchor I/O) only when the stored value is older than minIntervalMs
    const r = this.db.get<Row>('SELECT last_used_at FROM admin_tokens WHERE id=? AND revoked_at IS NULL', id);
    if (!r || (r.last_used_at !== null && Number(r.last_used_at) > now - minIntervalMs)) return;
    this.db.run('UPDATE admin_tokens SET last_used_at=? WHERE id=? AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= ?)', now, id, now - minIntervalMs);
  }
  revokeToken(orgId: string, id: string, by: string, now: number): boolean {
    return this.db.run('UPDATE admin_tokens SET revoked_at=MAX(?, created_at), revoked_by=? WHERE id=? AND org_id=? AND revoked_at IS NULL', now, by, String(id), orgId) === 1;
  }
  revokeUserTokens(orgId: string, userId: string, by: string, now: number): number {
    return this.db.run('UPDATE admin_tokens SET revoked_at=MAX(?, created_at), revoked_by=? WHERE org_id=? AND user_id=? AND revoked_at IS NULL', now, by, orgId, userId);
  }
  listTokens(orgId: string, userId?: string): AdminTokenRecord[] {
    return (userId === undefined
      ? this.db.all<Row>('SELECT * FROM admin_tokens WHERE org_id=? ORDER BY created_at, id', orgId)
      : this.db.all<Row>('SELECT * FROM admin_tokens WHERE org_id=? AND user_id=? ORDER BY created_at, id', orgId, userId)).map(tokOf);
  }
  throttleTake(scopes: ThrottleScope[], windowMs: number, now: number): ThrottleResult {
    // BEGIN IMMEDIATE: the read and the increments of every scope are ONE unit under the database write lock, so concurrent
    // attempts in ANY process are serialized and the limit cannot be overshot.
    return this.db.tx(() => {
      const cur = scopes.map((s) => {
        const r = this.db.get<Row>('SELECT window_start, attempts FROM auth_throttle WHERE scope=?', s.scope);
        return !r || Number(r.window_start) + windowMs <= now ? { windowStart: now, attempts: 0 } : { windowStart: Number(r.window_start), attempts: Number(r.attempts) };
      });
      for (let i = 0; i < scopes.length; i++)
        if (cur[i].attempts >= scopes[i].max) return { ok: false as const, scope: scopes[i].scope, retryAfterMs: Math.max(1, cur[i].windowStart + windowMs - now) };
      scopes.forEach((s, i) => this.db.run('INSERT INTO auth_throttle (scope, window_start, attempts, updated_at) VALUES (?,?,?,?) ON CONFLICT(scope) DO UPDATE SET window_start=excluded.window_start, attempts=excluded.attempts, updated_at=excluded.updated_at',
        s.scope, cur[i].windowStart, cur[i].attempts + 1, now));
      return { ok: true as const };
    });
  }
  throttleClear(scope: string, _now: number): void { this.db.run('DELETE FROM auth_throttle WHERE scope=?', scope); }
  throttleRefund(scope: string, now: number): void { this.db.run('UPDATE auth_throttle SET attempts=attempts-1, updated_at=? WHERE scope=? AND attempts > 0', now, scope); }
  throttlePrune(now: number, windowMs: number): number { return this.db.run('DELETE FROM auth_throttle WHERE window_start <= ?', now - windowMs); }
  secondFactor(userId: string): SecondFactor | undefined {
    const r = this.db.get<Row>('SELECT * FROM admin_second_factors WHERE user_id=?', String(userId));
    return r ? { userId: r.user_id, orgId: r.org_id, secret: r.secret ?? undefined, pending: r.pending ?? undefined, pendingAt: r.pending_at === null ? undefined : Number(r.pending_at), lastStep: Number(r.last_step), recovery: P(r.recovery) } : undefined;
  }
  putSecondFactor(orgId: string, userId: string, f: Omit<SecondFactor, 'userId' | 'orgId'>, now: number): void {
    checkSecondFactor(f); const u = this.db.get<Row>('SELECT org_id FROM users WHERE id=?', userId); if (!u || u.org_id !== orgId) throw new AifError('NOT_FOUND', 'user');
    this.db.run(`INSERT INTO admin_second_factors (user_id,org_id,secret,pending,pending_at,last_step,recovery,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret, pending=excluded.pending, pending_at=excluded.pending_at, last_step=excluded.last_step, recovery=excluded.recovery, updated_at=excluded.updated_at`,
      userId, orgId, f.secret ?? null, f.pending ?? null, f.pendingAt ?? null, f.lastStep, J(f.recovery), now, now);
  }
  useCodeStep(userId: string, secret: string, step: number, now: number): boolean { return this.db.run('UPDATE admin_second_factors SET last_step=?, updated_at=? WHERE user_id=? AND secret=? AND last_step < ?', step, now, userId, secret, step) === 1; }
  useRecoveryCode(userId: string, hash: string, now: number): boolean {
    return this.db.run(`UPDATE admin_second_factors SET recovery=(SELECT json_group_array(value) FROM json_each(recovery) WHERE value<>?1), updated_at=?2 WHERE user_id=?3 AND secret IS NOT NULL AND EXISTS (SELECT 1 FROM json_each(recovery) WHERE value=?1)`, hash, now, userId) === 1;
  }
}

/* ------------------------------------------------------------------ completion C3/C4: intents (migration 6) */
const intentOf = (r: Row): IntentEntry => ({ orgId: r.org_id, requestId: r.request_id, opHash: r.op_hash, opHashVersion: Number(r.op_hash_version), state: r.state, executionId: r.execution_id, idemKey: r.idem_key, providerClass: r.provider_class, createdAt: Number(r.created_at), updatedAt: Number(r.updated_at), detail: r.detail ?? undefined, agentId: r.agent_id ?? undefined, outcome: r.outcome == null ? undefined : P(r.outcome) });
class SqliteIntentJournal implements IntentJournalPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  get(orgId: string, requestId: string) { const r = this.db.get<Row>('SELECT * FROM intent_journal WHERE org_id=? AND request_id=?', orgId, requestId); return r ? intentOf(r) : undefined; }
  dispatch(e: Omit<IntentEntry, 'state' | 'updatedAt' | 'detail' | 'outcome'>): DispatchResult {
    return this.db.tx(() => {
      const cur = this.get(e.orgId, e.requestId);
      if (cur) return { ok: false as const, code: cur.opHash === e.opHash ? 'ALREADY_DISPATCHED' as const : 'REQUEST_CONFLICT' as const, entry: cur };
      this.db.run(`INSERT INTO intent_journal (org_id,request_id,op_hash,op_hash_version,state,execution_id,idem_key,provider_class,created_at,updated_at,agent_id) VALUES (?,?,?,?,'DISPATCHED',?,?,?,?,?,?)`,
        e.orgId, e.requestId, e.opHash, e.opHashVersion, e.executionId, e.idemKey, e.providerClass, e.createdAt, e.createdAt, e.agentId ?? null);
      return { ok: true as const, entry: this.get(e.orgId, e.requestId)! };
    });
  }
  settle(orgId: string, requestId: string, to: IntentState, from: IntentState[], now: number, detail?: string, outcome?: unknown): boolean {
    return this.db.run(`UPDATE intent_journal SET state=?, updated_at=?, detail=COALESCE(?, detail), outcome=COALESCE(outcome, ?) WHERE org_id=? AND request_id=? AND state IN (${from.map(() => '?').join(',')})`,
      to, now, detail === undefined ? null : detail.slice(0, 300), outcome === undefined ? null : J(outcome), orgId, requestId, ...from) === 1;
  }
  list(orgId: string, state?: IntentState) {
    return (state ? this.db.all<Row>('SELECT * FROM intent_journal WHERE org_id=? AND state=? ORDER BY created_at', orgId, state) : this.db.all<Row>('SELECT * FROM intent_journal WHERE org_id=? ORDER BY created_at', orgId)).map(intentOf);
  }
}
export class SqliteIntents implements IntentPort {
  journal: IntentJournalPort;
  private db: Db;
  constructor(db: Db) { this.db = db; this.journal = new SqliteIntentJournal(db); }
  getContract(sessionId: string): StoredContract | undefined {
    const r = this.db.get<Row>('SELECT * FROM session_contracts WHERE session_id=?', sessionId);
    return r ? deepFreeze({ sessionId: r.session_id, orgId: r.org_id, version: Number(r.version), contract: P(r.contract), contractHash: r.contract_hash, updatedBy: r.updated_by, updatedAt: Number(r.updated_at) }) : undefined;
  }
  putContract(c: StoredContract, expectedVersion: number): boolean {
    if (expectedVersion === 0) {
      return this.db.run('INSERT INTO session_contracts (session_id,org_id,version,contract,contract_hash,updated_by,updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(session_id) DO NOTHING',
        c.sessionId, c.orgId, c.version, J(c.contract), c.contractHash, c.updatedBy, c.updatedAt) === 1;
    }
    return this.db.run('UPDATE session_contracts SET version=?, contract=?, contract_hash=?, updated_by=?, updated_at=? WHERE session_id=? AND version=?',
      c.version, J(c.contract), c.contractHash, c.updatedBy, c.updatedAt, c.sessionId, expectedVersion) === 1;
  }
  usage(sessionId: string): SessionUsage {
    // amounts can exceed 2^53 micro-units (B4-F6): read them as TEXT, never as a JS integer the driver would refuse
    const rows = this.db.all<Row>('SELECT tool, actions, CAST(amount_micro AS TEXT) AS amt FROM session_usage WHERE session_id=?', sessionId);
    const u: SessionUsage = { actions: 0, amount: 0, perTool: {} };
    for (const r of rows) if (r.tool.startsWith('#')) (u.vouched ??= {})[r.tool] = Number(r.actions); else { u.actions += Number(r.actions); u.amount += Number(BigInt(r.amt)) / 1e6; u.perTool[r.tool] = Number(r.actions); }
    return u;
  }
  recordUsage(sessionId: string, tool: string, amount: number | undefined): void {
    this.db.run('INSERT INTO session_usage (session_id,tool,actions,amount_micro) VALUES (?,?,1,?) ON CONFLICT(session_id,tool) DO UPDATE SET actions=actions+1, amount_micro=amount_micro+excluded.amount_micro',
      sessionId, tool, micro(amount ?? 0));
  }
}

/* ------------------------------------------------------------------ Session 2 (P-26): durable containment counters (migration 7) */
export class SqliteCounters implements CounterPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  count(agentId: string, kind: 'call' | 'sig' | 'violation', key: string, since: number): number {
    return Number(this.db.get<Row>('SELECT count(*) AS n FROM containment_events WHERE agent_id=? AND kind=? AND key=? AND at>?', agentId, kind, key, since)!.n);
  }
  record(agentId: string, kind: 'call' | 'sig' | 'violation', key: string, at: number): void {
    this.db.run('INSERT INTO containment_events (agent_id,kind,key,at) VALUES (?,?,?,?)', agentId, kind, key, at);
  }
  prune(before: number): void { this.db.run('DELETE FROM containment_events WHERE at<=?', before); }
}

/* ------------------------------------------------------------------ Session 2 (P-15): org DLP policies (migration 7) */
export class SqliteOutgoing implements OutgoingPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  add(orgId: string, agentId: string, sealed: string, at: number): void { this.db.run('INSERT INTO agent_outgoing (org_id,agent_id,at,sealed) VALUES (?,?,?,?)', orgId, agentId, at, sealed); }
  recent(orgId: string, agentId: string, since: number, max: number): string[] { return this.db.all<Row>('SELECT sealed FROM agent_outgoing WHERE agent_id=? AND org_id=? AND at>? ORDER BY seq DESC LIMIT ?', agentId, orgId, since, max).map((r) => String(r.sealed)).reverse(); }
  prune(before: number): void { this.db.run('DELETE FROM agent_outgoing WHERE at<?', before); }
}
const noticeOf = (r: Row): StoredNotice => ({ id: r.id, orgId: r.org_id, approvalId: r.approval_id, correlationId: r.correlation_id, channel: r.channel, destination: r.destination, body: r.body, mac: r.mac, state: r.state, rounds: Number(r.rounds), leaseUntil: Number(r.lease_until), ...(r.code === null ? {} : { code: r.code }), createdAt: Number(r.created_at), updatedAt: Number(r.updated_at) });
/** Notices on their way out (migration 13). What a notice is never changes, a settled one is not opened again, and an unfinished one cannot be deleted: triggers hold that too. */
export class SqliteNotices implements NoticePort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  add(n: StoredNotice): void { this.db.run('INSERT INTO approval_notices (id,org_id,approval_id,correlation_id,channel,destination,body,mac,state,rounds,lease_until,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', n.id, n.orgId, n.approvalId, n.correlationId, n.channel, n.destination, n.body, n.mac, n.state, n.rounds, n.leaseUntil, n.createdAt, n.updatedAt); }
  get(orgId: string, id: string): StoredNotice | undefined { const r = this.db.get<Row>('SELECT * FROM approval_notices WHERE id=? AND org_id=?', id, orgId); return r && noticeOf(r); }
  list(orgId: string, max: number): StoredNotice[] { return this.db.all<Row>('SELECT * FROM approval_notices WHERE org_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?', orgId, max).map(noticeOf); }
  claim(id: string, owner: string, now: number, leaseUntil: number, maxRounds: number): boolean { return this.db.run("UPDATE approval_notices SET state='DELIVERING', owner=?, rounds=rounds+1, lease_until=?, updated_at=? WHERE id=? AND (state='PENDING' OR (state='DELIVERING' AND lease_until<=?)) AND rounds<?", owner, leaseUntil, now, id, now, maxRounds) === 1; }
  settle(id: string, owner: string, state: 'DELIVERED' | 'FAILED' | 'UNKNOWN', code: string, now: number): boolean { return this.db.run("UPDATE approval_notices SET state=?, code=?, updated_at=? WHERE id=? AND state='DELIVERING' AND owner=?", state, code, now, id, owner) === 1; }
  end(id: string, leaseUntil: number, state: 'FAILED' | 'UNKNOWN', code: string, now: number): boolean { return this.db.run("UPDATE approval_notices SET state=?, code=?, updated_at=? WHERE id=? AND state IN ('PENDING','DELIVERING') AND lease_until=?", state, code, now, id, leaseUntil) === 1; }
  postpone(id: string, until: number): void { this.db.run("UPDATE approval_notices SET lease_until=? WHERE id=? AND state IN ('PENDING','DELIVERING')", until, id); }
  lapsed(now: number, max: number): StoredNotice[] { return this.db.all<Row>("SELECT * FROM approval_notices WHERE state IN ('PENDING','DELIVERING') AND lease_until<=? ORDER BY lease_until LIMIT ?", now, max).map(noticeOf); }
  nextLease(): number | undefined { const r = this.db.get<Row>("SELECT MIN(lease_until) AS t FROM approval_notices WHERE state IN ('PENDING','DELIVERING')"); return r?.t === null || r?.t === undefined ? undefined : Number(r.t); }
  prune(before: number): void { this.db.run("DELETE FROM approval_notices WHERE state IN ('DELIVERED','FAILED','UNKNOWN') AND updated_at<?", before); }
}
export class SqliteDlpPolicies implements DlpPolicyPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  get(orgId: string) {
    const r = this.db.get<Row>('SELECT * FROM org_dlp_policies WHERE org_id=?', orgId);
    return r ? { version: Number(r.version), policy: P(r.policy) as DlpPolicy, updatedBy: r.updated_by, updatedAt: Number(r.updated_at) } : undefined;
  }
  put(orgId: string, policy: DlpPolicy, expectedVersion: number, by: string, at: number): boolean {
    if (expectedVersion === 0) return this.db.run('INSERT INTO org_dlp_policies (org_id,version,policy,updated_by,updated_at) VALUES (?,1,?,?,?) ON CONFLICT(org_id) DO NOTHING', orgId, J(policy), by, at) === 1;
    return this.db.run('UPDATE org_dlp_policies SET version=?, policy=?, updated_by=?, updated_at=? WHERE org_id=? AND version=?', expectedVersion + 1, J(policy), by, at, orgId, expectedVersion) === 1;
  }
}

/* ------------------------------------------------------------------ short-lived agent credentials (migration 11) */
const opt = (v: unknown) => (v === null || v === undefined ? undefined : Number(v));
const credentialOf = (r: Row): AgentCredentialRecord => ({ id: r.id, family: r.family, gen: Number(r.gen), orgId: r.org_id, agentId: r.agent_id, sessionId: r.session_id, userId: r.user_id, workspace: r.workspace, publicKey: r.public_key, tools: P(r.tools), context: r.context, epoch: Number(r.epoch), issuedAt: Number(r.issued_at), expiresAt: Number(r.expires_at), supersededAt: opt(r.superseded_at), nextId: r.next_id ?? undefined, revokedAt: opt(r.revoked_at), revokedFor: r.revoked_for ?? undefined });
export class SqliteCredentials implements CredentialPort {
  private db: Db;
  constructor(db: Db) { this.db = db; }
  /** Fixed column names and one "?" each. An empty condition would mean "all organizations": refused. */
  private where(w: CredentialWhere, family = true): { sql: string; args: string[] } {
    const c: Array<[string, string | undefined]> = [['org_id', w.orgId], ['agent_id', w.agentId], ['session_id', w.sessionId], ...(family ? [['family', w.family] as [string, string | undefined]] : [])]; const on = c.filter(([, v]) => v !== undefined);
    if (!on.length) throw new Error('credential condition is empty'); return { sql: on.map(([k]) => `${k}=?`).join(' AND '), args: on.map(([, v]) => v!) };
  }
  putTicket(t: AgentTicket): void { this.db.run('INSERT INTO agent_tickets (id,org_id,agent_id,session_id,secret_hash,epoch,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)', t.id, t.orgId, t.agentId, t.sessionId, t.secretHash, t.epoch, t.createdBy, t.createdAt, t.expiresAt); }
  ticket(id: string): AgentTicket | undefined {
    const r = this.db.get<Row>('SELECT * FROM agent_tickets WHERE id=?', id);
    return r && { id: r.id, orgId: r.org_id, agentId: r.agent_id, sessionId: r.session_id, secretHash: r.secret_hash, epoch: Number(r.epoch), createdBy: r.created_by, createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), usedAt: opt(r.used_at), droppedAt: opt(r.dropped_at), credentialId: r.credential_id ?? undefined };
  }
  useTicket(id: string, now: number): boolean { return this.db.run('UPDATE agent_tickets SET used_at=? WHERE id=? AND used_at IS NULL AND dropped_at IS NULL AND expires_at>?', now, id, now) === 1; }
  ticketGave(id: string, credentialId: string): void { this.db.run('UPDATE agent_tickets SET credential_id=? WHERE id=?', credentialId, id); }
  dropTickets(w: CredentialWhere, now: number): void { const c = this.where(w, false); this.db.run(`UPDATE agent_tickets SET dropped_at=? WHERE used_at IS NULL AND dropped_at IS NULL AND ${c.sql}`, now, ...c.args); }
  put(c: AgentCredentialRecord): void {
    this.db.run('INSERT INTO agent_credentials (id,family,gen,org_id,agent_id,session_id,user_id,workspace,public_key,tools,context,epoch,issued_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', c.id, c.family, c.gen, c.orgId, c.agentId, c.sessionId, c.userId, c.workspace, c.publicKey, J(c.tools), c.context, c.epoch, c.issuedAt, c.expiresAt);
  }
  get(id: string): AgentCredentialRecord | undefined { const r = this.db.get<Row>('SELECT * FROM agent_credentials WHERE id=?', id); return r && credentialOf(r); }
  supersede(id: string, nextId: string, now: number): boolean { return this.db.run('UPDATE agent_credentials SET superseded_at=?, next_id=? WHERE id=? AND superseded_at IS NULL AND revoked_at IS NULL', now, nextId, id) === 1; }
  revoke(w: CredentialWhere, reason: string, now: number): number { const c = this.where(w); return this.db.run(`UPDATE agent_credentials SET revoked_at=?, revoked_for=? WHERE revoked_at IS NULL AND ${c.sql}`, now, reason.slice(0, 100), ...c.args); }
  live(w: CredentialWhere, now: number): AgentCredentialRecord[] { const c = this.where(w); return this.db.all<Row>(`SELECT * FROM agent_credentials WHERE revoked_at IS NULL AND superseded_at IS NULL AND expires_at>? AND ${c.sql} ORDER BY issued_at, id`, now, ...c.args).map(credentialOf); }
  useProof(credentialId: string, nonce: string, now: number): boolean { return this.db.run('INSERT INTO agent_proofs (credential_id,nonce,used_at) VALUES (?,?,?) ON CONFLICT DO NOTHING', credentialId, nonce, now) === 1; }
  seen(orgId: string): number { return Number(this.db.get<Row>('SELECT seen FROM agent_clock WHERE org_id=?', orgId)?.seen ?? 0); }
  sawTime(orgId: string, now: number): void { this.db.run('INSERT INTO agent_clock (org_id,seen) VALUES (?,?) ON CONFLICT(org_id) DO UPDATE SET seen=excluded.seen WHERE excluded.seen>seen', orgId, now); }
  setTime(orgId: string, now: number): void { this.db.run('INSERT INTO agent_clock (org_id,seen) VALUES (?,?) ON CONFLICT(org_id) DO UPDATE SET seen=excluded.seen', orgId, now); }
  prune(now: number): void { this.db.run('DELETE FROM agent_proofs WHERE used_at<?', now - 300_000); this.db.run('DELETE FROM agent_credentials WHERE expires_at<?', now - DAY); this.db.run('DELETE FROM agent_tickets WHERE created_at<?', now - 7 * DAY); }
}
