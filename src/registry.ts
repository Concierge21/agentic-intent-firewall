import { checkOperation } from './operations.ts';
import { randomId, randomSecret, sha256, safeEqual } from './crypto.ts';
import type { AgentTaint } from './ports.ts';
import { AifError, UNSEEN } from './types.ts';
import type { AgentRecord, Effect, OrgRecord, Permission, Role, SessionRecord, ToolKind, ToolSpec, UserRecord } from './types.ts';

const ALL: Permission[] = ['agent:manage', 'agent:suspend', 'policy:write', 'policy:read', 'approval:decide', 'audit:read', 'incident:read', 'killswitch', 'org:manage', 'integration:manage', 'simulate', 'execution:read', 'execution:resolve', 'session:open'];
/** Explicit permission matrix. NOTE: SUPER_ADMIN is scoped to its own organization in this version. */
export const PERMISSIONS: Record<Role, ReadonlySet<Permission>> = {
  SUPER_ADMIN: new Set(ALL),
  ORG_ADMIN: new Set(ALL),
  SECURITY_ENGINEER: new Set<Permission>(['agent:manage', 'agent:suspend', 'policy:write', 'policy:read', 'audit:read', 'incident:read', 'killswitch', 'integration:manage', 'simulate', 'execution:read', 'execution:resolve', 'session:open']),
  SECURITY_ANALYST: new Set<Permission>(['agent:suspend', 'policy:read', 'audit:read', 'incident:read', 'simulate', 'execution:read']),
  APPROVER: new Set<Permission>(['approval:decide', 'policy:read', 'incident:read']),
  AUDITOR: new Set<Permission>(['audit:read', 'policy:read', 'incident:read', 'execution:read']),
};

export const DEFAULT_EFFECTS: Record<ToolKind, Effect> = {
  read: 'ALLOW', write: 'ALLOW', network: 'ALLOW',
  financial: 'REQUIRE_APPROVAL', destructive: 'REQUIRE_APPROVAL', export: 'REQUIRE_APPROVAL', disclose: 'REQUIRE_APPROVAL',
};

/** Pure builders shared by every backend so behaviour cannot diverge between memory and SQLite. */
export function buildOrg(id: string, name: string, opts: Partial<Pick<OrgRecord, 'trustedDomains' | 'defaults' | 'riskMapping'>> = {}): OrgRecord {
  return {
    id, name, suspended: false, trustedDomains: opts.trustedDomains ?? [],
    defaults: { ...DEFAULT_EFFECTS, ...opts.defaults },
    riskMapping: { LOW: 'ALLOW', MEDIUM: 'ALLOW', HIGH: 'REQUIRE_APPROVAL', CRITICAL: 'BLOCK', ...opts.riskMapping },
  };
}
export function normalizeTool(spec: ToolSpec): ToolSpec {
  if (spec.kind === 'disclose' && !spec.destinationField) throw new AifError('INVALID', 'disclose tools must declare destinationField');
  if (spec.amountField && spec.params[spec.amountField] !== 'number') throw new AifError('INVALID', 'amountField must be a number param');
  checkOperation(spec);
  return { ...spec, requiresIdempotencyKey: spec.requiresIdempotencyKey ?? spec.kind === 'financial' };
}
export function mintAgent(orgId: string, p: { name: string; grants: AgentRecord['grants']; limits?: AgentRecord['limits']; environment?: string }): { agent: AgentRecord; apiKey: string } {
  const id = randomId('agt', 6), secret = randomSecret();
  const agent: AgentRecord = { id, orgId, name: p.name, keyHash: sha256(secret), status: 'active', epoch: 1, grants: p.grants, limits: p.limits ?? {}, environment: p.environment ?? 'production' };
  return { agent, apiKey: `aifk.${id}.${secret}` };
}
export function parseAgentKey(apiKey: string): { id: string; secret: string } | null {
  if (typeof apiKey !== 'string' || apiKey.length > 256) return null;
  const parts = apiKey.split('.');
  return parts.length === 3 && parts[0] === 'aifk' ? { id: parts[1], secret: parts[2] } : null;
}

export class Registry {
  orgs = new Map<string, OrgRecord>();
  users = new Map<string, UserRecord>();
  agents = new Map<string, AgentRecord>();
  sessions = new Map<string, SessionRecord>();
  private toolsOf = new Map<string, Map<string, ToolSpec>>();

  createOrg(id: string, name: string, opts: Partial<Pick<OrgRecord, 'trustedDomains' | 'defaults' | 'riskMapping'>> = {}): OrgRecord {
    if (this.orgs.has(id)) throw new AifError('CONFLICT', 'organization exists');
    const org = buildOrg(id, name, opts);
    this.orgs.set(id, org); this.toolsOf.set(id, new Map());
    return org;
  }
  addUser(orgId: string, id: string, role: Role): UserRecord {
    if (!this.orgs.has(orgId)) throw new AifError('NOT_FOUND', 'organization');
    if (this.users.has(id)) throw new AifError('CONFLICT', 'user id taken');
    const u = { id, orgId, role }; this.users.set(id, u); return u;
  }
  /** Throws FORBIDDEN for unknown users, users of another org, and roles lacking the permission (indistinguishable to callers). */
  assertCan(userId: string, orgId: string, perm: Permission): UserRecord {
    const u = this.users.get(userId);
    if (!u || u.orgId !== orgId || !PERMISSIONS[u.role].has(perm)) throw new AifError('FORBIDDEN', `not permitted: ${perm}`);
    return u;
  }

  registerTool(orgId: string, spec: ToolSpec): ToolSpec {
    if (!this.toolsOf.has(orgId)) throw new AifError('NOT_FOUND', 'organization');
    const s = normalizeTool(spec);
    this.toolsOf.get(orgId)!.set(s.name, s);
    return s;
  }
  tools(orgId: string): ToolSpec[] { return [...(this.toolsOf.get(orgId)?.values() ?? [])]; }
  tool(orgId: string, name: string): ToolSpec | undefined { return this.toolsOf.get(orgId)?.get(name); }

  registerAgent(orgId: string, p: { name: string; grants: AgentRecord['grants']; limits?: AgentRecord['limits']; environment?: string }): { agent: AgentRecord; apiKey: string } {
    for (const t of Object.keys(p.grants)) if (!this.tool(orgId, t)) throw new AifError('INVALID', `grant for unregistered tool '${t}'`);
    const m = mintAgent(orgId, p);
    this.agents.set(m.agent.id, m.agent);
    return m;
  }
  rotateKey(agent: AgentRecord): string {
    const secret = randomSecret();
    agent.keyHash = sha256(secret); agent.epoch++;
    return `aifk.${agent.id}.${secret}`;
  }
  /** Authenticates an agent API key. Returns null on any failure (including revoked agents). */
  authenticate(apiKey: string): AgentRecord | null {
    const k = parseAgentKey(apiKey); if (!k) return null;
    const agent = this.agents.get(k.id);
    if (!agent || agent.status === 'revoked') return null;
    return safeEqual(agent.keyHash, sha256(k.secret)) ? agent : null;
  }

  /** Explicit mutators (instead of mutating returned objects) so that a persistent backend can make each change a real write. */
  setAgentStatus(agentId: string, status: AgentRecord['status'], bumpEpoch: boolean): void {
    const a = this.agents.get(agentId); if (!a) throw new AifError('NOT_FOUND', 'agent');
    a.status = status; if (bumpEpoch) a.epoch++;
  }
  setKeyIssuedAt(agentId: string, ts: number): void { const a = this.agents.get(agentId); if (a) a.keyIssuedAt = ts; }
  /** Batch 7.3 (read-only): the agents of one organization (copies, so callers cannot mutate registry state). */
  listAgents(orgId: string): AgentRecord[] { return [...this.agents.values()].filter((a) => a.orgId === orgId).map((a) => structuredClone(a)); }
  setOrgSuspended(orgId: string, on: boolean): void { const o = this.orgs.get(orgId); if (!o) throw new AifError('NOT_FOUND', 'organization'); o.suspended = on; }
  taintSession(sessionId: string, source: string, injection: boolean): void {
    const s = this.sessions.get(sessionId); if (!s) throw new AifError('NOT_FOUND', 'session');
    s.tainted = true; s.taintSources.push(source); if (injection) s.injectionSuspected = true;
  }
  agentTaint(s: SessionRecord): AgentTaint {
    const l = [...this.sessions.values()].filter((x) => x.id === s.id || (x.agentId === s.agentId && x.tainted && x.expiresAt >= s.createdAt));
    return { tainted: l.some((x) => x.tainted), injectionSuspected: l.some((x) => x.injectionSuspected), marks: l.reduce((n, x) => n + x.taintSources.length, 0), from: l.filter((x) => x.tainted && x.id !== s.id).map((x) => x.id), unseenOnly: l.every((x) => x.taintSources.every((t) => t === UNSEEN)) };
  }
  endSessionsOf(orgId: string, agentId: string, now: number): number { let n = 0; for (const s of this.sessions.values()) if (s.orgId === orgId && s.agentId === agentId && s.expiresAt > now) { s.expiresAt = now; n++; } return n; }
  endSession(orgId: string, sessionId: string, now: number): void { const s = this.sessions.get(sessionId); if (!s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session'); s.expiresAt = Math.min(s.expiresAt, now); }
  resumeSession(orgId: string, sessionId: string, mark: string, until: number): void {
    const s = this.sessions.get(sessionId); if (!s || s.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
    s.expiresAt = Math.max(s.expiresAt, until); s.taintSources.push(mark);
  }

  /** Trusted-backend API (called by the owner's application, never reachable by the agent). */
  openSession(p: { orgId: string; agentId: string; userId: string; instruction: string; scopeTools?: string[]; ttlMs: number }, now: number): SessionRecord {
    const agent = this.agents.get(p.agentId);
    if (!agent || agent.orgId !== p.orgId) throw new AifError('NOT_FOUND', 'agent');
    const s: SessionRecord = {
      id: randomId('ses', 8), orgId: p.orgId, agentId: p.agentId, userId: p.userId, instruction: p.instruction,
      scopeTools: p.scopeTools, tainted: false, injectionSuspected: false, taintSources: [], createdAt: now, expiresAt: now + p.ttlMs,
    };
    this.sessions.set(s.id, s);
    return s;
  }
}
