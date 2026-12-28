import { MemoryCounters } from './containment.ts';
import type { Keyring } from './keyring.ts';
import { MemoryIntentJournal } from './eij.ts';
import type { SessionUsage, StoredContract } from './intent.ts';
import type { IntentPort } from './ports.ts';
import { ApprovalStore } from './approvals.ts';
import { MemoryAuth } from './auth-store.ts';
import { AuditLog } from './audit.ts';
import { MemorySpendIdem } from './containment.ts';
import { ExecutionLedger } from './executions.ts';
import { PolicyStore } from './policy.ts';
import type { AgentCredentialRecord, AgentTicket, Backend, CredentialPort, CredentialWhere, IncidentPort, NoticePort, OutgoingPort, StoredNotice } from './ports.ts';
import { Registry } from './registry.ts';
import type { Incident } from './types.ts';

class MemoryIncidents implements IncidentPort {
  private m = new Map<string, Incident[]>();
  add(i: Incident): void { const l = this.m.get(i.orgId) ?? []; l.push(i); this.m.set(i.orgId, l); }
  list(orgId: string): Incident[] { return [...(this.m.get(orgId) ?? [])]; }
}

/** The default backend: everything in process memory. Zero dependencies. State is lost when the process exits. */
/** Completion C3/C4: in-memory intent contracts, usage and Execution Intent Journal (same semantics as SqliteIntents). */
export class MemoryIntents implements IntentPort {
  journal = new MemoryIntentJournal();
  private contracts = new Map<string, StoredContract>();
  private use = new Map<string, Map<string, { actions: number; micro: number }>>();
  getContract(sessionId: string) { const c = this.contracts.get(sessionId); return c && structuredClone(c); }
  putContract(c: StoredContract, expectedVersion: number): boolean {
    const cur = this.contracts.get(c.sessionId);
    if ((cur?.version ?? 0) !== expectedVersion || c.version !== expectedVersion + 1) return false;
    if (cur && cur.orgId !== c.orgId) return false;
    this.contracts.set(c.sessionId, structuredClone(c)); return true;
  }
  usage(sessionId: string): SessionUsage {
    const u: SessionUsage = { actions: 0, amount: 0, perTool: {} };
    for (const [t, v] of this.use.get(sessionId) ?? []) if (t.startsWith('#')) (u.vouched ??= {})[t] = v.actions; else { u.actions += v.actions; u.amount += v.micro / 1e6; u.perTool[t] = v.actions; }
    return u;
  }
  recordUsage(sessionId: string, tool: string, amount: number | undefined): void {
    const m = this.use.get(sessionId) ?? new Map(); this.use.set(sessionId, m);
    const v = m.get(tool) ?? { actions: 0, micro: 0 }; v.actions += 1; v.micro += Math.round((amount ?? 0) * 1e6); m.set(tool, v);
  }
}

export class MemoryDlpPolicies {
  private m = new Map<string, { version: number; policy: import('./dlp.ts').DlpPolicy; updatedBy: string; updatedAt: number }>();
  get(orgId: string) { const v = this.m.get(orgId); return v && structuredClone(v); }
  put(orgId: string, policy: import('./dlp.ts').DlpPolicy, expectedVersion: number, by: string, at: number): boolean {
    if ((this.m.get(orgId)?.version ?? 0) !== expectedVersion) return false;
    this.m.set(orgId, { version: expectedVersion + 1, policy: structuredClone(policy), updatedBy: by, updatedAt: at }); return true;
  }
}

class MemoryOutgoing implements OutgoingPort {
  private rows: Array<{ k: string; at: number; sealed: string }> = [];
  add(orgId: string, agentId: string, sealed: string, at: number) { this.rows.push({ k: `${orgId}|${agentId}`, at, sealed }); }
  recent(orgId: string, agentId: string, since: number, max: number) { return this.rows.filter((r) => r.k === `${orgId}|${agentId}` && r.at > since).slice(-max).map((r) => r.sealed); }
  prune(before: number) { this.rows = this.rows.filter((r) => r.at >= before); }
}
/** Same rules as SqliteNotices; gone with the process. */
export class MemoryNotices implements NoticePort {
  private m = new Map<string, StoredNotice & { owner?: string }>(); private open = new Set<string>();
  private out = (n: StoredNotice & { owner?: string }): StoredNotice => { const { owner: _, ...r } = n; return r; };
  add(n: StoredNotice) { if (this.m.has(n.id)) throw new Error('a notice with this id exists'); this.m.set(n.id, { ...n }); this.open.add(n.id); }
  get(orgId: string, id: string) { const n = this.m.get(id); return n && n.orgId === orgId ? this.out(n) : undefined; }
  list(orgId: string, max: number) { return [...this.m.values()].filter((n) => n.orgId === orgId).slice(-max).reverse().map(this.out); }
  claim(id: string, owner: string, now: number, leaseUntil: number, maxRounds: number) { const n = this.m.get(id); if (!n || !this.open.has(id) || (n.state === 'DELIVERING' && n.leaseUntil > now) || n.rounds >= maxRounds) return false; Object.assign(n, { state: 'DELIVERING', owner, rounds: n.rounds + 1, leaseUntil, updatedAt: now }); return true; }
  private done(n: StoredNotice, state: StoredNotice['state'], code: string, now: number) { Object.assign(n, { state, code, updatedAt: now }); this.open.delete(n.id); return true; }
  settle(id: string, owner: string, state: 'DELIVERED' | 'FAILED' | 'UNKNOWN', code: string, now: number) { const n = this.m.get(id); return !!n && n.state === 'DELIVERING' && n.owner === owner && this.done(n, state, code, now); }
  end(id: string, leaseUntil: number, state: 'FAILED' | 'UNKNOWN', code: string, now: number) { const n = this.m.get(id); return !!n && this.open.has(id) && n.leaseUntil === leaseUntil && this.done(n, state, code, now); }
  postpone(id: string, until: number) { const n = this.m.get(id); if (n && this.open.has(id)) n.leaseUntil = until; }
  private unfinished() { return [...this.open].map((id) => this.m.get(id)!); }
  lapsed(now: number, max: number) { return this.unfinished().filter((n) => n.leaseUntil <= now).sort((a, b) => a.leaseUntil - b.leaseUntil).slice(0, max).map(this.out); }
  nextLease() { return this.open.size ? Math.min(...this.unfinished().map((n) => n.leaseUntil)) : undefined; }
  prune(before: number) { for (const [id, n] of this.m) if (!this.open.has(id) && n.updatedAt < before) this.m.delete(id); }
}
export class MemoryCredentials implements CredentialPort {
  private t = new Map<string, AgentTicket>(); private c = new Map<string, AgentCredentialRecord>(); private n = new Map<string, number>(); private clock = new Map<string, number>();
  private hit = (w: CredentialWhere, x: { orgId: string; agentId: string; sessionId: string; family?: string }) => (w.family ?? x.family) === x.family && (w.sessionId ?? x.sessionId) === x.sessionId && (w.agentId ?? x.agentId) === x.agentId && (w.orgId ?? x.orgId) === x.orgId;
  putTicket(t: AgentTicket) { this.t.set(t.id, structuredClone(t)); } ticket(id: string) { const t = this.t.get(id); return t && structuredClone(t); }
  useTicket(id: string, now: number) { const t = this.t.get(id); if (!t || t.usedAt !== undefined || t.droppedAt !== undefined || t.expiresAt <= now) return false; t.usedAt = now; return true; }
  ticketGave(id: string, credentialId: string) { this.t.get(id)!.credentialId = credentialId; }
  dropTickets(w: CredentialWhere, now: number) { for (const t of this.t.values()) if (t.usedAt === undefined && t.droppedAt === undefined && this.hit(w, t)) t.droppedAt = now; }
  put(c: AgentCredentialRecord) { this.c.set(c.id, structuredClone(c)); } get(id: string) { const c = this.c.get(id); return c && structuredClone(c); }
  supersede(id: string, nextId: string, now: number) { const c = this.c.get(id); if (!c || c.supersededAt !== undefined || c.revokedAt !== undefined) return false; c.supersededAt = now; c.nextId = nextId; return true; }
  revoke(w: CredentialWhere, reason: string, now: number) { let n = 0; for (const c of this.c.values()) if (c.revokedAt === undefined && this.hit(w, c)) { c.revokedAt = now; c.revokedFor = reason; n++; } return n; }
  live(w: CredentialWhere, now: number) { return [...this.c.values()].filter((c) => c.revokedAt === undefined && c.supersededAt === undefined && c.expiresAt > now && this.hit(w, c)).map((c) => structuredClone(c)); }
  useProof(id: string, nonce: string, now: number) { const k = id + ' ' + nonce; if (this.n.has(k)) return false; this.n.set(k, now); return true; }
  seen(orgId: string) { return this.clock.get(orgId) ?? 0; } sawTime(orgId: string, now: number) { this.clock.set(orgId, Math.max(now, this.seen(orgId))); } setTime(orgId: string, now: number) { this.clock.set(orgId, now); }
  prune(now: number) { for (const [k, at] of this.n) if (at < now - 300_000) this.n.delete(k); for (const [k, c] of this.c) if (c.expiresAt < now - 86_400_000) this.c.delete(k); for (const [k, t] of this.t) if (t.createdAt < now - 7 * 86_400_000) this.t.delete(k); }
}

export function createMemoryBackend(key: Buffer | string, keyring?: Keyring): Backend {
  const registry = new Registry();
  return {
    kind: 'memory', registry, policies: new PolicyStore(), approvals: new ApprovalStore(key, keyring), audit: new AuditLog(key, keyring),
    ledger: new ExecutionLedger(), spend: new MemorySpendIdem(), incidents: new MemoryIncidents(), intents: new MemoryIntents(), counters: new MemoryCounters(), dlpPolicies: new MemoryDlpPolicies(), outgoing: new MemoryOutgoing(), notices: new MemoryNotices(), credentials: new MemoryCredentials(), auth: new MemoryAuth(registry.users), tx: (fn) => fn(), txDurable: async (fn) => fn(), close() {},
  };
}

let processDefault: ((key: Buffer | string, keyring?: Keyring) => Backend) | undefined;
/**
 * Process-wide override of the backend a `new Firewall({ signingKey })` gets when no `backend` is passed.
 * Production default stays in-memory. Used to run the whole test-suite against another backend, and by embedders
 * that want every Firewall in the process to be durable. Pass `undefined` to restore the in-memory default.
 */
export function setDefaultBackend(factory: ((key: Buffer | string, keyring?: Keyring) => Backend) | undefined): void { processDefault = factory; }
export function resolveBackend(key: Buffer | string, keyring?: Keyring): Backend { return (processDefault ?? createMemoryBackend)(key, keyring); }
