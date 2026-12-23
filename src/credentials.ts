/**
 * Short-lived agent credentials, AIF's side: tickets, issue, renewal, admission of each call, revocation. Every answer comes from the shared
 * database, never from the memory of this process, so all processes on one database agree at once.
 *
 * ticket (one use, 10 minutes, one session)  ->  credential (5 minutes, one key pair)  ->  renewals, each with a new key, never with more rights.
 */
import { hashOf, randomId, randomSecret, safeEqual, sha256 } from './crypto.ts';
import { PUBLIC_KEY_RE, TICKET_PREFIX, parseProof, possessionHolds, proofHolds, proofHoldsAsync } from './agent-proof.ts';
import type { IssuedCredential } from './agent-proof.ts';
import type { AgentCredentialRecord, Backend } from './ports.ts';
import { AifError, UNSEEN } from './types.ts';
import type { AgentRecord, SessionRecord, Severity } from './types.ts';

export const DEFAULT_CREDENTIAL_TTL_MS = 5 * 60_000, MAX_CREDENTIAL_TTL_MS = 15 * 60_000, TICKET_TTL_MS = 10 * 60_000;
/** A proof counts for this long before and after its time. */
export const PROOF_WINDOW_MS = 30_000;
/** Calls signed before a renewal may still arrive for this long. */
const OVERLAP_MS = 10_000;
/** This much backwards is ordinary clock correction; more, and AIF no longer knows what has expired. */
const CLOCK_TOLERANCE_MS = 60_000;
/** AIF's own process and its five internal agents, whose tools are all AIF's. */
const INSIDE = new Set(['in-process', 'operations']);
export { UNSEEN };
/** One admitted call. Only this class's authority can make one; an object that merely looks the same is refused. */
export class AgentCall {
  readonly orgId: string; readonly agentId: string; readonly sessionId: string; readonly credentialId: string; readonly family: string; readonly tools: ReadonlySet<string>; readonly workspace: string;
  constructor(r: AgentCredentialRecord) { this.orgId = r.orgId; this.agentId = r.agentId; this.sessionId = r.sessionId; this.credentialId = r.id; this.family = r.family; this.tools = new Set(r.tools); this.workspace = r.workspace; Object.freeze(this); }
}
/** A refusal to a caller that proved it holds the key. Everybody else gets the uniform UNAUTHENTICATED. */
export class CredentialRefused extends AifError { agent: AgentRecord; constructor(code: string, message: string, agent: AgentRecord) { super(code, message); this.agent = agent; } }
interface Deps {
  backend: Backend; now: () => number; ttlMs: number; keyTtlMs: number; legacyKeys?: { until: number }; exceptionReadsNothing?: () => boolean;
  audit: (orgId: string, type: string, data: Record<string, unknown>) => void;
  incident: (orgId: string, category: string, severity: Severity, agentId: string, sessionId: string | undefined, summary: string) => void;
}
export class CredentialAuthority {
  private d: Deps; private made = new WeakSet<AgentCall>();
  constructor(d: Deps) { this.d = d; }
  private get s() { return this.d.backend.credentials; }

  /* ---------------------------------------------------------------- time and context */
  /** The later of the clock and the latest time this organization has seen. A clock set far back would bring expired credentials to life: refused. */
  private time(orgId: string): number {
    const now = this.d.now(), seen = this.s.seen(orgId); if (now < seen - CLOCK_TOLERANCE_MS) throw new AifError('CLOCK_UNTRUSTED', 'the clock of this computer went back; credentials cannot be judged. An administrator must check the clock and reset it (POST /v1/credentials/clock-reset)');
    return Math.max(now, seen);
  }
  /** Everything the rights of a credential were worked out from. Any change makes it unfit until it is renewed under the new rules. */
  private context(a: AgentRecord, s: SessionRecord): string {
    const b = this.d.backend; return hashOf({ policy: b.policies.current(a.orgId).version, contract: b.intents.getContract(s.id)?.version ?? 0, grants: a.grants, limits: a.limits, environment: a.environment, scope: s.scopeTools ?? null, principal: b.registry.users.get(s.userId)?.role ?? null });
  }
  private toolsOf(a: AgentRecord, s: SessionRecord, before?: string[]): string[] {
    const c = this.d.backend.intents.getContract(s.id)?.contract; 
    return Object.keys(a.grants).filter((t) => (!s.scopeTools || s.scopeTools.includes(t)) && (!before || before.includes(t))
      && (!c?.allowedTools || c.allowedTools.includes(t) || this.d.backend.registry.tool(a.orgId, t)?.kind === 'read')).sort();
  }
  private principalProblem(s: SessionRecord): boolean { const u = this.d.backend.registry.users.get(s.userId); return !u || u.orgId !== s.orgId || this.d.backend.auth?.credential?.(s.userId)?.disabledAt !== undefined; }
  private quarantined(s: SessionRecord): boolean { return s.taintSources.some((x) => x.startsWith('quarantine:')); }
  /** Agent, organization, session and person behind it: the same questions for enrollment, renewal and every call. */
  private standing(a: AgentRecord | undefined, s: SessionRecord | undefined, now: number): { a: AgentRecord; s: SessionRecord } {
    if (!a || a.status === 'revoked') throw new AifError('UNAUTHENTICATED', 'agent credentials are missing, invalid or revoked');
    const no = (code: string, m: string): never => { throw new CredentialRefused(code, m, a); };
    if (this.d.backend.registry.orgs.get(a.orgId)?.suspended !== false) no('ORG_SUSPENDED', 'Organization-wide kill switch is active');
    if (a.status !== 'active') no('AGENT_SUSPENDED', 'Agent is suspended');
    if (!s || s.orgId !== a.orgId || s.agentId !== a.id) return no('SESSION_INVALID', 'Session does not exist or is not bound to this agent and organization');
    if (s.expiresAt <= now) no('SESSION_EXPIRED', 'Session has expired');
    if (this.quarantined(s)) no('SESSION_QUARANTINED', 'Session is quarantined; a person must open a new one');
    if (this.principalProblem(s)) no('PRINCIPAL_INVALID', 'The person who opened the session is missing, changed or disabled');
    return { a, s };
  }

  /* ---------------------------------------------------------------- tickets */
  issueTicket(orgId: string, sessionId: string, by: string): { ticket: string; ticketId: string; expiresAt: number } {
    const now = this.time(orgId); const s0 = this.d.backend.registry.sessions.get(sessionId); if (!s0 || s0.orgId !== orgId) throw new AifError('NOT_FOUND', 'session');
    let st; try { st = this.standing(this.d.backend.registry.agents.get(s0.agentId), s0, now); } catch (e) { if (e instanceof CredentialRefused) throw new AifError('INVALID_STATE', `no ticket: ${e.message}`); throw e; } const { a, s } = st; const id = randomId('tkt'), secret = randomSecret(), expiresAt = Math.min(now + TICKET_TTL_MS, s.expiresAt);
    this.s.dropTickets({ sessionId }, now);                                   // the newest ticket is the only one
    this.s.putTicket({ id, orgId, agentId: a.id, sessionId, secretHash: sha256(secret), epoch: a.epoch, createdBy: by, createdAt: now, expiresAt });
    this.d.audit(orgId, 'agent.ticket.issued', { by, agentId: a.id, sessionId, ticketId: id, expiresAt }); return { ticket: `${TICKET_PREFIX}${id}.${secret}`, ticketId: id, expiresAt };
  }
  private ticket(raw: string) { const m = /^aife\.(tkt_[0-9a-f]{24})\.([A-Za-z0-9_-]{43})$/.exec(raw); const t = m ? this.s.ticket(m[1]) : undefined; return m && t && safeEqual(t.secretHash, sha256(m[2])) ? t : undefined; }

  /** Which agent is behind a secret, for limits, places and records only. It gives no right to anything. */
  behind(raw: unknown): AgentRecord | null {
    if (raw instanceof AgentCall) return this.made.has(raw) ? this.d.backend.registry.agents.get(raw.agentId) ?? null : null;
    if (typeof raw !== 'string' || raw.length > 1100) return null; const r = this.d.backend.registry; let a: AgentRecord | null | undefined;
    if (raw.startsWith(TICKET_PREFIX)) { const t = this.ticket(raw); a = t && r.agents.get(t.agentId); }
    else { const p = parseProof(raw); if (p) { const c = this.s.get(p.body.c); a = c && proofHolds(p, c.publicKey) ? r.agents.get(c.agentId) : null; } else a = r.authenticate(raw); }
    return a && a.status !== 'revoked' ? a : null;
  }

  /** The session a ticket opens. */
  sessionBehind(raw: unknown): string | undefined { return typeof raw === 'string' && raw.startsWith(TICKET_PREFIX) ? this.ticket(raw)?.sessionId : undefined; }

  /* ---------------------------------------------------------------- issue and renewal */
  private grant(a: AgentRecord, s: SessionRecord, publicKey: string, workspace: string, now: number, x: { family: string; gen: number; before?: string[]; until?: number; via: string }): IssuedCredential {
    const r: AgentCredentialRecord = { id: randomId('crd'), family: x.family, gen: x.gen, orgId: a.orgId, agentId: a.id, sessionId: s.id, userId: s.userId, workspace, publicKey, tools: this.toolsOf(a, s, x.before), context: this.context(a, s), epoch: a.epoch, issuedAt: now, expiresAt: Math.min(now + this.d.ttlMs, s.expiresAt, x.until ?? Infinity) };
    this.s.put(r); this.s.sawTime(a.orgId, now); this.unseen(a, s, workspace);
    this.d.audit(a.orgId, 'agent.credential.issued', { agentId: a.id, sessionId: s.id, credentialId: r.id, family: r.family, generation: r.gen, workspace, tools: r.tools, expiresAt: r.expiresAt, via: x.via }); return this.view(r);
  }
  /**
   * AUD-7 (case P4): an agent outside AIF's own process reads files, web pages and messages that never pass through AIF. AIF cannot know what they say, so
   * the session counts as having read something untrusted from the start: people decide about its changes. Nobody can switch that off. A person can write down
   * exact calls that need no further question (VouchedCall in src/intent.ts); the mark stays. The one place without it is a development exception that says so.
   */
  private unseen(a: AgentRecord, s: SessionRecord, workspace: string): void {
    if (INSIDE.has(workspace) || (workspace.startsWith('exception:') && this.d.exceptionReadsNothing?.()) || s.taintSources.includes(UNSEEN)) return;
    this.d.backend.registry.taintSession(s.id, UNSEEN, false); this.d.audit(a.orgId, 'provenance.unseen', { agentId: a.id, sessionId: s.id, workspace, note: 'content this agent reads without AIF counts as untrusted' });
  }
  private view(r: AgentCredentialRecord): IssuedCredential { return { credentialId: r.id, sessionId: r.sessionId, agentId: r.agentId, tools: r.tools, issuedAt: r.issuedAt, expiresAt: r.expiresAt }; }
  /** Runs a decision that may end something (a family, a ticket) and then refuse: what it ended must stay ended, so the refusal is thrown after the commit. */
  private settle<T>(f: () => T | AifError): T { const r = this.d.backend.tx(f); if (r instanceof AifError) throw r; return r; }

  enroll(raw: unknown, p: { sessionId?: string; publicKey: string; possession: string }, workspace: string): IssuedCredential {
    const none = () => new AifError('UNAUTHENTICATED', 'agent credentials are missing, invalid or revoked'); if (typeof raw !== 'string' || raw.length > 256 || !p || typeof p !== 'object') throw none();
    if (!PUBLIC_KEY_RE.test(String(p.publicKey)) || !possessionHolds(sha256(raw), p.publicKey, p.possession)) throw new AifError('INVALID', 'publicKey must be an Ed25519 key and possession its signature');
    return this.settle<IssuedCredential>(() => {
      const reg = this.d.backend.registry; let a: AgentRecord | null | undefined, sessionId: string, until: number | undefined; const t = this.ticket(raw);
      if (t) {
        const now = this.time(t.orgId); a = reg.agents.get(t.agentId);
        if (t.usedAt !== undefined) {
          const c = t.credentialId ? this.s.get(t.credentialId) : undefined;
          if (c && c.publicKey === p.publicKey && c.workspace === workspace && c.revokedAt === undefined && c.supersededAt === undefined && now < c.expiresAt) { this.standing(a ?? undefined, reg.sessions.get(t.sessionId), now); return this.view(c); }   // the first answer was lost
          if (!a) return none(); const n = c ? this.s.revoke({ family: c.family }, 'ticket used twice', now) : 0;
          this.d.audit(t.orgId, 'agent.credential.refused', { agentId: a.id, sessionId: t.sessionId, code: 'TICKET_REUSED', workspace, revoked: n });
          this.d.incident(t.orgId, 'CREDENTIAL_THEFT_SUSPECTED', 'high', a.id, t.sessionId, `A ticket of agent '${a.name}' was presented a second time by another holder. Its credential was ended. Find out who else had the ticket, then open a new one.`);
          return new CredentialRefused('TICKET_REUSED', 'This ticket was already used; its credential was ended', a);
        }
        if (t.droppedAt !== undefined || !a || a.epoch !== t.epoch) return none(); sessionId = t.sessionId;
        if (!this.s.useTicket(t.id, now)) return none();                      // one winner, and only before it runs out
      } else {
        a = reg.authenticate(raw); if (!a) return none(); const now = this.time(a.orgId);
        if (a.keyIssuedAt !== undefined && now - a.keyIssuedAt > this.d.keyTtlMs) return new CredentialRefused('AGENT_KEY_EXPIRED', 'Agent key is older than the maximum key lifetime; rotate it', a); if (a.keyIssuedAt !== undefined) until = a.keyIssuedAt + this.d.keyTtlMs;
        if (!this.d.legacyKeys || now >= this.d.legacyKeys.until) { this.oldKey(a, 'enroll'); return new CredentialRefused('LEGACY_KEY_REFUSED', OLD_KEY, a); }
        sessionId = String(p.sessionId); this.d.audit(a.orgId, 'agent.legacy_key_used', { agentId: a.id, sessionId, workspace, allowedUntil: this.d.legacyKeys.until });
      }
      const now = this.time(a.orgId); let st; try { st = this.standing(a, reg.sessions.get(sessionId), now); } catch (e) { return e as AifError; }
      const live = this.s.live({ sessionId }, now); const c = this.grant(st.a, st.s, p.publicKey, workspace, now, { family: randomId('fam'), gen: 1, until, via: t ? 'ticket' : 'legacy-key' });
      if (t) this.s.ticketGave(t.id, c.credentialId);
      for (const f of new Set(live.map((x) => x.family))) this.s.revoke({ family: f }, 'replaced by a new enrollment', now);    // one session, one holder
      if (live.some((x) => x.workspace !== workspace)) this.d.incident(a.orgId, 'CREDENTIAL_MOVED', 'high', a.id, sessionId, `A session of agent '${a.name}' was taken over from another place (${workspace}) while its credential was still in use. The older one was ended. If nobody restarted the agent there, suspend it.`);
      return c;
    });
  }
  /** `raw` is a proof for the operation "renew". Rights can only stay or shrink; a wider grant needs a new ticket. */
  renew(raw: unknown, p: { publicKey: string; possession: string }, want: { op: string; h: string }, workspace: string): IssuedCredential {
    const { row, a } = this.examine(raw, want, workspace, true);
    if (!p || !PUBLIC_KEY_RE.test(String(p.publicKey)) || p.publicKey === row.publicKey || !possessionHolds(row.id, p.publicKey, p.possession)) throw new AifError('INVALID', 'publicKey must be a new Ed25519 key and possession its signature');
    return this.settle<IssuedCredential>(() => {
      const now = this.time(row.orgId); const cur = this.s.get(row.id); if (!cur) return new AifError('UNAUTHENTICATED', 'agent credentials are missing, invalid or revoked');
      if (cur.revokedAt !== undefined) return new CredentialRefused('CREDENTIAL_REVOKED', 'This credential was revoked', a);
      if (cur.supersededAt !== undefined) {
        const next = this.s.get(cur.nextId!);
        if (next && next.publicKey === p.publicKey && next.revokedAt === undefined && next.supersededAt === undefined && now < next.expiresAt) return this.view(next);              // the first answer was lost
        this.s.revoke({ family: cur.family }, 'renewed twice', now); this.d.audit(row.orgId, 'agent.credential.refused', { agentId: a.id, sessionId: row.sessionId, credentialId: row.id, code: 'CREDENTIAL_RENEWED_TWICE', workspace });
        this.d.incident(row.orgId, 'CREDENTIAL_THEFT_SUSPECTED', 'high', a.id, row.sessionId, `Two holders tried to renew the same credential of agent '${a.name}'. One of them is not the agent. Both were ended. Suspend the agent or open a new ticket once you know why.`);
        return new CredentialRefused('CREDENTIAL_RENEWED_TWICE', 'Another holder renewed this credential; all of them were ended', a);
      }
      let st; try { st = this.standing(this.d.backend.registry.agents.get(row.agentId), this.d.backend.registry.sessions.get(row.sessionId), now); } catch (e) { return e as AifError; }
      if (st.a.epoch !== cur.epoch || now >= cur.expiresAt) return new CredentialRefused('CREDENTIAL_REVOKED', 'This credential is no longer in force', a);
      const c = this.grant(st.a, st.s, p.publicKey, workspace, now, { family: cur.family, gen: cur.gen + 1, before: cur.tools, via: 'renewal' }); if (!this.s.supersede(cur.id, c.credentialId, now)) throw new Error('renewal invariant violated'); return c;
    });
  }

  /* ---------------------------------------------------------------- every call */
  /**
   * Calculates the signature of a call before its turn comes, on another thread. The result says one thing that never changes: THIS text was signed with THIS public
   * key. Whether the credential is still good, revoked, used before or for another request is decided in `examine`, inside the transaction, as always.
   * Calls that arrived together go on together and in their order, so that everything that counts simultaneous calls sees what it saw before.
   */
  calculate(raw: unknown): Promise<void> {
    if (!this.wave) { const w: Array<Promise<void>> = []; this.wave = { w, all: new Promise((ok) => setImmediate(() => { this.wave = undefined; void Promise.all(w).then(() => ok()); })) }; } this.wave.w.push(this.one(raw).catch(() => { /* then it is calculated when its turn comes, and an error of the database shows there */ })); return this.wave.all;
  }
  private wave?: { w: Array<Promise<void>>; all: Promise<void> };
  private async one(raw: unknown): Promise<void> {
    const p = parseProof(raw), row = p ? this.s.get(p.body.c) : undefined; if (!p || !row || !(await proofHoldsAsync(p, row.publicKey))) return; if (this.calculated.size >= 10_000) this.calculated.clear(); this.calculated.set(raw as string, row.publicKey);
  }
  private calculated = new Map<string, string>();
  private examine(raw: unknown, want: { op: string; h: string }, workspace: string, renewing = false): { row: AgentCredentialRecord; a: AgentRecord } {
    const none = () => new AifError('UNAUTHENTICATED', 'agent credentials are missing, invalid or revoked');
    const p = parseProof(raw); const row = p ? this.s.get(p.body.c) : undefined; const calculated = this.calculated.get(raw as string); this.calculated.delete(raw as string); if (!p || !row || (calculated !== row.publicKey && !proofHolds(p, row.publicKey))) throw none();
    const a = this.d.backend.registry.agents.get(row.agentId); if (!a || a.orgId !== row.orgId || a.status === 'revoked') throw none();
    const no = (code: string, m: string): never => { this.d.audit(row.orgId, 'agent.credential.refused', { agentId: a.id, sessionId: row.sessionId, credentialId: row.id, code, op: p.body.op.slice(0, 120), workspace }); throw new CredentialRefused(code, m, a); };
    let now: number; try { now = this.time(row.orgId); } catch (e) { return no('CLOCK_UNTRUSTED', (e as Error).message); }
    if (p.body.op !== want.op || p.body.h !== want.h) no('PROOF_MISMATCH', 'This proof was signed for another request');
    if (Math.abs(p.body.t - now) > PROOF_WINDOW_MS) no('PROOF_STALE', 'This proof is too old or from the future; check the clocks');
    if (row.workspace !== workspace) {
      this.d.backend.tx(() => { this.s.revoke({ family: row.family }, 'used from another place', now); this.d.incident(row.orgId, 'CREDENTIAL_THEFT_SUSPECTED', 'high', a.id, row.sessionId, `A credential of agent '${a.name}' issued for ${row.workspace} was used from ${workspace}. It was ended.`); });
      no('CREDENTIAL_WORKSPACE_MISMATCH', 'This credential was issued for another workspace; it was ended');
    }
    // First what a person did on purpose, then the credential's own state, so that the reason in the answer is the useful one
    try { this.standing(a, this.d.backend.registry.sessions.get(row.sessionId), now); } catch (e) { if (e instanceof CredentialRefused) no(e.code, e.message); throw e; }
    if (row.epoch !== a.epoch) throw none();
    if (row.revokedAt !== undefined) no('CREDENTIAL_REVOKED', 'This credential was revoked');
    if (now >= row.expiresAt) no('CREDENTIAL_EXPIRED', 'This credential has expired');
    if (!renewing) {
      if (row.supersededAt !== undefined && (p.body.t > row.supersededAt || now > row.supersededAt + OVERLAP_MS)) no('CREDENTIAL_SUPERSEDED', 'This credential was renewed; use the new one');
      if (row.context !== this.context(a, this.d.backend.registry.sessions.get(row.sessionId)!)) no('CREDENTIAL_CONTEXT_CHANGED', 'Policy, contract or permissions changed since this credential was issued; renew it');
    }
    if (!this.d.backend.tx(() => { if (!this.s.useProof(row.id, p.body.n, now)) return false; this.s.sawTime(row.orgId, now); return true; })) {
      this.d.incident(row.orgId, 'PROOF_REPLAYED', 'medium', a.id, row.sessionId, `A request of agent '${a.name}' was sent a second time, byte for byte. It was refused.`); no('PROOF_REPLAYED', 'This proof was already used');
    }
    return { row, a };
  }
  admit(raw: unknown, want: { op: string; h: string }, workspace: string): AgentCall { const c = new AgentCall(this.examine(raw, want, workspace).row); this.made.add(c); return c; }
  isCall(x: unknown): x is AgentCall { return x instanceof AgentCall && this.made.has(x); }
  /** Is this credential still in force? Asked again inside the transactions that authorize and that start an action. */
  inForce(id: string | undefined, sessionId: string): boolean {
    const r = id ? this.s.get(id) : undefined; if (!r || r.revokedAt !== undefined || r.sessionId !== sessionId) return false; const a = this.d.backend.registry.agents.get(r.agentId), s = this.d.backend.registry.sessions.get(sessionId);
    try { const now = this.time(r.orgId); return now < r.expiresAt && !!a && a.epoch === r.epoch && !!s && s.expiresAt > now; } catch { return false; }
  }
  /** Why a credential was ended by somebody, if it was. A newer enrollment or its own end is no reason to stop an action under way. */
  revokedFor(id: string | undefined): string | undefined { const r = id ? this.s.get(id) : undefined; return r?.revokedAt === undefined || r.revokedFor === 'replaced by a new enrollment' ? undefined : `the credential was ended (${r.revokedFor ?? 'revoked'})`; }
  familyOf(id: string | undefined): string | undefined { return id ? this.s.get(id)?.family : undefined; }
  oldKey(a: AgentRecord, op: string): void { this.d.audit(a.orgId, 'agent.credential.refused', { agentId: a.id, code: 'LEGACY_KEY_REFUSED', op }); }

  /* ---------------------------------------------------------------- revocation */
  end(where: { family?: string; sessionId?: string; agentId?: string; orgId?: string }, reason: string): number { const now = this.d.now(); if (!where.family) this.s.dropTickets(where, now); return this.s.revoke(where, reason, now); }
  list(orgId: string) { return this.s.live({ orgId }, this.d.now()).map((r) => ({ credentialId: r.id, agentId: r.agentId, sessionId: r.sessionId, openedBy: r.userId, workspace: r.workspace, tools: r.tools, renewals: r.gen - 1, issuedAt: r.issuedAt, expiresAt: r.expiresAt })); }
  find(orgId: string, id: string): AgentCredentialRecord { const r = this.s.get(id); if (!r || r.orgId !== orgId) throw new AifError('NOT_FOUND', 'credential'); return r; }
  resetClock(orgId: string): number { const n = this.end({ orgId }, 'clock reset'); this.s.setTime(orgId, this.d.now()); return n; }
}
export const OLD_KEY = 'A long-lived agent key is not accepted. Open a ticket for the session (POST /v1/sessions/<id>/ticket) and enroll with it; see docs/platform/CREDENTIALS.md';

export const MAX_LEGACY_MS = 30 * 86_400_000;
/** AIF_LEGACY_AGENT_KEYS_UNTIL=2026-01-31T00:00:00Z: a migration period, at most 30 days ahead. Said in every start line. */
export function legacyKeysFromEnv(env: NodeJS.ProcessEnv, now = Date.now()): { until: number } | undefined {
  const v = env.AIF_LEGACY_AGENT_KEYS_UNTIL; if (!v) return undefined; const until = Date.parse(v);
  if (!/^\d{4}-\d\d-\d\dT/.test(v) || !Number.isFinite(until)) throw new AifError('CONFIG', 'AIF_LEGACY_AGENT_KEYS_UNTIL must be a time such as 2026-01-31T00:00:00Z');
  if (until > now + MAX_LEGACY_MS) throw new AifError('CONFIG', 'AIF_LEGACY_AGENT_KEYS_UNTIL may be at most 30 days away'); return { until };
}
