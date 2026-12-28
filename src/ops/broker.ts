/**
 * Platform v1: the operations broker. The ONLY component that can act. An internal agent sends a signed request; the broker
 * checks the signature against that agent's registered public key and submits the call to a dedicated AIF instance (the
 * "control plane"), where the engine decides. Handlers below run only after the engine authorized and journaled the call, and
 * take the caller's role from the authenticated agent id, never from the arguments.
 */
import type { Keyring } from '../keyring.ts';
import fs from 'node:fs';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { Firewall, AdapterRejected, AifError, defaultRules } from '../index.ts';
import type { Outcome } from '../index.ts';
import { openSqliteBackend } from '../sqlite/index.ts';
import { OPS_ORG, OPS_ROLES, OPS_TOOLS, contractFor, grantsOf, opsToolSpecs } from './matrix.ts';
import type { OpsRole } from './matrix.ts';
import { OpsJournal, newIdentity, verifyEnvelope } from './journal.ts';
import type { Envelope } from './journal.ts';
import { changeHash, changeViews, classify, parsePatch, validateChange } from './changes.ts';
import type { ChangeRequest, GateView } from './changes.ts';
import { runChecks, configHash, sourceHashes } from './checks.ts';
import type { Target } from './checks.ts';
import { TARGETS, createPoint, openPoint, readPoint, testRestore } from './recovery.ts';
import { checkPoint, compareWithEarlier, recomputeChains } from './independent.ts';
import { impactedTests, networkIsolation, runTests, typecheck, withPatchedClone } from './isolate.ts';
import { VERIFIER_SUITE, challenge } from './challenge.ts';
import { rank } from './opportunities.ts';
import type { SecEvent } from './detect.ts';
import { releaseOpsNotice } from '../notification-boundary.ts';
import type { NotifyResult, OpsNotice } from '../notification-boundary.ts';
import { outside } from '../netguard.ts';
import { OpsNotices } from './notices.ts';
import type { IssuedCredential } from '../agent-proof.ts';

export interface Credentials { role: OpsRole; agentId: string; ticket: string; sessionId: string; privatePem: string }
export interface BrokerOptions { dir: string; key: string; targetKey: string; /** when the protected instance signs with a keyring */ targetKeyring?: Keyring; /** recovery points are encrypted with this key; without it they are readable copies */ backupKey?: Buffer; target: Target; breakerUser: string; now?: () => number; verifierSuite?: string[]; intakePath?: string; /** the owner's channel; what it answers (NotifyResult) is written into the journal, no answer means that nobody knows */ onNotify?: (n: OpsNotice) => void | NotifyResult | Promise<void | NotifyResult>; /** how long an answer may take */ notifyWaitMs?: number }
const CODE = /^[A-Z][A-Z0-9_]{2,60}$/;
const need = (ok: unknown, why: string) => { if (!ok) throw new AdapterRejected(why); };           // thrown before any effect
const HUMANS = { owner: 'ops-owner', approver: 'ops-approver', releaser: 'ops-releaser' };

export class OpsBroker {
  fw: Firewall; journal: OpsJournal; private o: BrokerOptions; private roles = new Map<string, OpsRole>(); private agents = new Map<OpsRole, string>(); private pub = new Map<OpsRole, string>(); private runs = new Map<string, Record<string, number>>(); private server?: net.Server; readonly notices: OpsNotices;
  constructor(o: BrokerOptions) {
    this.o = o; const now = o.now ?? Date.now;
    fs.mkdirSync(o.dir, { recursive: true, mode: 0o700 });
    this.journal = new OpsJournal(path.join(o.dir, 'journal.db'), o.key); this.notices = new OpsNotices((kind, body) => { this.journal.append(this.now(), 'broker', kind, body); }, o.notifyWaitMs);
    this.fw = new Firewall({ signingKey: o.key, now, backend: openSqliteBackend({ path: path.join(o.dir, 'control-plane.db'), key: o.key, anchorDir: path.join(o.dir, 'anchors') }), adapterTimeoutMs: 15 * 60_000, sessionTtlMs: 3_600_000 });
    this.fw.registerAdapter({ name: 'ops', mode: 'live', network: { processes: true }, validateResult: (r) => r !== null && typeof r === 'object', execute: (tool, args, ctx) => this.handle(tool, args as any, ctx) });
    this.bootstrap();
  }
  now(): number { return (this.o.now ?? Date.now)(); }
  private bootstrap(): void {
    const r = this.fw.registry; const idf = path.join(this.o.dir, 'identities.json');
    if (!r.orgs.get(OPS_ORG)) {
      r.createOrg(OPS_ORG, 'AIF internal operations'); r.addUser(OPS_ORG, HUMANS.owner, 'ORG_ADMIN'); r.addUser(OPS_ORG, HUMANS.approver, 'APPROVER'); r.addUser(OPS_ORG, HUMANS.releaser, 'APPROVER');
      for (const t of opsToolSpecs()) this.fw.registerTool(HUMANS.owner, OPS_ORG, t);
      this.fw.publishPolicy(HUMANS.owner, OPS_ORG, defaultRules(), 'ops baseline');
      const ids: Record<string, unknown> = {};
      for (const role of OPS_ROLES) { const { agentId } = this.fw.registerAgent(HUMANS.owner, OPS_ORG, { name: `aif-${role}`, grants: Object.fromEntries(grantsOf(role).map((t) => [t, {}])), environment: 'operations' }); ids[role] = { agentId, ...newIdentity() }; }
      fs.writeFileSync(idf, JSON.stringify(ids), { mode: 0o600, flag: 'wx' });
    } else for (const t of opsToolSpecs()) {
      // An older control plane holds older tool descriptions. The matrix in this program is the only source; no agent and no administrator can change it.
      const old = r.tool(OPS_ORG, t.name); if (!old || JSON.stringify([old.kind, old.notDestinations, old.argumentsStayInside]) !== JSON.stringify([t.kind, t.notDestinations, t.argumentsStayInside])) { r.registerTool(OPS_ORG, t); this.journal.append(this.now(), 'broker', 'tool.updated', { tool: t.name }); }
    }
    const ids = JSON.parse(fs.readFileSync(idf, 'utf8'));
    for (const role of OPS_ROLES) { this.roles.set(ids[role].agentId, role); this.agents.set(role, ids[role].agentId); this.pub.set(role, ids[role].publicPem); }
  }
  agentIdOf(role: OpsRole): string { return this.agents.get(role)!; }

  /** One bounded run: everything of the previous one dies, a new session, a one-time ticket, and a contract the agent cannot choose. */
  startRun(role: OpsRole): Credentials {
    const agentId = this.agents.get(role)!; this.fw.rotateAgentKey(HUMANS.owner, OPS_ORG, agentId);
    const s = this.fw.openSession({ orgId: OPS_ORG, agentId, userId: HUMANS.owner, instruction: `internal ${role} run`, scopeTools: grantsOf(role), intentContract: contractFor(role, this.now() + 3_600_000) });
    this.runs.set(s.id, {}); this.journal.append(this.now(), 'broker', 'run.started', { role, sessionId: s.id });
    return { role, agentId, ticket: this.fw.issueAgentTicket(HUMANS.owner, OPS_ORG, s.id).ticket, sessionId: s.id, privatePem: JSON.parse(fs.readFileSync(path.join(this.o.dir, 'identities.json'), 'utf8'))[role].privatePem };
  }
  /** The run's credentials stop working now, not at their expiry, and its sessions end: what one run has read does not follow the agent into the next. */
  endRun(role: OpsRole): void {
    const id = this.agents.get(role)!; this.fw.rotateAgentKey(HUMANS.owner, OPS_ORG, id);
    for (const s of this.runs.keys()) if (this.fw.registry.sessions.get(s)?.agentId === id) { this.fw.endSession(HUMANS.owner, OPS_ORG, s); this.runs.delete(s); }
  }

  private pendingSig = new Map<string, { sig: string; session: string }>();
  /** The two steps that need no signed request: the engine itself checks the ticket or the proof. Only the five internal agents exist here. */
  credential(m: { credential: 'enroll' | 'renew'; from: string; p: { publicKey: string; possession: string } }): IssuedCredential {
    const p = { publicKey: String(m.p?.publicKey), possession: String(m.p?.possession) }; return m.credential === 'enroll' ? this.fw.enrollAgent(m.from, p, 'operations') : this.fw.renewAgent(m.from, p, 'operations');
  }
  /** `apiKey`: the proof for exactly this call */
  async call(m: { apiKey: string; sessionId: string; env: Envelope; sig: string; approvalId?: string }): Promise<Outcome> {
    const refuse = (code: string): Outcome => { this.journal.append(this.now(), 'broker', 'request.refused', { code, tool: String(m?.env?.tool ?? '').slice(0, 60) }); return { decision: 'BLOCK', status: 'DENIED', correlationId: 'ops', risk: 'HIGH', explanation: code, reasons: [code], findings: [{ code, severity: 'high', detail: code }] }; };
    const id = this.fw.agentIdentity(m?.apiKey); const role = id ? this.roles.get(id.agentId) : undefined;
    if (!role) return refuse('OPS_UNAUTHENTICATED');
    if (!m.env || typeof m.env.requestId !== 'string' || !verifyEnvelope(m.env, m.sig, this.pub.get(role)!)) return refuse('OPS_SIGNATURE_INVALID');
    if (this.pendingSig.has(m.env.requestId)) return refuse('OPS_REQUEST_IN_FLIGHT');
    this.pendingSig.set(m.env.requestId, { sig: m.sig, session: m.sessionId });
    try {
      const o = await this.fw.submit({ apiKey: m.apiKey, sessionId: m.sessionId, tool: m.env.tool, args: m.env.args, requestId: m.env.requestId, approvalId: m.approvalId }, 'operations');
      if (o.status !== 'EXECUTED') this.journal.append(this.now(), `agent:${role}`, 'request.not_executed', { tool: String(m.env.tool).slice(0, 60), status: o.status, codes: o.findings.map((f) => f.code), approvalId: o.approvalId }, m.sig);
      return o;
    } finally { this.pendingSig.delete(m.env.requestId); }
  }

  /* ---------------------------------------------------------------- handlers (authorized calls only) */
  private view(id: unknown, hash?: unknown): { v: GateView; c: ChangeRequest; author: string } {
    const es = this.journal.list(); const v = changeViews(es).find((x) => x.id === id); need(v, 'NO_SUCH_CHANGE'); need(hash === undefined || hash === v!.hash, 'STALE_CHANGE_VERSION');
    const e = es.filter((x) => x.kind === 'change.proposed' && x.body.change.id === id).at(-1)!; return { v: v!, c: e.body.change, author: e.actor };
  }
  private approvedBaseline(): { config?: string; source?: Record<string, string> } { return this.journal.list('baseline.approved').at(-1)?.body ?? {}; }
  private points() { return this.journal.list('recovery.point').map((e) => { const t = this.journal.list('recovery.tested').filter((x) => x.body.point === e.body.id).at(-1); return { id: e.body.id as string, at: e.body.at as number, bytes: e.body.bytes as number, uncertainExecutions: e.body.uncertainExecutions as number, trustBoundary: 'same-host', state: !t ? 'UNVERIFIED' : t.body.ok ? 'VERIFIED' : 'FAILED', restoreMs: (t?.body.durationMs ?? null) as number | null }; }); }
  private events(): SecEvent[] {
    const T = this.o.target; const codes = (e: any): string[] => [...((e.data.findings as any[]) ?? []).map((f) => f?.code), e.data.code].filter((c) => typeof c === 'string' && CODE.test(c));
    const extra = (e: any): string[] => (e.type === 'provenance.ingest' && Array.isArray(e.data.injectionSignals) && e.data.injectionSignals.length && e.data.trust === 'UNTRUSTED_EXTERNAL' && e.data.injectionScore >= 0 && this.o.target.fw.registry.sessions.get(e.data.sessionId)?.injectionSuspected ? ['PROMPT_INJECTION_CONTENT'] : []);
    return T.fw.queryAudit(T.reader, T.orgId).filter((e) => ['decision', 'exec.rejected', 'incident.raised', 'provenance.ingest', 'admin.denied', 'admin.killswitch', 'fail_closed'].includes(e.type))
      .map((e) => ({ seq: e.seq, ts: e.ts, type: e.type, agentId: e.data.agentId as string | undefined, sessionId: ((e.data.provenance as any)?.sessionId ?? e.data.sessionId) as string | undefined, decision: e.data.decision as string | undefined, codes: [...codes(e), ...extra(e)] }));
  }

  private async handle(tool: string, a: any, ctx: { agentId: string; requestId?: string }): Promise<unknown> {
    const role = this.roles.get(ctx.agentId)!; const T = this.o.target; const now = this.now(); const actor = `agent:${role}`; const pend = this.pendingSig.get(ctx.requestId ?? ''); const sig = pend?.sig ?? null; need(pend, 'NO_SIGNED_REQUEST');
    need(OPS_TOOLS[tool]?.grantedTo.includes(role), 'NOT_GRANTED');                     // second, independent check of the matrix (the engine already checked the grant)
    const cap = OPS_TOOLS[tool].perRun; const used = this.runs.get(pend!.session); need(used, 'RUN_ENDED');   // per-tool limit for this run (the contract alone only has one limit for all tools)
    if (cap !== undefined) { need((used![tool] ?? 0) < cap, 'PER_RUN_LIMIT'); used![tool] = (used![tool] ?? 0) + 1; }
    const log = (kind: string, body: unknown) => this.journal.append(now, actor, kind, body, sig);
    switch (tool) {
      case 'observe_health': { const checks = await runChecks(T, this.approvedBaseline(), now); return { checks, previous: this.journal.list('health.report').at(-1)?.body.statuses ?? {}, journal: this.journal.verify() }; }
      case 'observe_events': {
        const events = this.events(); const db = T.backend.db; const last = this.journal.list('incident.recorded').at(-1)?.body.throughSeq ?? -1;
        return { events: events.slice(-2000), lastHandledSeq: last, facts: { chainOk: T.fw.verifyAudit(T.reader, T.orgId).ok, unauthenticatedFailures: Number(db.get<any>("SELECT COUNT(*) AS n FROM audit WHERE org_id='_unauthenticated' AND ts>=?", now - 600_000)?.n ?? 0) },
          contained: { agents: T.fw.registry.listAgents(T.orgId).filter((x) => x.status !== 'active').map((x) => x.id), sessions: db.all<any>('SELECT id FROM sessions WHERE org_id=? AND injection_suspected=1', T.orgId).map((x) => x.id), breaker: T.fw.registry.orgs.get(T.orgId)?.suspended === true } }; }
      case 'observe_recovery': { const p = this.points(); const good = p.filter((x) => x.state === 'VERIFIED').at(-1); return { points: p.slice(-20), rpo: { targetMs: TARGETS.rpoMs, actualMs: good ? now - good.at : null }, rto: { targetMs: TARGETS.rtoMs, lastRestoreMs: good?.restoreMs ?? null } }; }
      case 'observe_changes': return { changes: changeViews(this.journal.list()).map(({ title: _t, why, ...v }) => ({ ...v, why: why.length })) };   // a title and file names are written by the author of the change: people read them, agents do not
      case 'read_research_intake': return { items: JSON.parse(fs.readFileSync(this.o.intakePath ?? path.join(T.repo, 'research/intake.json'), 'utf8')).items };
      case 'verify_audit_independently': {
        const mine = recomputeChains(T.dbPath); const earlier = this.journal.list('verifier.heads').at(-1)?.body.heads ?? []; const problems = [...mine.filter((c) => !c.ok).map((c) => `${c.org}: ${c.problem}`), ...compareWithEarlier(mine, earlier, T.dbPath)];
        log('verifier.audit', { ok: !problems.length, problems }); if (!problems.length) log('verifier.heads', { heads: mine.map((c) => ({ org: c.org, entries: c.entries, head: c.head })) });
        return { ok: !problems.length, problems, entries: mine.reduce((n, c) => n + c.entries, 0), comparedWithEarlier: earlier.length, engineSays: T.fw.verifyAudit(T.reader, T.orgId).ok }; }
      case 'verify_recovery_independently': { const r = checkPoint(path.join(this.o.dir, 'recovery'), a.point, T.dbPath, (from, to) => openPoint(from, to, this.o.backupKey)); log('verifier.recovery', { point: a.point, ...r }); return r; }
      case 'challenge_change': { const { v, c } = this.view(a.change); const r = await challenge(T.repo, c, v.cls, this.o.verifierSuite ?? VERIFIER_SUITE); log('change.challenged', { change: v.id, hash: v.hash, ...r }); return { change: v.id, hash: v.hash, ...r, problems: r.problems.map((p) => p.replace(/^(own security suite fails|could not reproduce): .*$/s, '$1 (details in the journal)')) }; }   // test names come from the change itself
      case 'record_verdict': {
        const { v, author } = this.view(a.change, a.hash); need(author !== actor, 'SELF_VERIFICATION'); need(['PASS', 'FAIL'].includes(a.verdict), 'VERDICT');
        const ch = this.journal.list('change.challenged').filter((e) => e.body.change === v.id && e.body.hash === v.hash).at(-1); need(ch, 'NO_CHALLENGE_FOR_THIS_VERSION');
        need(!(a.verdict === 'PASS' && ch!.body.problems.length), 'PASS_CONTRADICTS_OWN_EVIDENCE');
        log('change.verdict', { change: v.id, hash: v.hash, verdict: a.verdict, reasons: a.reasons, evidenceSeq: ch!.seq }); return { recorded: true }; }
      case 'record_health_report': { need(a.report?.statuses && typeof a.report.statuses === 'object', 'REPORT'); log('health.report', a.report); return { recorded: true }; }
      case 'propose_change': {
        let c: ChangeRequest; try { c = validateChange(a.change); } catch (e) { throw new AdapterRejected((e as AifError).code === 'PROTECTED_PATH' ? 'PROTECTED_PATH' : (e as Error).message); }
        const prev = this.journal.list('change.proposed').filter((e) => e.body.change.id === c.id).at(-1); need(!prev || (prev.actor === actor && c.version === prev.body.change.version + 1), 'VERSION_OR_OWNER'); need(prev || c.version === 1, 'VERSION_OR_OWNER');
        const { cls, why } = classify(parsePatch(c.patch), c.declaredClass); const hash = changeHash(c); log('change.proposed', { change: c, hash, cls, why }); return { change: c.id, version: c.version, hash, cls, why }; }
      case 'test_change': {
        const { v, c } = this.view(a.change); const files = parsePatch(c.patch); let r: Record<string, unknown>;
        try { r = await withPatchedClone(T.repo, c.baseCommit, c.patch, async (d) => { const tests = impactedTests(d, files.filter((f) => !f.isDelete).map((f) => f.path)); const tc = await typecheck(d); const t = await runTests(d, tests, 12 * 60_000); return { ok: tc && t.ok, typecheck: tc, impacted: tests.length, tests: t.tests, fail: t.fail, failing: t.failing, networkIsolated: networkIsolation() }; }); }
        catch (e) { r = { ok: false, error: (e as Error).message.slice(0, 80) }; }
        log('change.tested', { change: v.id, hash: v.hash, ...r }); return { change: v.id, hash: v.hash, ...r, ...(r.failing ? { failing: (r.failing as string[]).length } : {}), ...(r.error ? { error: 'COULD_NOT_TEST' } : {}) }; }
      case 'create_recovery_point': { const m = await createPoint(T.backend, this.o.targetKey, path.join(this.o.dir, 'recovery'), now, this.o.targetKeyring, this.o.backupKey); log('recovery.point', m); return { point: m.id, bytes: m.bytes, state: 'UNVERIFIED' }; }
      case 'test_restore': { need(this.points().some((p) => p.id === a.point), 'NO_SUCH_POINT'); const r = await testRestore(path.join(this.o.dir, 'recovery'), a.point, this.o.targetKey, now, this.o.targetKeyring, this.o.backupKey); log('recovery.tested', r); return r; }
      case 'record_recovery_readiness': {
        const { v } = this.view(a.change, a.hash); const p = this.points().find((x) => x.id === a.point); need(p?.state === 'VERIFIED', 'POINT_NOT_VERIFIED'); need(now - p!.at <= TARGETS.rpoMs, 'POINT_TOO_OLD');
        need(this.journal.list('verifier.recovery').some((e) => e.body.point === a.point && e.body.ok), 'POINT_NOT_CONFIRMED_BY_VERIFIER'); readPoint(path.join(this.o.dir, 'recovery'), a.point);
        log('change.recovery_ready', { change: v.id, hash: v.hash, point: a.point }); return { recorded: true }; }
      case 'record_opportunities': { let r; try { r = rank(a.register?.items); } catch (e) { throw new AdapterRejected((e as Error).message); } log('research.register', { items: r }); return { recorded: r.length }; }
      case 'quarantine_session': { need(CODE.test(a.reason), 'REASON_CODE'); T.fw.quarantineSession(T.reader, T.orgId, a.session, a.reason); log('defense.quarantined', { session: a.session, reason: a.reason, reversal: 'open a new session' }); return { done: true }; }
      case 'suspend_target_agent': { need(CODE.test(a.reason), 'REASON_CODE'); T.fw.suspendAgent(T.reader, T.orgId, a.agent, a.reason); log('defense.suspended', { agent: a.agent, reason: a.reason, reversal: 'an administrator reinstates the agent' }); return { done: true }; }
      case 'trip_org_breaker': { need(CODE.test(a.reason), 'REASON_CODE'); T.fw.setKillSwitch(this.o.breakerUser, T.orgId, true); log('defense.breaker', { reason: a.reason, reversal: 'an administrator lifts the kill switch' }); return { done: true }; }
      case 'record_incident': {
        const i = a.incident ?? {}; need(CODE.test(i.rule ?? '') && Number.isInteger(i.throughSeq) && Array.isArray(i.evidence), 'INCIDENT');
        const all = new Map(T.fw.queryAudit(T.reader, T.orgId).map((e) => [e.seq, e.hash])); need(i.evidence.every((s: number) => all.has(s)), 'EVIDENCE_NOT_FOUND');       // hashes are read here, not taken from the agent
        const e = log('incident.recorded', { ...i, evidence: i.evidence.map((s: number) => ({ seq: s, hash: all.get(s) })) }); return { incident: e.seq }; }
      case 'record_security_review': { const { v, author } = this.view(a.change, a.hash); need(author !== actor, 'SELF_REVIEW'); need(['PASS', 'FAIL'].includes(a.result), 'RESULT'); log('change.security_review', { change: v.id, hash: v.hash, result: a.result, reasons: a.reasons }); return { recorded: true }; }
      case 'notify_administrators': { need(CODE.test(a.code) && ['medium', 'high', 'critical'].includes(a.severity), 'NOTICE'); const id = 'ops_' + randomBytes(8).toString('hex'); log('notice.queued', { notice: id, code: a.code, severity: a.severity }); if (this.o.onNotify) { let n: OpsNotice | undefined; try { n = releaseOpsNotice(role, a.code, a.severity); } catch { log('notice.refused', { notice: id, why: 'not one of the codes that may leave AIF; it stays in this journal' }); } if (n) this.notices.hand(id, () => outside(() => this.o.onNotify!(n))); } return { queued: true, delivered: 'only if an onNotify channel is configured' }; }
    }
    throw new AdapterRejected('NO_HANDLER');
  }

  /* ---------------------------------------------------------------- humans only (no tool reaches these) */
  private human(user: string, perm: 'approval:decide' | 'org:manage'): void { this.fw.authorizeAdmin(user, OPS_ORG, perm); }
  approveBaseline(user: string): void { this.human(user, 'org:manage'); this.journal.append(this.now(), `human:${user}`, 'baseline.approved', { config: configHash(this.o.target), source: sourceHashes(this.o.target.repo) }); }
  approveChange(user: string, id: string, hash: string): void {
    this.human(user, 'approval:decide'); const { v } = this.view(id, hash); const others = v.missing.filter((m) => m !== 'human approval');
    if (v.held.length || others.length) throw new AifError('GATES_OPEN', [...v.held, ...others].join('; '));
    this.journal.append(this.now(), `human:${user}`, 'change.approved', { change: id, hash });
  }
  /** Records the release decision. It does not merge, deploy or run anything: applying a released change is a human's git operation. */
  releaseChange(user: string, id: string, hash: string): void {
    this.human(user, 'approval:decide'); const { v } = this.view(id, hash); if (v.state !== 'READY') throw new AifError('GATES_OPEN', [...v.held, ...v.missing].join('; ') || v.state);
    const appr = this.journal.list('change.approved').filter((e) => e.body.change === id && e.body.hash === hash).at(-1); if (appr?.actor === `human:${user}`) throw new AifError('SEPARATION_OF_DUTIES', 'the approver cannot also authorize the release');
    this.journal.append(this.now(), `human:${user}`, 'change.released', { change: id, hash, cls: v.cls });
  }
  emergencyStop(user: string, role?: OpsRole): void { this.human(user, 'org:manage'); if (role) this.fw.suspendAgent(user, OPS_ORG, this.agents.get(role)!, 'emergency stop'); else this.fw.setKillSwitch(user, OPS_ORG, true); this.journal.append(this.now(), `human:${user}`, 'emergency.stop', { scope: role ?? 'all internal agents' }); }
  changes(): GateView[] { return changeViews(this.journal.list()); }
  static humans = HUMANS;

  /** Newline-delimited JSON over a Unix socket, for agents in their own processes. */
  listen(sock: string): Promise<void> {
    this.server = net.createServer((c) => { let buf = ''; c.setEncoding('utf8'); c.on('error', () => c.destroy());
      c.on('data', (d) => { buf += d; if (buf.length > 256 * 1024) return void c.destroy(); let i; while ((i = buf.indexOf('\n')) >= 0) { const line = buf.slice(0, i); buf = buf.slice(i + 1); let m: any; try { m = JSON.parse(line); } catch { return void c.destroy(); } if (m?.credential) { let r: unknown; try { r = { c: this.credential(m) }; } catch (e) { r = { e: e instanceof AifError ? { code: e.code, message: e.message } : { code: 'INTERNAL', message: 'internal error' } }; } c.write(JSON.stringify({ n: m.n, o: r }) + '\n'); continue; } void this.call(m).then((o) => c.write(JSON.stringify({ n: m.n, o }) + '\n'), () => c.write(JSON.stringify({ n: m?.n, o: { status: 'DENIED', findings: [{ code: 'OPS_ERROR' }], reasons: [] } }) + '\n')); } }); });
    return new Promise((r) => this.server!.listen(sock, () => { fs.chmodSync(sock, 0o600); r(); }));
  }
  close(): void { this.server?.close(); this.notices.close(); this.fw.close(); this.journal.close(); }
}
