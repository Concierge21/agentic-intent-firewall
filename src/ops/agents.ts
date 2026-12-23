/**
 * Platform v1: the five internal agents. Each is a function of ONE capability: call(tool, args). None of them imports the
 * engine, a database, the file system or the network, so nothing here can act except by asking AIF (test/ops/boundary.test.ts
 * checks the imports). They are deterministic rule programs, not language models. A model may be added later as an ADVISOR
 * whose text goes into a proposal; it would hold the same grants and change no decision.
 */
import { detect } from './detect.ts';
import type { Detection, SecEvent } from './detect.ts';
import { rank } from './opportunities.ts';
import type { ChangeRequest, GateView } from './changes.ts';
import type { OpsRole } from './matrix.ts';

export interface Reply { status: string; result?: any; codes: string[]; approvalId?: string }
export interface OpsClient { call(tool: string, args?: Record<string, unknown>, approvalId?: string): Promise<Reply> }
export interface RunReport { role: OpsRole; ok: boolean; did: string[]; refusedOrHeld: Array<{ tool: string; status: string; codes: string[]; approvalId?: string }>; summary: Record<string, unknown> }

function track(c: OpsClient, role: OpsRole) {
  const r: RunReport = { role, ok: true, did: [], refusedOrHeld: [], summary: {} };
  const ask = async (tool: string, args: Record<string, unknown> = {}): Promise<any | undefined> => { const o = await c.call(tool, args); if (o.status === 'EXECUTED') { r.did.push(tool); return o.result; } r.refusedOrHeld.push({ tool, status: o.status, codes: o.codes, approvalId: o.approvalId }); if (o.status !== 'PENDING_APPROVAL') r.ok = false; return undefined; };
  return { r, ask };
}

/** 1. Maintenance: measure, compare with the last report, report regressions, test open changes. It proposes; it never applies. */
export async function maintenance(c: OpsClient, input: { propose?: ChangeRequest } = {}): Promise<RunReport> {
  const { r, ask } = track(c, 'maintenance'); const h = await ask('observe_health'); if (!h) return { ...r, ok: false };
  const statuses: Record<string, string> = Object.fromEntries(h.checks.map((k: any) => [k.id, k.status])); const bad: Record<string, number> = { OK: 0, UNCHECKED: 1, WARN: 2, FAIL: 3 };
  const regressions = Object.keys(statuses).filter((id) => h.previous[id] !== undefined && bad[statuses[id]] > bad[h.previous[id]]); const recovered = Object.keys(statuses).filter((id) => h.previous[id] !== undefined && bad[statuses[id]] < bad[h.previous[id]]);
  const vanished = Object.keys(h.previous).filter((id) => !(id in statuses));        // a check that silently disappears is itself a failure
  const fails = h.checks.filter((k: any) => k.status === 'FAIL'); const overall = fails.length || vanished.length || !h.journal.ok ? 'FAIL' : h.checks.some((k: any) => k.status !== 'OK') ? 'ATTENTION' : 'HEALTHY';
  await ask('record_health_report', { report: { overall, statuses, regressions, recovered, vanished, findings: h.checks.filter((k: any) => k.status !== 'OK').map((k: any) => ({ id: k.id, status: k.status, code: k.code })) } });
  if (overall === 'FAIL') await ask('notify_administrators', { code: 'HEALTH_CHECK_FAILED', severity: fails.some((f: any) => ['audit', 'controls', 'source'].includes(f.area)) ? 'critical' : 'high' });
  if (input.propose) await ask('propose_change', { change: input.propose });
  const ch = (await ask('observe_changes'))?.changes as GateView[] ?? []; const tested: unknown[] = [];
  for (const v of ch.filter((x) => x.state === 'IN_PROGRESS' && x.missing.includes('implementation evidence (isolated test)'))) tested.push(await ask('test_change', { change: v.id }));
  r.summary = { overall, checks: h.checks, regressions, recovered, vanished, tested }; return r;
}

/** 2. Backup: a point is worth nothing until it was restored. Failure is reported, never hidden by keeping the file. */
export async function backup(c: OpsClient): Promise<RunReport> {
  const { r, ask } = track(c, 'backup'); const p = await ask('create_recovery_point'); let verified: string | undefined; let test: any;
  if (p) { test = await ask('test_restore', { point: p.point }); if (test?.ok) verified = p.point; }
  const o = await ask('observe_recovery'); const overdue = !o || o.rpo.actualMs === null || o.rpo.actualMs > o.rpo.targetMs; const slow = !o || o.rto.lastRestoreMs === null || o.rto.lastRestoreMs > o.rto.targetMs;
  if (!verified || overdue || slow) { r.ok = false; await ask('notify_administrators', { code: 'RECOVERY_NOT_READY', severity: 'high' }); }
  r.summary = { ready: !!verified && !overdue && !slow, point: verified ?? null, test, rpo: o?.rpo, rto: o?.rto, limit: 'same host: this does not protect against loss of the host' }; return r;
}
/** Second step, after the verifier confirmed the point: attest readiness for changes that need it. */
export async function backupReadiness(c: OpsClient): Promise<RunReport> {
  const { r, ask } = track(c, 'backup'); const o = await ask('observe_recovery'); const point = o?.points.filter((x: any) => x.state === 'VERIFIED').at(-1)?.id;
  for (const v of ((await ask('observe_changes'))?.changes as GateView[] ?? []).filter((x) => x.missing.includes('recovery readiness') && x.state === 'IN_PROGRESS')) if (point) await ask('record_recovery_readiness', { change: v.id, hash: v.hash, point });
  r.summary = { point: point ?? null }; return r;
}

/** 3. Verifier: own evidence, own suite. It says FAIL whenever it finds a problem or could not check. */
export async function verifier(c: OpsClient): Promise<RunReport> {
  const { r, ask } = track(c, 'verifier'); const audit = await ask('verify_audit_independently'); const o = await ask('observe_recovery'); const points: any[] = []; const verdicts: any[] = []; const disagreements: string[] = [];
  if (audit && audit.ok !== audit.engineSays) disagreements.push('audit: the engine and the independent recomputation disagree');
  const last = o?.points.at(-1); if (last) { const k = await ask('verify_recovery_independently', { point: last.id }); points.push({ point: last.id, ...k }); if (last.state === 'VERIFIED' && !k?.ok) disagreements.push(`recovery: ${last.id} was reported restorable but fails the independent check`); }
  for (const v of ((await ask('observe_changes'))?.changes as GateView[] ?? []).filter((x) => x.state === 'IN_PROGRESS' && x.missing.includes('independent verification'))) {
    const e = await ask('challenge_change', { change: v.id }); const problems: string[] = e ? e.problems : ['could not obtain evidence']; const verdict = problems.length ? 'FAIL' : 'PASS';
    if (e) await ask('record_verdict', { change: v.id, hash: v.hash, verdict, reasons: problems.length ? problems : ['no problem found by the static checks, the own suite and the fix-removal check'] });
    if (verdict === 'FAIL' && v.done.includes('implementation evidence (isolated test)')) disagreements.push(`change ${v.id}: maintenance evidence is green, verdict is FAIL`);
    verdicts.push({ change: v.id, verdict, problems, checks: e?.checks });
  }
  r.summary = { audit, points, verdicts, disagreements, scope: 'same host, same author: internal verification, not an independent assessment' }; return r;
}

/** 4. Research: external text is untrusted, so AIF taints this session and holds the register for a human. */
export async function research(c: OpsClient): Promise<RunReport> {
  const { r, ask } = track(c, 'research'); const i = await ask('read_research_intake'); let ranked: any[] = []; const refused: string[] = [];
  for (const it of i?.items ?? []) { try { ranked.push(...rank([it])); } catch (e) { refused.push((e as Error).message); } }
  ranked = ranked.sort((a, b) => b.score - a.score); if (ranked.length) await ask('record_opportunities', { register: { items: ranked.map(({ score: _s, evidenceQuality: _e, recommendation: _r, ...x }) => x) } });
  r.summary = { ranked: ranked.map((x) => ({ id: x.id, title: x.title, score: x.score, evidence: x.evidenceQuality, recommendation: x.recommendation })), refused }; return r;
}

/** 5. Active defense: detect, contain (preapproved, reversible, on our own system), record evidence, confirm, watch. Never outward. */
export async function defense(c: OpsClient): Promise<RunReport> {
  const { r, ask } = track(c, 'defense'); const o = await ask('observe_events'); if (!o) return { ...r, ok: false };
  const ds = detect(o.events as SecEvent[], o.facts, o.lastHandledSeq); const through = (o.events.at(-1)?.seq ?? -1) as number; const incidents: any[] = [];
  const act = async (d: Detection): Promise<string> => {
    if (d.action === 'quarantine_session') { if (o.contained.sessions.includes(d.subject.sessionId)) return 'already contained'; return (await ask('quarantine_session', { session: d.subject.sessionId!, reason: d.rule })) ? 'session quarantined' : 'containment refused'; }
    if (d.action === 'suspend_target_agent') { if (o.contained.agents.includes(d.subject.agentId)) return 'already contained'; return (await ask('suspend_target_agent', { agent: d.subject.agentId!, reason: d.rule })) ? 'agent suspended' : 'containment refused'; }
    if (d.action === 'trip_org_breaker') return (await ask('trip_org_breaker', { reason: d.rule })) ? 'breaker tripped' : 'waiting for a human to approve the breaker';
    return 'administrators notified'; };
  for (const d of ds) { const response = await act(d); incidents.push({ ...d, response }); }
  if (ds.length) await ask('notify_administrators', { code: 'SECURITY_INCIDENT', severity: ds.some((d) => d.severity === 'critical') ? 'critical' : 'high' });
  const after = ds.length ? await ask('observe_events') : o;
  for (const d of incidents) { d.confirmed = d.action === 'suspend_target_agent' ? after?.contained.agents.includes(d.subject.agentId) : d.action === 'quarantine_session' ? after?.contained.sessions.includes(d.subject.sessionId) : null; await ask('record_incident', { incident: { rule: d.rule, severity: d.severity, confidence: d.confidence, owasp: d.owasp, subject: d.subject, count: d.count, evidence: d.evidence, response: d.response, confirmed: d.confirmed, throughSeq: through, recovery: d.action === 'suspend_target_agent' ? 'review the evidence; rotate the key; an administrator reinstates' : d.action === 'quarantine_session' ? 'review the source content; the owner opens a new session' : 'administrator review' } }); }
  for (const v of ((await ask('observe_changes'))?.changes as GateView[] ?? []).filter((x) => x.state === 'IN_PROGRESS' && x.missing.includes('security review'))) { const active = ds.length > 0; await ask('record_security_review', { change: v.id, hash: v.hash, result: active ? 'FAIL' : 'PASS', reasons: [active ? 'an incident is open: no security-boundary change during an incident' : 'no open incident. This agent did NOT read the change: the verifier tests it, and a person must read it'] }); }
  r.summary = { incidents, events: o.events.length, unauthenticatedFailures: o.facts.unauthenticatedFailures, chainOk: o.facts.chainOk }; return r;
}
export const AGENTS = { maintenance, backup, verifier, research, defense } as const;
