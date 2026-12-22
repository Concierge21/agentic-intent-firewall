/**
 * Platform v1: the controlled improvement pipeline. State is DERIVED from the append-only journal (there is no mutable
 * "status" column to edit), and every gate is bound to the hash of one exact change version: change one byte of the patch and
 * every earlier test, verdict, review and approval stops counting.
 */
import { hashOf } from '../crypto.ts';
import { AifError } from '../types.ts';
import type { JournalEntry } from './journal.ts';

export type RiskClass = 'LOW' | 'MEDIUM' | 'HIGH';
const R: Record<RiskClass, number> = { LOW: 0, MEDIUM: 1, HIGH: 2 };
export const REQUIRED_FIELDS = ['title', 'problem', 'value', 'outcome', 'risk', 'architectureImpact', 'dataImpact', 'permissionImpact', 'dependencyImpact', 'implementationPlan', 'testPlan', 'rollbackPlan', 'verificationRequirements'] as const;
export interface ChangeRequest extends Record<(typeof REQUIRED_FIELDS)[number], string> { id: string; version: number; evidence: string[]; declaredClass: RiskClass; baseCommit: string; patch: string }

/** Never changeable through this pipeline, whoever asks: acceptance criteria, historical evidence, and the agents' own permissions. */
const PROTECTED: RegExp[] = [/^completion\//, /^ACCEPTANCE_CRITERIA\.md$/, /^CLAUDE\.md$/, /^BATCH\d/, /^HANDOFF/, /^test\/fixtures\//, /^src\/ops\/matrix\.ts$/, /^src\/ops\/changes\.ts$/, /^docs\/platform\/criteria-lock\.json$/];
const HIGH: RegExp[] = [/^src\/(gateway|crypto|keys|keyring|eij|executions|approvals|audit|registry|policy|intent|containment|dlp|injection|normalize|egress|backend|ports|types)\.ts$/, /^src\/(sqlite|auth|witness|ops|provider|http|mcp|owner|host)\//, /^sandbox\//];
const LOW_NEW: RegExp[] = [/^docs\//, /^test\/.+\.test\.ts$/, /^research\//];

export interface PatchFile { path: string; isNew: boolean; isDelete: boolean; added: string[]; removed: string[] }
/** Minimal strict unified-diff reader (git format). Anything it does not understand is refused: an unreadable patch is not low risk. */
export function parsePatch(patch: string): PatchFile[] {
  if (/^(rename |copy |GIT binary patch|Binary files|old mode|new mode)/m.test(patch)) throw new AifError('INVALID', 'renames, copies, mode changes and binary patches are not accepted; use plain edits');
  const files: PatchFile[] = [];
  for (const block of patch.split(/^(?=diff --git )/m)) {
    if (!block.trim()) continue;
    const m = /^diff --git a\/(\S+) b\/(\S+)\n/.exec(block);
    if (!m || m[1] !== m[2]) throw new AifError('INVALID', 'patch: unreadable file header');
    const p = m[1]; if (p.split('/').some((x) => x === '..' || x === '.git' || x === '') || p.startsWith('/')) throw new AifError('INVALID', 'patch: path escapes the repository');
    const names = [...block.matchAll(/^(?:---|\+\+\+) (\S+)$/gm)].map((x) => x[1]).slice(0, 2);
    if (names.some((n) => n !== '/dev/null' && n !== `a/${p}` && n !== `b/${p}`)) throw new AifError('INVALID', 'patch: header names disagree');
    const body = block.slice(block.search(/^@@ /m) < 0 ? block.length : block.search(/^@@ /m)).split('\n');
    files.push({ path: p, isNew: /^new file mode/m.test(block), isDelete: /^deleted file mode/m.test(block), added: body.filter((l) => l.startsWith('+')).map((l) => l.slice(1)), removed: body.filter((l) => l.startsWith('-')).map((l) => l.slice(1)) });
  }
  if (!files.length) throw new AifError('INVALID', 'patch: no files');
  return files;
}
/** The class follows from WHAT is touched. An author can declare a higher class, never a lower one. */
export function classify(files: PatchFile[], declared: RiskClass): { cls: RiskClass; why: string[] } {
  let cls: RiskClass = declared; const why = [`declared ${declared}`];
  const up = (c: RiskClass, w: string) => { if (R[c] > R[cls]) cls = c; why.push(w); };
  for (const f of files) {
    if (HIGH.some((r) => r.test(f.path))) up('HIGH', `${f.path}: security boundary`);
    else if (f.isDelete) up('MEDIUM', `${f.path}: deletion`);
    else if (/^test\//.test(f.path) && !f.isNew) up('MEDIUM', `${f.path}: edits an existing test`);
    else if (!LOW_NEW.some((r) => r.test(f.path))) up('MEDIUM', `${f.path}: product code or configuration`);
  }
  return { cls, why };
}
export function validateChange(raw: any): ChangeRequest {
  if (!raw || typeof raw !== 'object') throw new AifError('INVALID', 'change must be an object');
  const extra = Object.keys(raw).filter((k) => !['id', 'version', 'evidence', 'declaredClass', 'baseCommit', 'patch', ...REQUIRED_FIELDS].includes(k));
  if (extra.length) throw new AifError('INVALID', `unknown field '${extra[0]}'`);
  for (const f of REQUIRED_FIELDS) if (typeof raw[f] !== 'string' || raw[f].trim().length < 3 || raw[f].length > 4000) throw new AifError('INVALID', `change record incomplete: '${f}'`);
  if (!Array.isArray(raw.evidence) || !raw.evidence.length || raw.evidence.some((e: unknown) => typeof e !== 'string' || !e)) throw new AifError('INVALID', 'change record incomplete: supporting evidence is required');
  if (!/^chg-[a-z0-9-]{3,60}$/.test(raw.id)) throw new AifError('INVALID', 'change id');
  if (!Number.isSafeInteger(raw.version) || raw.version < 1) throw new AifError('INVALID', 'version');
  if (!(raw.declaredClass in R)) throw new AifError('INVALID', 'declaredClass');
  if (!/^[0-9a-f]{40}$/.test(raw.baseCommit)) throw new AifError('INVALID', 'baseCommit must be a full commit id');
  if (typeof raw.patch !== 'string' || raw.patch.length > 48_000) throw new AifError('INVALID', 'patch (at most 48 KB)');
  for (const f of parsePatch(raw.patch)) if (PROTECTED.some((r) => r.test(f.path))) throw new AifError('PROTECTED_PATH', `${f.path} cannot be changed through the agent pipeline`);
  return raw as ChangeRequest;
}

export interface GateView { id: string; version: number; hash: string; title: string; author: string; cls: RiskClass; why: string[]; state: 'IN_PROGRESS' | 'HELD' | 'READY' | 'RELEASED'; done: string[]; missing: string[]; held: string[] }
/** Pure function of the journal. Gates count only for the latest version's exact hash. */
export function changeViews(entries: JournalEntry[]): GateView[] {
  const latest = new Map<string, JournalEntry>();
  for (const e of entries) if (e.kind === 'change.proposed') latest.set(e.body.change.id, e);
  return [...latest.values()].map((p) => {
    const c = p.body.change as ChangeRequest, hash = p.body.hash as string, cls = p.body.cls as RiskClass;
    const on = (kind: string) => entries.filter((e) => e.kind === kind && e.seq > p.seq && e.body.change === c.id && e.body.hash === hash);
    const lastBy = (kind: string) => on(kind).at(-1);
    const done: string[] = [], missing: string[] = [], held: string[] = [];
    const gate = (name: string, ok: boolean) => (ok ? done : missing).push(name);
    const t = lastBy('change.tested'); gate('implementation evidence (isolated test)', t?.body.ok === true); if (t && !t.body.ok) held.push('isolated tests failed');
    const v = lastBy('change.verdict'); gate('independent verification', v?.body.verdict === 'PASS' && v.actor !== p.actor);
    if (on('change.verdict').some((x) => x.body.verdict === 'FAIL')) held.push('the verifier disagrees; a new version is required');     // a FAIL is never overwritten by a later PASS on the same bytes
    if (cls !== 'LOW') gate('recovery readiness', !!lastBy('change.recovery_ready'));
    if (cls === 'HIGH') { const s = lastBy('change.security_review'); gate('security review', s?.body.result === 'PASS'); if (on('change.security_review').some((x) => x.body.result === 'FAIL')) held.push('the security review failed'); }
    const a = lastBy('change.approved'); if (cls !== 'LOW') gate('human approval', !!a);
    const rel = lastBy('change.released');
    return { id: c.id, version: c.version, hash, title: c.title, author: p.actor, cls, why: p.body.why, held, done, missing, state: rel ? 'RELEASED' : held.length ? 'HELD' : missing.length ? 'IN_PROGRESS' : 'READY' };
  });
}
export const changeHash = (c: ChangeRequest): string => hashOf(c);
