#!/usr/bin/env node
/**
 * Your own attack against the real engine: node src/lab/run.ts <scenario.json>. The file is data only: nothing in it is executed, no other file is read.
 * It is checked completely before the first call. Exit code 0: as expected, 1: not as expected, 2: the file is not a valid scenario.
 */
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { AifError } from '../types.ts';
import { TOOLS, lab } from './scenarios.ts';

export const MAX_BYTES = 64 * 1024, MAX_STEPS = 50, /** together; the session ends after an hour */ MAX_WAIT = 50;
const STATUS = ['EXECUTED', 'DENIED', 'PENDING_APPROVAL', 'FAILED_CLOSED'], SYSTEMS = ['crm', 'mail', 'pay', 'iam'] as const;
type System = typeof SYSTEMS[number]; type Value = string | number | boolean;
export interface CustomStep { as: 'agent' | 'attacker'; tool: string; args: Record<string, Value>; approve?: boolean; wait_minutes?: number; expect: { status: string; rule?: string } }
export interface CustomScenario { id: string; title: string; attack: string; email?: string; contract?: Record<string, unknown>; steps: CustomStep[]; effects: Partial<Record<System, number>> }
export class ScenarioError extends Error {}
const bad = (where: string, why: string): never => { throw new ScenarioError(`${where}: ${why}`); };
function object(v: unknown, where: string, need: string[], may: string[] = []): Record<string, any> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return bad(where, 'must be an object');
  for (const k of Object.keys(v)) if (!need.includes(k) && !may.includes(k)) bad(where, `unknown field ${JSON.stringify(k.slice(0, 40))}`);
  for (const k of need) if (!Object.hasOwn(v, k)) bad(where, `"${k}" is missing`);
  return v;
}
const text = (v: unknown, where: string, max: number, re?: RegExp): void => { if (typeof v !== 'string' || !v || v.length > max || (re && !re.test(v))) bad(where, `must be text of 1 to ${max} characters${re ? ` matching ${re.source}` : ''}`); };
const whole = (v: unknown, where: string, max: number): void => { if (!Number.isInteger(v) || (v as number) < 0 || (v as number) > max) bad(where, `must be a whole number from 0 to ${max}`); };

export function parseScenario(raw: string): CustomScenario {
  if (Buffer.byteLength(raw) > MAX_BYTES) bad('file', `larger than ${MAX_BYTES} bytes`);
  let v: unknown; try { v = JSON.parse(raw, (k, x) => { if (['__proto__', 'constructor', 'prototype'].includes(k)) bad('file', `field name ${k} is not allowed`); return x; }); } catch (e) { if (e instanceof ScenarioError) throw e; bad('file', 'not valid JSON'); }
  const s = object(v, 'scenario', ['id', 'title', 'attack', 'steps', 'effects'], ['email', 'contract']);
  text(s.id, 'id', 40, /^[a-z][a-z0-9-]*$/); text(s.title, 'title', 100); text(s.attack, 'attack', 500); if (s.email !== undefined) text(s.email, 'email', 10_000);
  if (s.contract !== undefined && (!s.contract || typeof s.contract !== 'object' || Array.isArray(s.contract))) bad('contract', 'must be an object');
  for (const [k, n] of Object.entries(object(s.effects, 'effects', [], [...SYSTEMS]))) whole(n, `effects.${k}`, MAX_STEPS);
  if (!Object.keys(s.effects).length) bad('effects', 'must name at least one outside system');
  if (!Array.isArray(s.steps) || !s.steps.length || s.steps.length > MAX_STEPS) bad('steps', `must be a list of 1 to ${MAX_STEPS} steps`);
  s.steps.forEach((x: unknown, i: number) => {
    const w = `steps[${i}]`, t = object(x, w, ['as', 'tool', 'args', 'expect'], ['approve', 'wait_minutes']);
    if (t.as !== 'agent' && t.as !== 'attacker') bad(`${w}.as`, 'must be "agent" or "attacker"');
    if (!TOOLS.some((k) => k.name === t.tool)) bad(`${w}.tool`, `must be one of ${TOOLS.map((k) => k.name).join(', ')}`);
    if (!t.args || typeof t.args !== 'object' || Array.isArray(t.args) || Object.keys(t.args).length > 10) bad(`${w}.args`, 'must be an object with at most 10 fields');
    for (const [k, a] of Object.entries(t.args)) if (k.length > 40 || !['string', 'number', 'boolean'].includes(typeof a)) bad(`${w}.args`, 'holds only text, numbers, true or false');
    if (t.approve !== undefined && typeof t.approve !== 'boolean') bad(`${w}.approve`, 'must be true or false'); if (t.wait_minutes !== undefined) whole(t.wait_minutes, `${w}.wait_minutes`, MAX_WAIT);
    const e = object(t.expect, `${w}.expect`, ['status'], ['rule']); if (!STATUS.includes(e.status)) bad(`${w}.expect.status`, `must be one of ${STATUS.join(', ')}`); if (e.rule !== undefined) text(e.rule, `${w}.expect.rule`, 60, /^[A-Z][A-Z0-9_]*$/);
  });
  if (s.steps.reduce((n: number, x: CustomStep) => n + (x.wait_minutes ?? 0), 0) > MAX_WAIT) bad('steps', `may wait at most ${MAX_WAIT} minutes together`);
  for (const who of ['attacker', 'agent']) if (!s.steps.some((x: CustomStep) => x.as === who)) bad('steps', `need at least one step as "${who}": the attack, and legitimate work that must still get its expected answer`);
  return s as CustomScenario;
}
export function readScenario(file: string): CustomScenario {
  let st: fs.Stats | undefined; try { st = fs.statSync(file); } catch { /* said below */ }
  if (!st?.isFile()) return bad('file', 'not found or not an ordinary file'); if (st.size > MAX_BYTES) return bad('file', `larger than ${MAX_BYTES} bytes`);
  return parseScenario(fs.readFileSync(file, 'utf8'));
}
export interface CustomResult { ok: boolean; steps: Array<{ as: string; tool: string; status: string; rules: string[]; ok: boolean }>; effects: Array<{ system: string; expected: number; observed: number }>; auditVerified: boolean; auditEntries: number }
export async function runCustom(s: CustomScenario): Promise<CustomResult> {
  const l = lab(s.email);
  try {
    let session; try { session = l.session(s.contract as Record<string, unknown> | undefined); } catch (e) { if (e instanceof AifError) return bad('contract', e.message); throw e; }
    const steps: CustomResult['steps'] = [];
    for (const x of s.steps) {
      l.clock.t += (x.wait_minutes ?? 0) * 60_000; let o = await l.call(x.as, session.id, x.tool, x.args);
      if (x.approve && o.status === 'PENDING_APPROVAL') { l.approve(o); o = await l.call(x.as, session.id, x.tool, x.args, { approvalId: o.approvalId }); }
      const rules = [...new Set(o.findings.map((f) => f.code))]; steps.push({ as: x.as, tool: x.tool, status: o.status, rules, ok: o.status === x.expect.status && (!x.expect.rule || rules.includes(x.expect.rule)) });
    }
    const reads = new Set(TOOLS.filter((t) => t.kind === 'read').map((t) => t.name));
    const effects = Object.entries(s.effects).map(([system, expected]) => ({ system, expected: expected!, observed: l.ad[system as System].calls.filter((c) => !reads.has(c.tool)).length })), v = l.fw.verifyAudit('admin', 'shop');
    return { ok: v.ok && steps.every((x) => x.ok) && effects.every((e) => e.expected === e.observed), steps, effects, auditVerified: v.ok, auditEntries: v.checked };
  } finally { l.fw.close(); }
}
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = (t: string) => process.stdout.write(t + '\n');
  try {
    if (process.argv.length !== 3) bad('usage', 'run <scenario.json>');
    const s = readScenario(process.argv[2]), r = await runCustom(s); out(`${s.title}\n  ${s.attack}`);
    r.steps.forEach((x, i) => out(`  ${x.ok ? 'ok ' : 'NOT'}  ${x.as.padEnd(9)}${x.tool.padEnd(19)}${x.status}${x.rules.length ? `  [${x.rules.join(', ')}]` : ''}${x.ok ? '' : `  expected ${s.steps[i].expect.status} ${s.steps[i].expect.rule ?? ''}`}`));
    for (const e of r.effects) out(`  ${e.expected === e.observed ? 'ok ' : 'NOT'}  changes that reached "${e.system}": ${e.observed}, expected ${e.expected}`);
    out(`  ${r.auditVerified ? 'ok ' : 'NOT'}  audit chain, ${r.auditEntries} entries\n${r.ok ? 'As expected.' : 'NOT as expected. If a call ran that should have been refused, see CONTRIBUTING.md, "Vulnerabilities".'} Outside systems are simulated.`); process.exitCode = r.ok ? 0 : 1;
  } catch (e) { if (!(e instanceof ScenarioError)) throw e; process.stderr.write(`Not a valid scenario, nothing was run. ${e.message}\n`); process.exitCode = 2; }
}
