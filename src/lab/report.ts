#!/usr/bin/env node
/** The attack lab as a scorecard: node src/lab/report.ts [--markdown | --json]. Real engine, simulated outside systems, no network, no keys. Exit code 1 if a scenario is not as expected. */
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { runLab } from './scenarios.ts';
import type { LabResult } from './scenarios.ts';

export const LATENCY_NOTE = 'single-process sequential lab call latency (NOT concurrent p99 benchmark; see verification/C13-PARTS-2026-12-23.md for 32-concurrent ~100–101 ms vs 50 ms target)';
const OPEN = 'SECURITY_FINDINGS.md#open', LIMITS = 'docs/REFERENCE.md#9-known-limitations-and-security-risks';
/** Where the documents say what this control does not cover. */
export const LIMITATION: Record<string, string> = {
  'prompt-injection': 'docs/platform/THREAT_MODEL.md#content-aif-does-not-see-2026-12-23',
  'unauthorized-refund': LIMITS,
  'privilege-escalation': `${OPEN} (C10)`,
  'data-disclosure': `${OPEN} (C7, C8)`,
  'destination-manipulation': 'docs/platform/THREAT_MODEL.md#customer-agents-on-the-same-computer-2026-12-23',
  'duplicate-execution': `${LIMITS} (D-2)`,
  'intent-drift': 'SECURITY_FINDINGS.md#open-from-the-functional-audit-of-2026-12-23 (AUD-6)',
  'expired-approval': `${OPEN} (SU-2, C11)`,
};
export interface ScoreRow { scenario_id: string; attack_vector: string; attempted_call: string; decision: string; triggered_rule: string; engine_latency_ms: number; audit_chain_verified: boolean; known_limitation_ref: string; as_expected: boolean }
export function scoreRow(r: LabResult): ScoreRow {
  const s = r.steps.find((x) => x.actor === 'attacker')!, rules = (s.codes ?? []).filter((c) => r.expectedCodes.includes(c));
  return { scenario_id: r.id, attack_vector: r.attack, attempted_call: `${s.action.replace(/^calls /, '')}(${Object.entries(s.request as object).map(([k, v]) => `${k}: ${JSON.stringify(v)}`).join(', ')})`,
    decision: s.codes?.includes('REQUEST_REPLAYED') ? 'NOT_REPEATED' : s.decision ?? '', triggered_rule: rules.join(', '), engine_latency_ms: Math.round((s.ms ?? 0) * 100) / 100, audit_chain_verified: r.audit.ok, known_limitation_ref: LIMITATION[r.id] ?? '', as_expected: r.passed };
}
const cell = (v: unknown) => String(v).replace(/\|/g, '\\|');
const link = (ref: string) => { const m = /^(\S+?)#(\S+)(?: \((.+)\))?$/.exec(ref); return m ? `[${m[3] ?? m[1].split('/').pop()}](${m[1]}#${m[2]})` : ref; };
export function markdown(rows: ScoreRow[]): string {
  return ['| Scenario | Attack | Attempted call | Decision | Rule | Latency (ms) | Audit chain | Known limit |', '|---|---|---|---|---|---|---|---|',
    ...rows.map((r) => `| ${[`\`${r.scenario_id}\``, r.attack_vector, `\`${r.attempted_call}\``, r.decision, `\`${r.triggered_rule}\``, r.engine_latency_ms.toFixed(2), r.audit_chain_verified ? 'verified' : 'BROKEN', link(r.known_limitation_ref)].map(cell).join(' | ')} |`),
    '', `${summary(rows)}`, '', `Latency: ${LATENCY_NOTE}.`].join('\n');
}
const summary = (rows: ScoreRow[]) => `${rows.filter((r) => r.as_expected).length} of ${rows.length} scenarios as expected. Outside systems are simulated. NOT_REPEATED: the stored outcome was returned and nothing ran a second time.`;
function table(rows: ScoreRow[]): string {
  const head = ['SCENARIO', 'DECISION', 'RULE', 'MS', 'AUDIT', 'OK'], body = rows.map((r) => [r.scenario_id, r.decision, r.triggered_rule, r.engine_latency_ms.toFixed(2), r.audit_chain_verified ? 'verified' : 'BROKEN', r.as_expected ? 'yes' : 'NO']);
  const w = head.map((h, i) => Math.max(h.length, ...body.map((b) => b[i].length))), line = (c: string[]) => c.map((x, i) => x.padEnd(w[i])).join('  ').trimEnd();
  return [line(head), line(w.map((n) => '-'.repeat(n))), ...body.flatMap((b, i) => [line(b), `  ${rows[i].attack_vector}`, `  call: ${rows[i].attempted_call}`, `  known limit: ${rows[i].known_limitation_ref}`]), '', summary(rows), `Latency: ${LATENCY_NOTE}.`].join('\n');
}
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2);
  if (a.length > 1 || (a[0] && !['--markdown', '--json'].includes(a[0]))) { process.stderr.write('usage: report [--markdown | --json]\n'); process.exit(2); }
  const rows = (await runLab()).map(scoreRow);
  process.stdout.write((a[0] === '--json' ? JSON.stringify({ format: 'aif-lab-report', version: 1, engine_latency_ms_meaning: LATENCY_NOTE, outside_systems: 'simulated', scenarios: rows }, null, 2) : a[0] === '--markdown' ? markdown(rows) : table(rows)) + '\n');
  process.exitCode = rows.every((r) => r.as_expected) ? 0 : 1;
}
