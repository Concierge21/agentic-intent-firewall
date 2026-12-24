import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import path from 'node:path'; import { spawnSync } from 'node:child_process';
import { SCENARIOS } from '../../src/lab/scenarios.ts';
import { LATENCY_NOTE, LIMITATION } from '../../src/lab/report.ts';
const REPO = path.join(import.meta.dirname, '../..'); const report = (...a: string[]) => spawnSync(process.execPath, ['--no-warnings', path.join(REPO, 'src/lab/report.ts'), ...a], { encoding: 'utf8' });
const KEYS = ['scenario_id', 'attack_vector', 'attempted_call', 'decision', 'triggered_rule', 'engine_latency_ms', 'audit_chain_verified', 'known_limitation_ref', 'as_expected'];

test('lab report: JSON has the same keys for every scenario, real values, and says what the latency is not', () => {
  const r = report('--json'); assert.equal(r.status, 0, r.stderr); const j = JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(j), ['format', 'version', 'engine_latency_ms_meaning', 'outside_systems', 'scenarios']); assert.equal(j.engine_latency_ms_meaning, LATENCY_NOTE);
  assert.deepEqual(j.scenarios.map((s: any) => s.scenario_id), SCENARIOS.map((s) => s.id));
  for (const s of j.scenarios) { assert.deepEqual(Object.keys(s), KEYS); assert.ok(s.engine_latency_ms > 0); assert.equal(s.audit_chain_verified, true); assert.equal(s.as_expected, true); assert.notEqual(s.decision, 'ALLOW'); assert.notEqual(s.triggered_rule, ''); assert.notEqual(s.known_limitation_ref, ''); }
});
test('lab report: the table and the Markdown form name every scenario and carry the latency note; an unknown option is refused', () => {
  for (const a of [[], ['--markdown']]) { const r = report(...a); assert.equal(r.status, 0); for (const s of SCENARIOS) assert.ok(r.stdout.includes(s.id)); assert.ok(r.stdout.includes(LATENCY_NOTE)); assert.match(r.stdout, /8 of 8 scenarios/); }
  assert.equal(report('--html').status, 2);
});
test('lab report: every known limit leads to a heading that exists, and a named finding stands under it', () => {
  const slug = (h: string) => h.toLowerCase().replace(/[^\w\- ]/g, '').trim().replace(/ /g, '-');
  assert.deepEqual(Object.keys(LIMITATION).sort(), SCENARIOS.map((s) => s.id).sort());
  for (const ref of Object.values(LIMITATION)) {
    const [, file, anchor, ids] = /^(\S+?)#(\S+)(?: \((.+)\))?$/.exec(ref)!; const parts = fs.readFileSync(path.join(REPO, file), 'utf8').split(/^(?=#+ )/m);
    const part = parts.find((p) => slug(p.split('\n')[0].replace(/^#+ /, '')) === anchor); assert.ok(part, ref); for (const id of ids?.split(', ') ?? []) assert.ok(part.includes(id), `${id} in ${ref}`);
  }
});
