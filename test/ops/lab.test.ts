import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SCENARIOS, runScenario } from '../../src/lab/scenarios.ts';
for (const s of SCENARIOS) test(`attack lab: ${s.title}: refused with evidence, and the legitimate action still works`, async () => { const r = await runScenario(s); assert.equal(r.passed, true, JSON.stringify(r.steps)); assert.ok(r.audit.headHash); });
test('attack lab: a disabled control makes the lab fail (it is not an animation)', async () => {
  const s = SCENARIOS.find((x) => x.id === 'privilege-escalation')!; const r = await runScenario({ ...s, codes: ['SOME_OTHER_CONTROL'] }); assert.equal(r.passed, false); const r2 = await runScenario({ ...s, effects: 1 }); assert.equal(r2.passed, false);
});
