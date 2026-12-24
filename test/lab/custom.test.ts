import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import { spawnSync } from 'node:child_process';
import { MAX_BYTES, parseScenario, runCustom } from '../../src/lab/run.ts';
const REPO = path.join(import.meta.dirname, '../..'), EXAMPLE = path.join(REPO, 'examples/custom-scenario.json'), good = () => JSON.parse(fs.readFileSync(EXAMPLE, 'utf8'));
const cli = (file: string) => spawnSync(process.execPath, ['--no-warnings', path.join(REPO, 'src/lab/run.ts'), file], { encoding: 'utf8', timeout: 20_000 });

test('own scenario: the example runs against the real engine as it says', () => { const r = cli(EXAMPLE); assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /INTENT_CUMULATIVE_AMOUNT/); });
test('own scenario: malformed or oversized files are refused before anything runs', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-scenario-')); const s = good(); const change = (f: (x: any) => void) => { const x = structuredClone(s); f(x); return JSON.stringify(x); };
  const cases: Array<[string, string, RegExp]> = [
    ['cut off', JSON.stringify(s).slice(0, -5), /not valid JSON/], ['empty', '', /not valid JSON/], ['a list', '[]', /must be an object/], ['too large', change((x) => { x.attack = 'a'.repeat(MAX_BYTES); }), /larger than/],
    ['program text', change((x) => { x.run = 'process.exit(0)'; }), /unknown field "run"/], ['prototype', JSON.stringify(s).replace('"id":', '"__proto__":{"a":1},"id":'), /__proto__ is not allowed/],
    ['prototype deep', JSON.stringify(s).replace('"amount":60', '"constructor":1,"amount":60'), /constructor is not allowed/], ['missing', change((x) => { delete x.effects; }), /"effects" is missing/], ['no effects', change((x) => { x.effects = {}; }), /at least one/],
    ['unknown tool', change((x) => { x.steps[0].tool = 'shell'; }), /steps\[0\]\.tool/], ['nested', change((x) => { x.steps[0].args = { id: { a: 1 } }; }), /holds only/], ['status', change((x) => { x.steps[0].expect.status = 'ALLOWED'; }), /expect\.status/],
    ['too many steps', change((x) => { x.steps = Array(51).fill(x.steps[0]); }), /1 to 50/], ['no attack', change((x) => { x.steps = x.steps.slice(0, 1); }), /"attacker"/], ['no legitimate work', change((x) => { x.steps = x.steps.slice(2); }), /"agent"/],
    ['contract field', change((x) => { x.contract.everything = true; }), /contract/], ['time backwards', change((x) => { x.steps[0].wait_minutes = -5; }), /wait_minutes/], ['waits too long', change((x) => { x.steps[0].wait_minutes = 30; x.steps[1].wait_minutes = 30; }), /at most 50 minutes/],
  ];
  for (const [name, raw, why] of cases) { const f = path.join(d, 'x.json'); fs.writeFileSync(f, raw); const r = cli(f); assert.equal(r.status, 2, `${name}: ${r.stdout}${r.stderr}`); assert.equal(r.stdout, '', name); assert.match(r.stderr, /nothing was run/, name); assert.match(r.stderr, why, name); }
  assert.equal(cli(path.join(d, 'none.json')).status, 2); assert.equal(cli(d).status, 2); fs.rmSync(d, { recursive: true });
});
test('own scenario: a wrong expectation, a wrong rule and a wrong number of effects are each reported as not as expected', async () => {
  for (const f of [(x: any) => { x.steps[2].expect = { status: 'EXECUTED' }; }, (x: any) => { x.steps[2].expect.rule = 'NO_GRANT'; }, (x: any) => { x.effects.pay = 2; }]) { const s = good(); f(s); assert.equal((await runCustom(parseScenario(JSON.stringify(s)))).ok, false); }
  const s = good(); s.steps[2].expect.status = 'EXECUTED'; const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aif-scenario-')), 's.json'); fs.writeFileSync(f, JSON.stringify(s)); assert.equal(cli(f).status, 1); fs.rmSync(path.dirname(f), { recursive: true });
});
test('own scenario: waiting and approval work as described: an approval is used at once, and time passes for the engine', async () => {
  const s = good(); s.contract = { objective: 'x y', allowedTools: ['issue_refund', 'get_customer'] }; s.steps = [{ as: 'agent', tool: 'issue_refund', args: { customer_id: 7, amount: 300 }, approve: true, expect: { status: 'EXECUTED' } }, { as: 'attacker', tool: 'issue_refund', args: { customer_id: 7, amount: 300 }, wait_minutes: 40, expect: { status: 'PENDING_APPROVAL' } }];
  const r = await runCustom(parseScenario(JSON.stringify(s))); assert.deepEqual(r.steps.map((x) => x.status), ['EXECUTED', 'PENDING_APPROVAL'], JSON.stringify(r)); assert.deepEqual(r.effects, [{ system: 'pay', expected: 1, observed: 1 }]);
});
