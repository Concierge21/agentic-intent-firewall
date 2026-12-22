// P-2: src/ops/changes.ts protects docs/platform/criteria-lock.json. This is the check that makes the lock mean something: if the
// criteria text, their number, their names or the index in ACCEPTANCE_CRITERIA.md changes, the suite fails.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs'; import path from 'node:path';
import { createHash } from 'node:crypto';
import { REPO } from './world.ts';
import { validateChange, REQUIRED_FIELDS } from '../../src/ops/changes.ts';

const read = (p: string) => fs.readFileSync(path.join(REPO, p));
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');
const lock = JSON.parse(read('docs/platform/criteria-lock.json').toString()) as { files: Record<string, string>; criteria: string[] };
/** Every way `text` (and the index) can disagree with the lock. */
function problems(get: (p: string) => Buffer | string): string[] {
  const out: string[] = []; const squash = (x: string) => x.replace(/\s+/g, '').toLowerCase();   // the matrix writes 'Sub-50 ms' and 'Zero-code / drop-in'
  const index = String(get('ACCEPTANCE_CRITERIA.md'));
  for (const [p, want] of Object.entries(lock.files)) { if (sha(get(p)) !== want) out.push(`changed: ${p}`); if (!index.includes(want)) out.push(`index disagrees: ${p}`); }
  for (const [doc, row] of [['completion/AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md', (i: number, n: string) => `| ${i} | ${n} |`], ['ACCEPTANCE_CRITERIA.md', (i: number, n: string) => `| ${i} | ${n} |`], ['completion/AIF_CHECKLIST_TRACEABILITY_MATRIX.md', (i: number, n: string) => `## ${i}. ${n} `]] as const) {
    const t = String(get(doc)); lock.criteria.forEach((n, i) => { if (!squash(t).includes(squash(row(i + 1, n)))) out.push(`criterion ${i + 1} missing in ${doc}`); });
  }
  return out;
}

test('criteria lock: the 15 criteria and both binding files are exactly the locked ones', () => {
  assert.equal(lock.criteria.length, 15); assert.equal(Object.keys(lock.files).length, 2); assert.deepEqual(problems(read), []);
});
test('criteria lock: one reworded threshold, one dropped criterion or a re-hashed index is noticed', () => {
  const reg = 'completion/AIF_15_CRITERIA_ACCEPTANCE_REGISTER.md';
  const edit = (file: string, f: (s: string) => string) => problems((p) => (p === file ? f(read(p).toString()) : read(p)));
  assert.ok(edit(reg, (s) => s.replace('Sub-50ms', 'Sub-90ms')).length >= 2);
  assert.ok(edit('ACCEPTANCE_CRITERIA.md', (s) => s.split('\n').filter((l) => !l.startsWith('| 14 |')).join('\n')).some((x) => x.includes('criterion 14')));
  assert.ok(edit('ACCEPTANCE_CRITERIA.md', (s) => s.replace(lock.files[reg], 'f'.repeat(64))).some((x) => x.startsWith('index disagrees')));
});
test('criteria lock: the internal agents cannot propose a change to the lock or to the locked files', () => {
  for (const p of ['docs/platform/criteria-lock.json', ...Object.keys(lock.files)]) {
    const patch = `diff --git a/${p} b/${p}\n--- a/${p}\n+++ b/${p}\n@@ -1,1 +1,1 @@\n-a\n+b\n`;
    const c = { id: 'chg-criteria', version: 1, declaredClass: 'LOW', baseCommit: 'a'.repeat(40), patch, evidence: ['x'], ...Object.fromEntries(REQUIRED_FIELDS.map((f) => [f, 'none'])) };
    assert.throws(() => validateChange(c), (e: any) => e.code === 'PROTECTED_PATH', p);
  }
});
