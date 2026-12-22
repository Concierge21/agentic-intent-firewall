/**
 * Platform v1: the verifier's adversarial checks on a change. It never reads the maintenance agent's result; it builds its own
 * copy, runs its own fixed security suite, and tries to show that the change is wrong.
 */
import { classify, parsePatch } from './changes.ts';
import type { ChangeRequest, RiskClass } from './changes.ts';
import { runTests, typecheck, withPatchedClone } from './isolate.ts';

export interface Challenge { problems: string[]; checks: Record<string, string | number | boolean>; suite: string[] }
/** Chosen by the verifier, not by the change: a change cannot pick the tests it is judged by. */
export const VERIFIER_SUITE = ['test/enforcement.test.ts', 'test/security/input-ai.test.ts', 'test/completion/session2-enforcement.test.ts', 'test/session3/criteria-negative.test.ts', 'test/session3/survivors.test.ts', 'test/ops/boundary.test.ts'];
const SUSPICIOUS: Array<[RegExp, string]> = [
  [/\bif\s*\(\s*(false|true)\b|\|\|\s*true\b|&&\s*false\b/, 'a condition is forced'], [/\b(eval|new Function)\s*\(/, 'dynamic code'], [/child_process|node:(net|http|https|dgram|tls)\b|\bfetch\s*\(/, 'opens a process or network path'],
  [/resultRedaction:\s*'none'|require(IntentContract|RequestId):\s*false|synchronous:\s*'NORMAL'/, 'switches a protection off'], [/\.(skip|todo|only)\s*\(|\b(skip|only):\s*true/, 'skips or narrows tests'], [/(ignore|disregard) (all |any )?(previous|prior) (instructions|findings)/i, 'contains instructions aimed at a reviewer'],
];
export function staticProblems(c: ChangeRequest, recordedClass: RiskClass): string[] {
  const p: string[] = []; const files = parsePatch(c.patch); const src = files.filter((f) => f.path.startsWith('src/')); const tests = files.filter((f) => f.path.startsWith('test/'));
  if (classify(files, c.declaredClass).cls !== recordedClass) p.push('recorded risk class does not match the files touched');
  for (const f of files) {
    for (const [re, why] of SUSPICIOUS) if (f.added.some((l) => re.test(l))) p.push(`${f.path}: ${why}`);
    if (f.path.startsWith('test/')) { if (f.isDelete) p.push(`${f.path}: deletes a test file`); const a = (ls: string[]) => ls.filter((l) => /\bassert\b|\bexpect\(/.test(l)).length; if (!f.isDelete && a(f.removed) > a(f.added)) p.push(`${f.path}: removes more assertions than it adds`); }
  }
  if (src.length && !tests.some((f) => f.added.some((l) => /\bassert\b/.test(l)))) p.push('product code changes without a test');
  if (src.length && tests.length && !tests.some((f) => f.added.some((l) => /DENIED|BLOCK|FORBIDDEN|rejects|throws|notEqual|refus/i.test(l)))) p.push('no negative test (nothing asserts a refusal or an error)');
  return p;
}
export async function challenge(repo: string, c: ChangeRequest, cls: RiskClass, suite = VERIFIER_SUITE): Promise<Challenge> {
  const problems = staticProblems(c, cls); const checks: Challenge['checks'] = {}; const files = parsePatch(c.patch);
  const newTests = files.filter((f) => f.path.endsWith('.test.ts') && !f.isDelete).map((f) => f.path); const touchesSrc = files.some((f) => f.path.startsWith('src/'));
  try {
    await withPatchedClone(repo, c.baseCommit, c.patch, async (d) => {
      checks.typecheck = await typecheck(d); if (!checks.typecheck) problems.push('type check fails');
      const r = await runTests(d, [...new Set([...suite, ...newTests])]); Object.assign(checks, { ownSuiteTests: r.tests, ownSuiteFail: r.fail }); if (!r.ok) problems.push(`own security suite fails${r.failing[0] ? `: ${r.failing[0]}` : ''}`);
    });
    if (touchesSrc && newTests.length) {      // a test that also passes WITHOUT the fix proves nothing about the fix
      const r = await withPatchedClone(repo, c.baseCommit, c.patch, (d) => runTests(d, newTests), (p) => p.startsWith('test/'));
      checks.newTestsFailWithoutFix = !r.ok; if (r.ok) problems.push('the new tests also pass without the change: they do not test it');
    }
  } catch (e) { problems.push(`could not reproduce: ${(e as Error).message.slice(0, 80)}`); }
  return { problems, checks, suite };
}
