/**
 * Platform v1: test a patch in a throwaway clone. Never touches the source checkout.
 * Isolation actually applied: separate clone, empty environment, no network (own network namespace, loopback only) when the
 * host allows it. It is NOT a filesystem sandbox: a hostile patch could read files the broker's user can read. Run the broker
 * on a machine without secrets, or inside a container, before accepting patches from anything you do not trust.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { parsePatch } from './changes.ts';

const git = (cwd: string, ...a: string[]) => { const r = spawnSync('git', ['-c', 'core.hooksPath=/dev/null', ...a], { cwd, encoding: 'utf8', env: { PATH: process.env.PATH ?? '', HOME: '/nonexistent', GIT_CONFIG_GLOBAL: '/dev/null' } }); return { ok: r.status === 0, out: (r.stdout ?? '') + (r.stderr ?? '') }; };
let netns: boolean | undefined;
export const networkIsolation = (): boolean => (netns ??= spawnSync('unshare', ['-rn', 'true']).status === 0 && spawnSync('python3', ['--version']).status === 0);

export interface RunResult { ok: boolean; exit: number; tests: number; pass: number; fail: number; failing: string[] }
function runNode(cwd: string, args: string[], timeoutMs: number): Promise<{ code: number; out: string }> {
  const env = { PATH: process.env.PATH ?? '', HOME: cwd, NODE_NO_WARNINGS: '1' };
  const [cmd, a] = networkIsolation() ? ['unshare', ['-rn', 'sh', '-c', 'python3 sandbox/lo_up.py; exec "$@"', 'sh', process.execPath, ...args]] : [process.execPath, args];
  return new Promise((res) => execFile(cmd as string, a as string[], { cwd, env, timeout: timeoutMs, killSignal: 'SIGKILL', maxBuffer: 64 * 1024 * 1024 }, (e, so, se) => res({ code: e ? (typeof (e as any).code === 'number' ? (e as any).code : 1) : 0, out: String(so) + String(se) })));
}
export async function runTests(cwd: string, files: string[], timeoutMs = 300_000): Promise<RunResult> {
  if (!files.length) return { ok: true, exit: 0, tests: 0, pass: 0, fail: 0, failing: [] };
  const r = await runNode(cwd, ['--test', '--test-reporter=tap', '--test-timeout=120000', ...files], timeoutMs);
  const num = (k: string) => Number(new RegExp(`^# ${k} (\\d+)`, 'm').exec(r.out)?.[1] ?? 0);
  return { ok: r.code === 0 && num('fail') === 0 && num('pass') > 0, exit: r.code, tests: num('tests'), pass: num('pass'), fail: num('fail'), failing: [...r.out.matchAll(/^\s*not ok \d+ - (.{1,120})/gm)].map((m) => m[1]).slice(0, 10) };
}
export const typecheck = async (cwd: string): Promise<boolean> => (await runNode(cwd, ['node_modules/typescript/bin/tsc', '--noEmit', '-p', '.'], 180_000)).code === 0;

/** `only`: apply just the matching files of the patch (used to run the new tests against the UNPATCHED source). */
export async function withPatchedClone<T>(repo: string, base: string, patch: string, f: (dir: string) => Promise<T>, only?: (p: string) => boolean): Promise<T> {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-change-')); const dir = path.join(tmp, 'c');
  try {
    if (!git(repo, 'cat-file', '-e', `${base}^{commit}`).ok) throw new Error('PATCH_BASE_UNKNOWN');
    if (!git(tmp, 'clone', '-q', '--no-hardlinks', repo, dir).ok || !git(dir, 'checkout', '-q', base).ok) throw new Error('CLONE_FAILED');
    const text = only ? patch.split(/^(?=diff --git )/m).filter((b) => b.trim() && only(parsePatch(b)[0].path)).join('') : patch;
    if (text) { const pf = path.join(tmp, 'p.diff'); fs.writeFileSync(pf, text.endsWith('\n') ? text : text + '\n'); if (!git(dir, 'apply', '--whitespace=nowarn', pf).ok) throw new Error('PATCH_DOES_NOT_APPLY'); }
    fs.symlinkSync(fs.realpathSync(path.join(repo, 'node_modules')), path.join(dir, 'node_modules'));
    return await f(dir);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }       // only the directory this function created
}

/** Which test files can be affected by the changed files: the transitive importers, from the real import graph. */
export function impactedTests(repo: string, changed: string[]): string[] {
  const files: string[] = []; const walk = (d: string) => { for (const e of fs.readdirSync(path.join(repo, d), { withFileTypes: true })) { const p = `${d}/${e.name}`; if (e.isDirectory()) walk(p); else if (p.endsWith('.ts')) files.push(p); } };
  walk('src'); walk('test');
  const importers = new Map<string, Set<string>>();
  for (const f of files) for (const m of fs.readFileSync(path.join(repo, f), 'utf8').matchAll(/(?:from|import)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g)) { const t = path.posix.normalize(path.posix.join(path.posix.dirname(f), m[1])); importers.set(t, (importers.get(t) ?? new Set()).add(f)); }
  const seen = new Set(changed), q = [...changed]; while (q.length) for (const i of importers.get(q.pop()!) ?? []) if (!seen.has(i)) { seen.add(i); q.push(i); }
  return [...seen].filter((f) => f.endsWith('.test.ts') && fs.existsSync(path.join(repo, f))).sort();
}
