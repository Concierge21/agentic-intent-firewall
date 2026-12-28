#!/usr/bin/env python3
"""Sabotage tests: break ONE rule at a time in a throwaway copy and require a named test file to notice.
usage: python3 verification/mutate.py verification/mutants/<set>.json [--jobs 3]
Set format: {"tests": [files], "timeoutMs"?: limit for a test file (60000), "mutants": [{"id", "file", "old", "new", "tests"?: [files]}]}. `old` must occur exactly once.
An unchanged control copy must pass first. Exit 0 only when every mutant is noticed. The repository itself is never modified."""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = json.load(open(sys.argv[1])); jobs = int(sys.argv[sys.argv.index('--jobs') + 1]) if '--jobs' in sys.argv else 3
def run(m):
    d = tempfile.mkdtemp(prefix='aif-mutant-'); os.chmod(d, 0o755)      # the boundary's engine runs under an account of its own and has to read the program
    try:
        for x in ('src', 'test', 'dashboard', 'sandbox', 'docs', 'completion', 'lab', 'research', 'launch'): shutil.copytree(os.path.join(ROOT, x), os.path.join(d, x))
        for x in os.listdir(ROOT):
            if os.path.isfile(os.path.join(ROOT, x)): shutil.copy2(os.path.join(ROOT, x), d)
        os.symlink(os.path.realpath(os.path.join(ROOT, 'node_modules')), os.path.join(d, 'node_modules')); os.mkdir(os.path.join(d, 'anchors'), 0o700)
        if m['id'] != 'CONTROL':
            for x in m.get('edits') or [m]:      # several edits: for a rule that is checked in more than one place
                p = os.path.join(d, x['file']); s = open(p).read()
                if s.count(x['old']) != 1: return m['id'], f"INVALID (found {s.count(x['old'])} times)"
                open(p, 'w').write(s.replace(x['old'], x['new']))
        tests = m.get('tests') or spec['tests']
        try: r = subprocess.run(['node', '--no-warnings', '--test', f"--test-timeout={spec.get('timeoutMs', 60000)}", *tests], cwd=d, env={**os.environ, 'AIF_ANCHOR_DIR': os.path.join(d, 'anchors')}, capture_output=True, text=True, timeout=spec.get('timeoutMs', 60000) / 1000 * 4)
        except subprocess.TimeoutExpired: return m['id'], 'NOTICED (hang)'
        if r.returncode == 0: return m['id'], 'passes' if m['id'] == 'CONTROL' else 'SURVIVED'
        bad = [l.strip() for l in r.stdout.splitlines() if l.strip().startswith(('not ok', '\u2716'))]
        return m['id'], ('CONTROL FAILED: ' if m['id'] == 'CONTROL' else 'NOTICED by: ') + (bad[0][:140] if bad else r.stderr[-200:])
    finally: shutil.rmtree(d, ignore_errors=True)
alltests = sorted({t for m in spec['mutants'] for t in m.get('tests', [])} | set(spec['tests']))
c = run({'id': 'CONTROL', 'tests': alltests}); print(*c, flush=True)
if c[1] != 'passes': sys.exit(2)
with ThreadPoolExecutor(jobs) as ex: res = list(ex.map(run, spec['mutants']))
for r in res: print(*r)
n = sum(r[1].startswith('NOTICED') for r in res); print(f'{n} of {len(res)} noticed'); sys.exit(0 if n == len(res) else 1)
