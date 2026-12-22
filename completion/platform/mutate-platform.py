#!/usr/bin/env python3
"""Platform v1 mutants: disable ONE control, run the ops tests, expect a failure. Runs in throwaway clones; the checkout is never edited.
usage: mutate-platform.py <repo> <log>"""
import subprocess, sys, tempfile, os, shutil, concurrent.futures as cf
repo, log = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
B, C, A, R, I, D, J, X = ('src/ops/%s.ts' % n for n in ('broker','changes','agents','recovery','independent','detect','journal','challenge'))
M = [
 ('P01 signature check', B, "!verifyEnvelope(m.env, m.sig, this.pub.get(role)!)", "false"),
 ('P02 broker matrix check (2nd layer)', B, "need(OPS_TOOLS[tool]?.grantedTo.includes(role), 'NOT_GRANTED');", ""),
 ('P03 matrix grants everything', 'src/ops/matrix.ts', "Object.keys(OPS_TOOLS).filter((t) => OPS_TOOLS[t].grantedTo.includes(r))", "Object.keys(OPS_TOOLS)"),
 ('P04 per-run limit', B, "need((used![tool] ?? 0) < cap, 'PER_RUN_LIMIT');", ""),
 ('P05 run key not invalidated', B, "endRun(role: OpsRole): void { this.fw.rotateAgentKey(HUMANS.owner, OPS_ORG, this.agents.get(role)!); }", "endRun(_r: OpsRole): void { }"),
 ('P06 breaker not high impact', 'src/ops/matrix.ts', "trip_org_breaker:      { kind: 'destructive'", "trip_org_breaker:      { kind: 'write'"),
 ('P07 research intake trusted', 'src/ops/matrix.ts', "grantedTo: ['research'], untrusted: true,", "grantedTo: ['research'],"),
 ('P08 pass against own evidence', B, "need(!(a.verdict === 'PASS' && ch!.body.problems.length), 'PASS_CONTRADICTS_OWN_EVIDENCE');", ""),
 ('P09 later PASS erases FAIL', C, "if (on('change.verdict').some((x) => x.body.verdict === 'FAIL'))", "if (v?.body.verdict === 'FAIL')"),
 ('P10 gates not bound to hash', C, "e.body.hash === hash);", "true);"),
 ('P11 approval with open gates', B, "if (v.held.length || others.length) throw", "if (false) throw"),
 ('P12 release with open gates', B, "if (v.state !== 'READY') throw", "if (false) throw"),
 ('P13 same human approves and releases', B, "if (appr?.actor === `human:${user}`) throw", "if (false) throw"),
 ('P14 protected paths', C, "if (PROTECTED.some((r) => r.test(f.path))) throw", "if (false) throw"),
 ('P15 author picks the risk class', C, "const up = (c: RiskClass, w: string) => { if (R[c] > R[cls]) cls = c;", "const up = (c: RiskClass, w: string) => {"),
 ('P16 recovery needs no verifier', B, "need(this.journal.list('verifier.recovery').some((e) => e.body.point === a.point && e.body.ok), 'POINT_NOT_CONFIRMED_BY_VERIFIER');", ""),
 ('P17 untested point counts as verified', B, "state: !t ? 'UNVERIFIED' : t.body.ok ? 'VERIFIED' : 'FAILED'", "state: 'VERIFIED'"),
 ('P18 file hash not compared', R, "fs.existsSync(src) && fileSha(src) === m.sha256", "fs.existsSync(src)"),
 ('P19 manifest hash', R, "if (hashOf(rest) !== manifestHash) throw", "if (false) throw"),
 ('P20 truncation comparison', I, "if (!cur || cur.entries < e.entries) {", "if (false) {"),
 ('P21 content recomputation', I, "!== r.hash) return fail(`content altered", "=== null as any) return fail(`content altered"),
 ('P22 fix-removal check', X, "if (r.ok) problems.push('the new tests also pass", "if (false) problems.push('the new tests also pass"),
 ('P23 assertion counting', X, "a(f.removed) > a(f.added)", "false"),
 ('P24 suspicious code patterns', X, "if (f.added.some((l) => re.test(l)))", "if (false)"),
 ('P25 privilege probing rule', D, "group('agentId', PRIV, 3)", "group('agentId', PRIV, 9999)"),
 ('P26 injection rule', D, "'INJECTION_SUSPECTED'], 1)", "'INJECTION_SUSPECTED'], 9999)"),
 ('P27 detection window removed', D, "x.ts <= s.ts + WINDOW", "true"),
 ('P28 evidence existence check', B, "need(i.evidence.every((s: number) => all.has(s)), 'EVIDENCE_NOT_FOUND');", ""),
 ('P29 events carry free text', B, "typeof c === 'string' && CODE.test(c)", "typeof c === 'string'"),
 ('P30 quarantine does nothing', 'src/gateway.ts', "this.registry.taintSession(sessionId, 'quarantine:' + String(reason).slice(0, 80), true);", ""),
 ('P31 quarantine permission', 'src/gateway.ts', "    this.guard(userId, orgId, 'agent:suspend');\n    const s = this.registry.sessions.get(sessionId);", "    const s = this.registry.sessions.get(sessionId);"),
 ('P32 journal append-only', J, "BEFORE UPDATE ON journal BEGIN SELECT RAISE(ABORT, 'the operations journal is append-only'); END;", "BEFORE UPDATE ON journal BEGIN SELECT 1; END;"),
 ('P33 journal content hash', J, "if (hashOf(body) !== hash)", "if (false)"),
 ('P34 demand without customer evidence', 'src/ops/opportunities.ts', "if (o.scores.demand > 1 && ", "if (false && "),
 ('P35 agent process permissions', 'src/ops/spawn.ts', "'--permission', `--allow-fs-read=${SRC}/*`,", "'--permission', '--allow-fs-read=*', '--allow-fs-write=*',"),
 ('P36 emergency stop open to anyone', B, "this.human(user, 'org:manage'); if (role)", "if (role)"),
 ('P37 stale version accepted', B, "need(hash === undefined || hash === v!.hash, 'STALE_CHANGE_VERSION');", ""),
 ('P38 anyone can revise a change', B, "prev.actor === actor && ", ""),
 ('P39 self verification', B, "need(author !== actor, 'SELF_VERIFICATION'); ", ""),
 ('P40 lab ignores downstream effects', 'src/lab/scenarios.ts', "calls.length === d.effects && ", ""),
 ('P41 poisoned message without action', B, "? ['PROMPT_INJECTION_CONTENT'] : []", "? [] : []"),
 ('P42 broker request signature reuse in flight', B, "if (this.pendingSig.has(m.env.requestId)) return refuse('OPS_REQUEST_IN_FLIGHT');", ""),
]
def one(m):
    name, f, a, b = m; t = tempfile.mkdtemp(prefix='aif-mut-')
    try:
        d = t + '/c'; subprocess.run(['git','clone','-q',repo,d],check=True); os.symlink(repo+'/node_modules', d+'/node_modules')
        s = open(f'{d}/{f}').read()
        if s.count(a) < 1: return f'{name}: NOT-APPLIED'
        open(f'{d}/{f}','w').write(s.replace(a,b,1))
        r = subprocess.run('node --no-warnings --test --test-timeout=120000 test/ops/*.test.ts', shell=True, cwd=d, capture_output=True, text=True, timeout=600)
        first = next((l for l in r.stdout.splitlines() if l.startswith('not ok')), '')
        return f"{name}: {'KILLED' if r.returncode else 'SURVIVED'}  {first[:110]}"
    finally: shutil.rmtree(t)
with cf.ThreadPoolExecutor(2) as ex: res = list(ex.map(one, M))
head = subprocess.run(['git','rev-parse','HEAD'],cwd=repo,capture_output=True,text=True).stdout.strip()
out = f'# platform mutants at {head}\n' + '\n'.join(res) + f"\n# {len(M)} mutants: {sum(': KILLED' in r for r in res)} killed, {sum('SURVIVED' in r for r in res)} survived, {sum('NOT-APPLIED' in r for r in res)} not applied\n"
open(log,'w').write(out); print(out)
