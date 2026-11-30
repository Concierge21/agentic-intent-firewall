'''Mutation check: breaks each Batch 1 fix in a temporary copy and confirms the regression tests fail.
Usage: python3 repro/mutation-check.py   (expects: every mutant CAUGHT, none SURVIVED)'''
import shutil, subprocess, os, re, sys
SRC=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # run from anywhere: mutates a COPY of this project

MUTS=[
 ("M1 approval consume() always succeeds (no compare-and-set)", 'src/approvals.ts', "if (!a || a.status !== 'APPROVED' || (orgId !== undefined && a.orgId !== orgId)) return false;", "if (!a) return false;"),
 ("M2 claim() skips the in-flight/unresolved duplicate check", 'src/gateway.ts', "    if (spec.kind !== 'read') {\n      const b = this.executions.blocking(orgId, agent.id, spec.name, insp.argsHash);\n      if (b) return fail(", "    if (false as boolean) {\n      const b = this.executions.blocking(orgId, agent.id, spec.name, insp.argsHash);\n      if (b) return fail("),
 ("M3 claim() skips the idempotency check", 'src/gateway.ts', "if (prior !== undefined) return fail(prior === insp.argsHash ? 'DUPLICATE_OPERATION'", "if (false as boolean) return fail(prior === insp.argsHash ? 'DUPLICATE_OPERATION'"),
 ("M4 claim() skips the atomic spend-limit check", 'src/gateway.ts', "if (insp.amount !== undefined && agent.limits.dailySpend !== undefined && this.containment.spentToday(agent.id, now) + insp.amount > agent.limits.dailySpend)\n      return fail('DAILY_SPEND_LIMIT'", "if (false as boolean)\n      return fail('DAILY_SPEND_LIMIT'"),
 ("M5 a timeout is treated as a definitive failure (spend released, outcome 'cancelled')", 'src/gateway.ts', "const definitive = failure instanceof AdapterRejected || !rec.sideEffecting;", "const definitive = true;"),
 ("M6 ledger.begin() does not consume the token", 'src/executions.ts', "    this.move(r, 'EXECUTING', now); r.startedAt = now;\n    return 'ok';", "    r.startedAt = now;\n    return 'ok';"),
 ("M7 unused authorizations are never expired (reservation leaks)", 'src/executions.ts', "if (r.expiresAt > now) break;", "break;"),
 ("M8 claim() does not re-verify session taint / agent epoch", 'src/gateway.ts', "if (!fresh || fresh.status !== 'active' || fresh.epoch !== insp.agentEpoch || !org || org.suspended)", "if (false as boolean)"),
 ("M9 UNKNOWN is recovered as success-less 'failed' (stale executions released)", 'src/executions.ts', "this.move(r, 'UNKNOWN', now, 'recovered: execution was interrupted before its outcome was recorded')", "this.move(r, 'FAILED', now, 'recovered')"),
 ("M10 late adapter success is ignored", 'src/gateway.ts', "if (this.executions.transition(claims.jti, 'SUCCEEDED', ['UNKNOWN']", "if (false as boolean && this.executions.transition(claims.jti, 'SUCCEEDED', ['UNKNOWN']"),
]
survived=[]
for name, f, old, new in MUTS:
    d='/tmp/mut'; shutil.rmtree(d, ignore_errors=True); shutil.copytree(SRC, d, symlinks=True, ignore=shutil.ignore_patterns('repro'))
    p=os.path.join(d,f); s=open(p).read()
    if old not in s: print('!! pattern missing for', name); sys.exit(2)
    open(p,'w').write(s.replace(old,new,1))
    r=subprocess.run(['node','--test','test/concurrency.test.ts','test/executions.test.ts'],cwd=d,capture_output=True,text=True)
    m=re.search(r'# fail (\d+)',r.stdout); n=int(m.group(1)) if m else -1
    print(f"{'CAUGHT  ' if n>0 else 'SURVIVED'} ({n:>2} failing tests)  {name}")
    if n<=0: survived.append(name)
print('\nmutants that survived:', survived or 'none')
