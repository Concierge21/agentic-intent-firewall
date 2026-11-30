'''Mutation check for the Batch 4 security fixes (B4-F1..F6) and the protections the Batch 4 security tests exercise:
reverts one fix / breaks one protection at a time in a temporary copy and requires test/security/* to FAIL.
Usage: python3 repro/mutation-check-batch4.py   (expects: every mutant CAUGHT). ONLY=B1,B2 re-runs a subset.'''
import shutil, subprocess, os, re, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
SRC=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
H='test/http/'; A='test/auth/'; Q='test/sqlite/'
T='test/security/'
MUTS=[
 ("B1 [F1] trailing dots are not stripped before the internal-name checks", 'src/dlp.ts', ".replace(/^\\[|\\]$/g, '').replace(/\\.+$/, '');", ".replace(/^\\[|\\]$/g, '');", [T+'input-ai.test.ts']),
 ("B2 [F1] NAT64 addresses embedding a private IPv4 are allowed", 'src/dlp.ts', "if (g[0] === 0x64 && g[1] === 0xff9b) return zero(2, 6) ? privateV4(v4of(g[6], g[7])) : true;", "if (g[0] === 0x64 && g[1] === 0xff9b) return false;", [T+'input-ai.test.ts']),
 ("B3 [F1] IPv4-compatible / IPv4-mapped IPv6 forms are allowed", 'src/dlp.ts', "if (zero(0, 5) && (g[5] === 0xffff || g[5] === 0)) return true;", "if (false as boolean) return true;", [T+'input-ai.test.ts']),
 ("B4 [F1] 6to4 addresses embedding a private IPv4 are allowed", 'src/dlp.ts', "if (g[0] === 0x2002) return privateV4(v4of(g[1], g[2]));", "", [T+'input-ai.test.ts']),
 ("B5 [F2] only the last recipient decides whether a destination is external", 'src/gateway.ts', "const destinationExternal = !!spec.destinationField && domains.some((dom) => !trusted(dom));", "const destinationExternal = !!spec.destinationField && !trusted(domains[domains.length - 1] ?? '');", [T+'input-ai.test.ts']),
 ("B6 [F3] network calls after untrusted content are no longer held for approval", 'src/policy.ts', "    r('tainted-network-approval',", "    void ('tainted-network-approval',", [T+'input-ai.test.ts']),
 ("B7 [F3] external messages after untrusted content are held only by the risk score", 'src/policy.ts', "    r('tainted-disclose-external-approval',", "    void ('tainted-disclose-external-approval',", [T+'input-ai.test.ts']),
 ("B8 [F4] a late success contradicting a FAILED verdict is not counted against the limit", 'src/gateway.ts', "if (e.amount !== undefined) this.containment.reserve(e.agentId, e.amount, e.authorizedAt);", "", [T+'failure.test.ts']),
 ("B9 [F4] a late success contradicting a FAILED verdict is silently dropped (the original defect)", 'src/gateway.ts', "        } else if (e?.state === 'FAILED') {", "        } else if (false as boolean) {", [T+'failure.test.ts']),
 ("B10 [F5] revoking another tenant's approval answers 409 instead of 404", 'src/http/server.ts', "        fw.getApproval(me(c).userId, me(c).orgId, c.params.approvalId);", "", [T+'authz.test.ts']),
 ("B11 [F6] amounts beyond the representable range are accepted", 'src/gateway.ts', "if (spec.amountField && (a[spec.amountField] as number) > MAX_AMOUNT) return", "if (false as boolean) return", [T+'input-ai.test.ts']),
 ("B12 [F6] the daily total is read as an INTEGER (fails above 2^53)", 'src/sqlite/stores.ts', "'SELECT CAST(micro AS REAL) AS micro FROM spend WHERE agent_id=? AND day=?'", "'SELECT micro FROM spend WHERE agent_id=? AND day=?'", [T+'input-ai.test.ts']),
 ("B13 agent-reported content is recorded with the trust the agent claims", 'src/gateway.ts', "trust: 'UNTRUSTED_EXTERNAL', text: c.text });", "trust: 'OWNER', text: c.text });", [T+'input-ai.test.ts']),
 ("B14 the late-result watcher ignores late successes entirely (UNKNOWN never resolved by evidence)", 'src/gateway.ts', "        if (this.executions.transition(claims.jti, 'SUCCEEDED', ['UNKNOWN'], this.now(), 'adapter completed after the timeout')) {", "        if (false as boolean) {", [T+'failure.test.ts', 'test/executions.test.ts']),
 ("B15 an expired approval can still be decided", 'src/approvals.ts', "  if (a.expiresAt <= now) throw new AifError('INVALID_STATE', 'approval expired');", "", [T+'authz.test.ts']),
 ("B16 an invalid adapter result of a side-effecting call is treated as FAILED (reservation released)", 'src/gateway.ts', "const definitive = failure instanceof AdapterRejected || !rec.sideEffecting;", "const definitive = true as boolean;", [T+'failure.test.ts', T+'input-ai.test.ts']),
]
def run(m):
    name, f, old, new, tests = m
    d=f'/tmp/mutb4-{abs(hash(name))}'; shutil.rmtree(d, ignore_errors=True); shutil.copytree(SRC, d, symlinks=True, ignore=shutil.ignore_patterns('repro'))
    p=os.path.join(d,f); s=open(p).read()
    if old not in s: return (name, -9, 'PATTERN MISSING')
    open(p,'w').write(s.replace(old,new,1))
    env=dict(os.environ, AIF_ANCHOR_DIR=tempfile.mkdtemp(prefix='aif-mut-anchor-'))
    pr=subprocess.Popen(['node','--no-warnings','--test',*tests],cwd=d,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env,start_new_session=True)
    note=''
    try: out,_=pr.communicate(timeout=600)
    except subprocess.TimeoutExpired:
        os.killpg(pr.pid, 9); out,_=pr.communicate(); note='(suite hung >600 s and was killed: counted as caught)'
    subprocess.run(['pkill','-9','-f',d], capture_output=True)
    mm=re.findall(r'# fail (\d+)',out); n=int(mm[-1]) if mm else (1 if note else -1)
    if note: n=max(n,1)
    shutil.rmtree(d, ignore_errors=True); return (name, n, note)
ONLY=[x for x in os.environ.get('ONLY','').split(',') if x]          # e.g. ONLY=H2,H18 to re-run a subset
if ONLY: MUTS=[m for m in MUTS if m[0].split()[0] in ONLY]
with ThreadPoolExecutor(2) as ex: res=list(ex.map(run, MUTS))
bad=[]
for name,n,note in res:
    print(f"{'CAUGHT  ' if n>0 else 'SURVIVED'} ({n:>2} failing tests)  {name} {note}")
    if n<=0: bad.append(name)
print('\nmutants that survived:', bad or 'none')
sys.exit(1 if bad else 0)
