'''Mutation check for the Batch 3 HTTP API and authentication: breaks one protection at a time in a temporary copy and
requires the relevant tests to FAIL. Usage: python3 repro/mutation-check-http.py   (expects: every mutant CAUGHT).
Redundant layers are deliberately NOT mutated alone (e.g. the router's RBAC pre-check: the engine method checks again),
because removing one of two equal checks does not change behavior; see HANDOFF 3-H.'''
import shutil, subprocess, os, re, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
SRC=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
H='test/http/'; A='test/auth/'; Q='test/sqlite/'
MUTS=[
 ("H1 bearer token secret is not compared (forged secret accepted)", 'src/auth/admin-auth.ts', "if (!t || !safeEqual(t.tokenHash, this.hashSecret(m[2]))) return null;", "if (!t) return null;", [H+'auth.test.ts']),
 ("H2 a revoked token is still returned by the token query", 'src/sqlite/stores.ts', "this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND revoked_at IS NULL AND expires_at > ?', String(id), now)", "this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND expires_at > ?', String(id), now)", [H+'auth.test.ts']),
 ("H3 token expiry is not part of the query", 'src/sqlite/stores.ts', "this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND revoked_at IS NULL AND expires_at > ?', String(id), now)", "this.db.get<Row>('SELECT * FROM admin_tokens WHERE id=? AND revoked_at IS NULL AND ? > 0', String(id), now)", [H+'auth.test.ts']),
 ("H4 the idle timeout of login sessions is not enforced", 'src/auth/admin-auth.ts', "if (t && t.label === SESSION) t = this.auth.activeToken(m[1], now, this.o.idleTimeoutMs);", "", [H+'auth.test.ts']),
 ("H5 the login throttle result is ignored", 'src/auth/admin-auth.ts', "    if (!taken.ok) {\n      this.fw.recordAuthEvent(auditOrg, 'auth.login.throttled'", "    if (false as boolean) {\n      this.fw.recordAuthEvent(auditOrg, 'auth.login.throttled'", [H+'auth.test.ts']),
 ("H6 the shared throttle is charged without a transaction (concurrent attempts overshoot)", 'src/sqlite/stores.ts', "    return this.db.tx(() => {\n      const cur = scopes.map((s) => {", "    return ((f: any) => f())(() => {\n      const cur = scopes.map((s) => {", [Q+'migration5.test.ts']),
 ("H7 unknown/disabled accounts skip the dummy Argon2 work (timing reveals existence)", 'src/auth/admin-auth.ts', "      else await this.hasher.burn();", "      else { /* skipped */ }", [H+'auth.test.ts']),
 ("H8 a database awaiting restore recovery still authenticates admin tokens", 'src/auth/admin-auth.ts', "    this.assertCurrent();                                                  // UNAVAILABLE (503)", "    //", [H+'restore.test.ts']),
 ("H9 a database awaiting restore recovery still identifies agent keys", 'src/gateway.ts', "    this.assertCurrent();                                  // UNAVAILABLE (503), never", "    //", [H+'restore.test.ts']),
 ("H10 restore lockdown no longer revokes admin tokens", 'src/sqlite/index.ts', "const adminTokensRevoked = hasTokens ? db.run(", "const adminTokensRevoked = false as boolean ? db.run(", [H+'restore.test.ts', Q+'migration5.test.ts']),
 ("H11 an execution token is accepted from an agent it was not issued to", 'src/gateway.ts', "if (claims && claims.v === 1 && (claims.agent !== agent.id || claims.org !== agent.orgId)) {", "if (false as boolean) {", [H+'rbac.test.ts']),
 ("H12 unknown body fields are accepted", 'src/http/validate.ts', "for (const k of Object.keys(v)) if (!(k in s.props)) throw new ValidationError(`${field}.${k}`, 'unexpected field');", "", [H+'security.test.ts', H+'rbac.test.ts']),
 ("H13 __proto__ / constructor keys are accepted", 'src/http/validate.ts', "if (FORBIDDEN_KEYS.has(k)) throw", "if (false as boolean) throw", [H+'security.test.ts']),
 ("H14 the streaming body limit is not enforced", 'src/http/server.ts', "n += d.length; if (n > limit) {", "n += d.length; if (false as boolean) {", [H+'security.test.ts']),
 ("H15 X-Forwarded-For is trusted from any peer (spoofable source address)", 'src/http/server.ts', "if (!trusted.has(peer)) return peer || 'unknown';", "", [H+'security.test.ts']),
 ("H16 the password-hashing queue is unbounded", 'src/auth/password.ts', "if (this.queue.length >= this.maxQueue) {", "if (false as boolean) {", [A+'password.test.ts']),
 ("H17 the login concurrency gate never refuses", 'src/http/server.ts', "if (loginsInFlight >= loginCapacity) throw", "if (false as boolean) throw", [H+'loginload.test.ts']),
 ("H18 a BUSY refusal is charged against the account (lockout by overload)", 'src/auth/admin-auth.ts', "        this.auth.throttleRefund(`acct:${orgId.slice(0, 64)}:${userId.slice(0, 64)}`, now); this.auth.throttleRefund(`ip:${p.source}`.slice(0, 300), now);\n", "", [H+'loginload.test.ts']),
 ("H19 a derivation past its deadline is not stopped", 'src/auth/password.ts', "const timer = setTimeout(() => { this.stats.timedOut++; void w.terminate(); }, left);", "const timer = setTimeout(() => {}, left);", [A+'password.test.ts']),
 ("H20 Argon2id parameters below the OWASP floor are accepted", 'src/auth/password.ts', "if (!allowWeakForTests && (k.m < OWASP_MIN.m || k.t < OWASP_MIN.t)) throw", "if (false as boolean) throw", [A+'password.test.ts']),
 ("H21 an ORG_ADMIN may create a SUPER_ADMIN (vertical escalation)", 'src/auth/admin-auth.ts', "if (p.role === 'SUPER_ADMIN' && id.role !== 'SUPER_ADMIN') throw new AifError('FORBIDDEN', 'only a SUPER_ADMIN can create a SUPER_ADMIN');", "", [H+'auth.test.ts']),
 ("H22 a route declares a stricter permission than the engine method it calls (audit query needs org:manage)", 'src/http/server.ts', "{ method: 'GET', path: '/v1/audit', access: A('audit:read'),", "{ method: 'GET', path: '/v1/audit', access: A('org:manage'),", [H+'rbac.test.ts']),
 ("H23 a route declares no permission (open to any authenticated admin)", 'src/http/server.ts', "{ method: 'GET', path: '/v1/audit/export', access: A('audit:read'),", "{ method: 'GET', path: '/v1/audit/export', access: A(null as any),", [H+'rbac.test.ts']),
 ("H24 per-credential rate limiting keys on nothing (one shared bucket)", 'src/http/server.ts', "const cw = credBuckets.take(ctx.admin ? 't:' + ctx.admin.tokenId : 'a:' + ctx.agent!.agentId, now);", "const cw = credBuckets.take('all', now);", [H+'security.test.ts']),
 ("H25 failed authentications are not counted per source", 'src/http/server.ts', "          if (!ctx.admin) { failBuckets.take('f:' + ip, now); throw", "          if (!ctx.admin) { throw", [H+'security.test.ts']),
 ("H26 a disabled user's existing sessions keep working (no revocation on disable)", 'src/auth/admin-auth.ts', "      const n = this.auth.revokeUserTokens(id.orgId, userId, id.userId, this.now());\n      this.fw.recordAuthEvent(id.orgId, 'admin.user.disabled'", "      const n = 0;\n      this.fw.recordAuthEvent(id.orgId, 'admin.user.disabled'", [H+'auth.test.ts']),
 ("H27 a password change does not revoke the user's other sessions", 'src/auth/admin-auth.ts', "      const n = this.auth.revokeUserTokens(id.orgId, id.userId, id.userId, this.now());\n      this.fw.recordAuthEvent(id.orgId, 'auth.password.changed'", "      const n = 0;\n      this.fw.recordAuthEvent(id.orgId, 'auth.password.changed'", [H+'auth.test.ts', H+'multiprocess.test.ts']),
 ("H28 the database accepts a non-argon2id password hash (schema CHECK removed)", 'src/sqlite/migrations.ts', " AND password_hash GLOB '$argon2id$v=19$m=*,t=*,p=*$*$*'", "", [Q+'migration5.test.ts']),
 ("H29 the clientError handler writes a 400 after a response was already sent", 'src/http/server.ts', "if (!socket.writable || sent || e.code === 'ECONNRESET' || e.code === 'HPE_CLOSED_CONNECTION') { socket.destroy(); return; }", "if (!socket.writable) { socket.destroy(); return; }", [H+'security.test.ts']),
]
def run(m):
    name, f, old, new, tests = m
    d=f'/tmp/muthttp-{abs(hash(name))}'; shutil.rmtree(d, ignore_errors=True); shutil.copytree(SRC, d, symlinks=True, ignore=shutil.ignore_patterns('repro'))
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
