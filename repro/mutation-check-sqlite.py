'''Mutation check for the SQLite layer: breaks each protection in a temporary copy and confirms the SQLite tests fail.
Usage: python3 repro/mutation-check-sqlite.py   (expects: every mutant CAUGHT, none SURVIVED). Takes a few minutes.'''
import shutil, subprocess, os, re, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
SRC=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S='test/sqlite/'
MUTS=[
 ("S1 approval consume() ignores the APPROVED status (no compare-and-set)", 'src/sqlite/stores.ts', "WHERE id=? AND org_id=? AND status='APPROVED'`, id, orgId) === 1", "WHERE id=? AND org_id=?`, id, orgId) === 1", [S+'stores.test.ts', S+'persistence.test.ts', S+'deterministic.test.ts']),
 ("S2 ledger begin() no longer requires state PENDING (token replay)", 'src/sqlite/stores.ts', "state='PENDING' AND expires_at>?`, now, id, now)", "expires_at>?`, now, id, now)", [S+'stores.test.ts', S+'transactions.test.ts']),
 ("S3 Db.tx() uses a deferred BEGIN instead of BEGIN IMMEDIATE (writers no longer serialized up front)", 'src/sqlite/db.ts', "this.raw.exec('BEGIN IMMEDIATE');", "this.raw.exec('BEGIN');", [S+'multiprocess.test.ts', S+'deterministic.test.ts']),
 ("S4 spend reserve() ignores the limit", 'src/sqlite/stores.ts', "const n = limit !== undefined", "const n = false as boolean", [S+'stores.test.ts']),
 ("S5 the commit step is not wrapped in a transaction", 'src/gateway.ts', "const r = this.backend.tx(() => this.commitSync(req, insp, correlationId, impact));", "const r = this.commitSync(req, insp, correlationId, impact);", [S+'transactions.test.ts']),
 ("S6 idempotency keys can be silently overwritten (INSERT OR REPLACE)", 'src/sqlite/stores.ts', "INSERT INTO idempotency", "INSERT OR REPLACE INTO idempotency", [S+'stores.test.ts']),
 ("S7 audit append is not a transaction (read-last then insert, unlocked)", 'src/sqlite/stores.ts', "return this.db.tx(() => {     // read-last + insert under the write lock", "return ((f: () => any) => f())(() => {     // read-last + insert under the write lock", [S+'multiprocess.test.ts', S+'deterministic.test.ts']),
 ("S8 interrupted executions are recovered as FAILED instead of UNKNOWN", 'src/sqlite/stores.ts', "UPDATE executions SET state='UNKNOWN', detail=? WHERE id=? AND state='EXECUTING'", "UPDATE executions SET state='FAILED', detail=? WHERE id=? AND state='EXECUTING'", [S+'crash.test.ts', S+'persistence.test.ts']),
 ("S9 execute() no longer re-verifies credentials inside the token transaction", 'src/gateway.ts', "if (!a2 || a2.status !== 'active' || a2.epoch !== claims.epoch || !o2 || o2.suspended) return 'agent_changed' as const;", "if (false as boolean) return 'agent_changed' as const;", [S+'transactions.test.ts']),
 ("S10 the migration runner no longer re-checks 'already applied' under the lock", 'src/sqlite/migrations.ts', "if (row) { if (row.checksum !== sum) throw new Error(`migration ${m.id} ('${m.name}') was modified after being applied: refusing to start`); return false; }", "if (row && row.checksum !== sum) throw new Error('x');", [S+'migrations.test.ts']),
 ("S11 audit rows are no longer protected from UPDATE (trigger removed from the schema)", 'src/sqlite/migrations.ts', "CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;", "", [S+'persistence.test.ts', S+'migrations.test.ts']),
 ("S12 stale-execution recovery never runs at startup", 'src/gateway.ts', "if (!this.backend.readOnly) this.recoverExecutions();", "", [S+'persistence.test.ts', S+'crash.test.ts']),
 ("S13 post-restore lockdown does not revoke open approvals", 'src/sqlite/index.ts', "approvalsRevoked += backend.approvals.revokeOpen(o);", "", [S+'persistence.test.ts']),
 ("S14 the policy cache is trusted without checking the database head (a policy published by another process is not seen)", 'src/sqlite/stores.ts', "if (c && c.hash === head.hash) return c;", "if (c) return c;", [S+'multiprocess.test.ts']),
 # ---------------- Batch 2.1: D-1 rollback protection ----------------
 ("S15 a database OLDER than the anchor is classified FRESH", 'src/sqlite/anchor.ts', "if (d.gen < r.gen) return { status: 'ROLLBACK',", "if (d.gen < r.gen) return { status: 'FRESH' as Freshness,", [S+'rollback.test.ts']),
 ("S16 the anchor is never confirmed after commit (a backup exactly one transaction old, restored in place, goes unnoticed)", 'src/sqlite/anchor.ts', "const tx = this.myPending; this.myPending = undefined; if (!tx || !this.anchor) return;", "this.myPending = undefined; return;", [S+'rollback.test.ts']),
 ("S17 an unconfirmed write from ANOTHER file is ignored (fork accepted)", 'src/sqlite/anchor.ts', "return { status: 'FORK_SUSPECTED', detail: 'another copy of this database has an unconfirmed write in progress' };", "return { status: 'FRESH', detail: 'x' };", [S+'rollback.test.ts']),
 ("S18 opening a database whose freshness is unknown is no longer refused", 'src/sqlite/index.ts', "if (!o.recovery) throw new RestoreRecoveryRequired(rep);", "", [S+'rollback.test.ts']),
 ("S19 the gateway no longer refuses before doing anything on a blocked database", 'src/gateway.ts', "    if (!r?.blocked) return undefined;", "    return undefined;", [S+'rollback.test.ts', S+'persistence.test.ts']),
 ("S20 autocommit store writes bypass the guard", 'src/sqlite/db.ts', "if (this.guard && this.depth === 0 && !this.raw.isTransaction) return this.tx(() => this.run(sql, ...p));", "", [S+'rollback.test.ts']),
 ("S21 a NON-empty unanchored database is treated as new and silently anchored", 'src/sqlite/anchor.ts', "  for (const t of tables) if (db.get(", "  if (true as boolean) return true; for (const t of tables) if (db.get(", [S+'rollback.test.ts']),
 ("S22 a group/world-writable anchor directory is accepted", 'src/sqlite/anchor.ts', "if ((st.mode & 0o022) !== 0) return", "if (false as boolean) return", [S+'rollback.test.ts']),
 ("S23 the anchor checksum is not verified (an edited anchor blesses an old copy)", 'src/sqlite/anchor.ts', "if (sumOf(row) !== row.checksum) throw", "if (false as boolean) throw", [S+'rollback.test.ts']),
 ("S24 an anchor of another lineage is accepted", 'src/sqlite/anchor.ts', "if (row.lineage !== this.lineage) throw", "if (false as boolean) throw", [S+'rollback.test.ts']),
 ("S25 a MISSING anchor is treated as fresh", 'src/sqlite/anchor.ts', "} catch { return mk('ANCHOR_MISSING',", "} catch { return mk('FRESH',", [S+'rollback.test.ts']),
 ("S26 recovery does not re-anchor (lockdown leaves the database blocked forever)", 'src/sqlite/db.ts', "const r = fn(); g.reanchor(reason, info); this.raw.exec('COMMIT');", "const r = fn(); this.raw.exec('COMMIT');", [S+'rollback.test.ts', S+'persistence.test.ts']),
 ("S29 the anchor is not re-checked under its lock at commit (a superseded copy commits)", 'src/sqlite/anchor.ts', "if (c.status !== 'FRESH') throw new RestoreRecoveryRequired(", "if (false as boolean) throw new RestoreRecoveryRequired(", [S+'rollback.test.ts']),
 ("S30 the unlocked freshness check reads the database and the anchor only once (a concurrent commit looks like a rollback)", 'src/sqlite/anchor.ts', "if (d2.gen === d.gen && d2.tx === d.tx) {", "if (true as boolean) {", [S+'deterministic.test.ts']),
 # ---------------- Batch 2.1 closure: D-5 race-free initialization ----------------
 ("S31 a new database file is created IN PLACE and converted to WAL where other processes can see it (the D-5 bug)", 'src/sqlite/db.ts', "if (!fs.existsSync(o.path)) publishNewDatabaseFile(o.path);", "fs.closeSync(fs.openSync(o.path, 'a', 0o600));", [S+'init.test.ts']),
 ("S32 losing the creation race overwrites the winner's database", 'src/sqlite/db.ts', "if (e?.code === 'EEXIST') return 'exists';", "if (e?.code === 'EEXIST') { fs.renameSync(tmp, target); return 'created'; }", [S+'init.test.ts']),
 ("S33 'no lineage' and 'empty' are read outside one snapshot (a concurrent first start looks UNANCHORED)", 'src/sqlite/anchor.ts', "      if (own) raw.exec('BEGIN');", "", [S+'init.test.ts']),
 ("S34 a refused WAL conversion is silently ignored", 'src/sqlite/db.ts', "if (isBusy(e)) throw new Error(`${file} is not in WAL mode", "if (isBusy(e)) return; if (false as boolean) throw new Error(`${file} is not in WAL mode", [S+'init.test.ts']),
 # ---------------- Batch 2.1 closure: migration 4 ----------------
 ("S35 admin tokens are not bound to a user OF THEIR organization (cross-tenant token)", 'src/sqlite/migrations.ts', "      FOREIGN KEY (user_id, org_id) REFERENCES users(id, org_id)\n    ) STRICT;\n    CREATE INDEX idx_admin_tokens_org_user", "      CHECK (1)\n    ) STRICT;\n    CREATE INDEX idx_admin_tokens_org_user", [S+'migration4.test.ts']),
 ("S36 a revoked admin token can be un-revoked", 'src/sqlite/migrations.ts', "      BEGIN SELECT RAISE(ABORT, 'a revoked admin token stays revoked'); END;", "      BEGIN SELECT 1; END;", [S+'migration4.test.ts']),
 ("S37 verify accepts an older schema as current without allowStale", 'src/sqlite/index.ts', "(schema.ok || (!!opts.allowStale && pending.length > 0))", "(schema.ok || pending.length > 0)", [S+'migration4.test.ts']),
 ("S38 an edited migration is treated as merely pending", 'src/sqlite/index.ts', "schema.problems.every((x) => /^migration \\d+ not applied$/.test(x))", "schema.problems.some((x) => /^migration \\d+ not applied$/.test(x))", [S+'migration4.test.ts']),
 ("S39 upgrades bypass the rollback guard (migration 4 not counted as a write)", 'src/sqlite/index.ts', "if (rep.status === 'FRESH') { db.guard = guard; migrate(db); }", "if (rep.status === 'FRESH') { migrate(db); db.guard = guard; }", [S+'migration4.test.ts']),
 # ---------------- Batch 2.1: D-3 one signing-key rule ----------------
 ("S27 the library skips the signing-key rule", 'src/gateway.ts', "    validateSigningKey(opts.signingKey);", "", ['test/keys.test.ts']),
 ("S28 the CLI skips the signing-key rule", 'src/config.ts', "  if (problem) throw new Error(problem);", "", ['test/keys.test.ts']),
]
def run(m):
    name, f, old, new, tests = m
    d=f'/tmp/mutsq-{abs(hash(name))}'; shutil.rmtree(d, ignore_errors=True); shutil.copytree(SRC, d, symlinks=True, ignore=shutil.ignore_patterns('repro'))
    p=os.path.join(d,f); s=open(p).read()
    if old not in s: return (name, -9, 'PATTERN MISSING')
    open(p,'w').write(s.replace(old,new,1))
    env=dict(os.environ, AIF_ANCHOR_DIR=tempfile.mkdtemp(prefix='aif-mut-anchor-'))
    pr=subprocess.Popen(['node','--no-warnings','--test',*tests],cwd=d,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env,start_new_session=True)
    note=''
    try: out,_=pr.communicate(timeout=420)
    except subprocess.TimeoutExpired:                       # the mutant made the suite HANG (a failing multi-process test leaves workers behind)
        os.killpg(pr.pid, 9); out,_=pr.communicate(); note='(suite hung >420 s and was killed: counted as caught; see output)'
    subprocess.run(['pkill','-9','-f',d], capture_output=True)   # workers of this copy that outlived the run
    mm=re.findall(r'# fail (\d+)',out); n=int(mm[-1]) if mm else (1 if note else -1)
    if note: n=max(n,1)
    shutil.rmtree(d, ignore_errors=True); return (name, n, note)
with ThreadPoolExecutor(3) as ex: res=list(ex.map(run, MUTS))
bad=[]
for name,n,note in res:
    print(f"{'CAUGHT  ' if n>0 else 'SURVIVED'} ({n:>2} failing tests)  {name} {note}")
    if n<=0: bad.append(name)
print('\nmutants that survived:', bad or 'none')
# Batch 2.1 / D-4: these must be caught by the DETERMINISTIC tests alone (no timing-dependent race test involved)
DET=['S1','S3','S7','S29']
det=[(m[0],m[1],m[2],m[3],[S+'deterministic.test.ts'] if m[0].split()[0]!='S29' else [S+'rollback.test.ts']) for m in MUTS if m[0].split()[0] in DET]
with ThreadPoolExecutor(3) as ex: dres=list(ex.map(run, det))
print('\ndeterministic-only (D-4):')
for name,n,note in dres:
    print(f"{'CAUGHT  ' if n>0 else 'SURVIVED'} ({n:>2} failing tests)  {name.split()[0]} by deterministic tests only {note}")
    if n<=0: bad.append(name+' [deterministic]')
sys.exit(1 if bad else 0)
