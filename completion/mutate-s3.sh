#!/usr/bin/env bash
# Session 3 mutation run. Each mutant disables or weakens ONE control. Part A re-runs the 26 Session 2 mutants (Session 2 test
# set + the Session 3 layer-isolation tests); part B adds mutants for every Session 3 control, each run against the test
# files that should catch it. KILLED = the test set fails; SURVIVED = it passes (then analysed in AIF_MUTATION_REPORT.md).
# Restores each file with `git checkout -- <file>`; needs a clean tree. Logs: $MUTLOG (default /tmp/mut3-<id>.log).
set -u
cd "${AIF_REPO:-$(dirname "$0")/../../repo/aif}"
git diff --quiet || { echo "tree not clean"; exit 2; }
L=${MUTLOG:-/tmp}
T="test/completion/*.test.ts test/enforcement.test.ts test/security/input-ai.test.ts test/executions.test.ts test/security/authz.test.ts test/session3/layer-isolation.test.ts"
run() { local id="$1" f="$2" sub="$3" tests="${4:-$T}"
  perl -0pi -e "$sub" "$f"
  if git diff --quiet -- "$f"; then echo "$id NOT-APPLIED"; return; fi
  if node --test --test-timeout=120000 $tests > "$L/mut3-$id.log" 2>&1; then echo "$id SURVIVED"; else echo "$id KILLED ($(grep -c '^not ok' "$L/mut3-$id.log") failing)"; fi
  git checkout -- "$f"; }
G=src/gateway.ts
# ---------------- part A: Session 2 mutants (unchanged substitutions)
# ---- Session 2 controls
run A-S17-contract-required $G "s/if \(!stored && this\.o\.requireIntentContract && !p\.simulation\)/if (false)/"
run A-S18-requestid-required $G "s/=== undefined && this\.o\.requireRequestId\) tighten/=== undefined \&\& false) tighten/"
run A-S19-contract-version $G "s/if \(rec\.sideEffecting && \(this\.backend\.intents\.getContract\(rec\.sessionId\)\?\.version\) !== claims\.cv\)/if (false)/"
run A-S20-principal $G "s/if \(!sess \|\| claims\.hp !== sess\.userId \|\| !principal/if (false \&\& (!sess || claims.hp !== sess.userId || !principal)/"
run A-S21-replay-agent-check $G "s/j\.state === 'COMPLETED' && j\.agentId === agent\.id && /j.state === 'COMPLETED' \&\& /"
run A-S22-agentfor-expiry $G "s/if \(this\.keyExpired\(a, this\.now\(\)\)\) throw/if (false) throw/"
run A-S23-class-floor $G "s/if \(floor && KIND_RANK\[spec\.kind\]/if (false \&\& floor \&\& KIND_RANK[spec.kind]/"
run A-S24-loosen-2nd-admin $G "s/if \(loosening\.length\) \{/if (false) {/"
run A-S25-attestation $G "s/return att > self \? att : self;/return self;/"
run A-S26-durable-counters src/containment.ts "s/return this\.#counters\.count\(agentId, 'call', '', now - MINUTE\) >= limit;/return false;/"
run A-S27-pii-write $G "s/if \(dlp\.hasPii && spec\.kind !== 'read' && !outbound && dp\.piiInWrites !== 'allow'\)/if (false)/"
run A-S28-org-terms $G "s/if \(orgTerms && spec\.kind !== 'read'\)/if (false)/"
run A-S29-term-redaction $G "s/const rt = redactTerms\(red\.value, this\.dlpPolicyOf\(org\)\.terms\);/const rt = { value: red.value, redacted: 0 };/"
run A-S30-checkpoint-truncation $G "s/if \(!head \|\| head\.seq < cp\.seq\) problems\.push/if (false) problems.push/"
run A-S31-checkpoint-signature $G "s/if \(typeof cp\?\.sig !== 'string' \|\| !safeEqual/if (false \&\& !safeEqual/"
run A-S32-mcp-scope $G "s/\.filter\(\(t\) => !s\.scopeTools\?\.length \|\| s\.scopeTools\.includes\(t\)\)/.filter(() => true)/"
run A-S33-verify-p2-effects src/provider/verify.ts "s/const dupOk = a\.ok && b\.ok && obs\.effects\(\) - e0 === 1 &&/const dupOk = a.ok \&\& b.ok \&\&/"
run A-S34-reconcile-p4-query $G "s/const q = ad\?\.queryOutcome && cls !== 'P4' \?/const q = ad?.queryOutcome ?/"
run A-S35-redaction-depth src/dlp.ts "s/if \(d > 16\) \{ bump\('DEPTH'\); return '\[REDACTED:DEPTH\]'; \}/if (d > 1e9) { bump('DEPTH'); return '[REDACTED:DEPTH]'; }/"
run A-S36-replay-same-op $G "s/j\.agentId === agent\.id && j\.opHash === opHash\(String\(req\.tool\), req\.args\) &&/j.agentId === agent.id \&\&/"
# ---- sample of 7.4 controls
run A-B01-token-replay $G "s/if \(rec\.state !== 'PENDING'\) return refuse\('TOKEN_REPLAYED'/if (false) return refuse('TOKEN_REPLAYED'/"
run A-B02-approval-cas $G "s/if \(insp\.approval && !this\.approvals\.consume\(insp\.approval\.id, orgId\)\)/if (false)/"
run A-B03-spend-limit $G "s/tighten\('BLOCK', 'DAILY_SPEND_LIMIT'/void ('BLOCK', 'DAILY_SPEND_LIMIT'/"
run A-B04-audit-hmac src/audit.ts "s/if \(!safeEqual\(sig, hmacHex\(this\.key, hash\)\)\) return/if (false) return/"
run A-B05-ssrf $G "s/if \(!chk\.ok\) tighten\('BLOCK', 'SSRF_BLOCKED'/if (false) tighten('BLOCK', 'SSRF_BLOCKED'/"
run A-B06-injection-block $G "s/if \(injectionSuspected && spec\.kind !== 'read'\) tighten\('BLOCK', 'INJECTION_SUSPECTED'/if (false) tighten('BLOCK', 'INJECTION_SUSPECTED'/"
# ---------------- part B: Session 3 controls
K=src/keyring.ts; KT=test/completion/keyring.test.ts
run K01-token-cross-purpose $K "s/if \(\!k \|\| k\.purpose \!== 'token'\) return \{ ok: false, reason: 'TOKEN_UNKNOWN_KEY' \}/if (!k) return { ok: false, reason: 'TOKEN_UNKNOWN_KEY' }/" $KT
run K02-token-revoked $K "s/if \(k\.status === 'revoked'\) return \{ ok: false, reason: 'TOKEN_KEY_REVOKED' \};//" $KT
run K03-token-overlap $K "s/if \(k\.status === 'retired' && now > \(k\.verifyUntil \?\? k\.signUntil\)\)/if (false)/" $KT
run K04-token-alg $K "s/if \(claims\?\.alg \!== undefined && claims\.alg \!== ALG\)/if (false)/" $KT
run K05-one-active-key $K "s/if \(act\.length \!== 1\) inconsistent/if (act.length < 1) inconsistent/" $KT
run K06-fingerprint $K "s/if \(fp \!== fingerprint\(k\.material\)\) inconsistent/if (false) inconsistent/" $KT
run K07-rotation-recovery $K "s/this\.f\.keys = this\.f\.keys\.filter\(\(k\) => \!\(k\.kid === j\.newKid && k\.status === 'pending'\)\);//" $KT
run K08-audit-revoked-after $K "s/if \(k\.status === 'revoked' && k\.revokedAt \!== undefined && ts >= k\.revokedAt\)/if (false)/" $KT
run K09-key-expiry $K "s/if \(this\.now\(\) >= k\.signUntil\) throw/if (false) throw/" $KT
run K10-fail-before-claim $G "s/      this\.kr\.assertCanSign\('token'\);\n//" $KT
run K11-legacy-downgrade $K "s/if \(\!this\.legacyOnly\) return \{ ok: false, reason: 'TOKEN_LEGACY_FORMAT_NOT_ACCEPTED' \};//" $KT
run K12-historic-purpose $K "s/if \(\!k \|\| k\.purpose \!== purpose \|\| k\.status === 'pending'\)/if (!k)/" $KT
D=src/dlp.ts; DT="test/session3/dlp-split-corpus.test.ts test/completion/dlp-corpus.test.ts test/session3/replay-redaction.test.ts"
run D01-split-off $D "s/  const sp = splitScan\(v\);\n  for/  const sp = { types: {} as Record<string, number> };\n  for/" "$DT"
run D02-split-redaction-off $D "s/const sp = depth === 0 \? splitScan\(v\) :/const sp = false ? splitScan(v) :/" "$DT"
run D03-minimal-runs $D "s/t0 = t; if \(has\(run\.slice\(1\)\) \|\| has\(run\.slice\(0, -1\)\)\) continue;/t0 = t;/" "$DT"
run D04-incomplete-bound $D "s/if \(incomplete\) types\.SPLIT_SCAN_INCOMPLETE = 1;//" "$DT"
run D05-card-prefix $D "s/luhn\(m\[0\]\) && CARD_PREFIX\.test/luhn(m[0]) || CARD_PREFIX.test/" "$DT"
run D06-replay-terms $G "s/result: redactTerms\(j\.outcome, this\.dlpPolicyOf\(agent\.orgId\)\.terms\)\.value,/result: j.outcome,/" "$DT"
run D07-stored-outcome-redacted $G "s/storableOutcome\(delivered\)/storableOutcome(result)/" "$DT"
E=src/egress.ts; ET=test/session3/egress.test.ts
run E01-allowlist $E "s/if \(\!hostAllowed\(host, o\.allowHosts\)\) throw/if (false) throw/" $ET
run E02-private-address $E "s/if \(bad\.length\) throw/if (false) throw/" $ET
run E03-pinning $E "s/lookup: \(_h: string, lo: any, cb[^\n]*\n//" $ET
run E04-redirect-revalidation $E "s/if \(res\.status >= 300 && res\.status < 400 && res\.headers\.location\)/if (false)/" $ET
run E05-scheme $E "s/if \(url\.protocol \!== 'https:' && url\.protocol \!== 'http:'\) throw/if (false) throw/" $ET
W=src/witness/witness.ts; A2=src/witness/anchor.ts; WT=test/session3/witness.test.ts
run W01-rollback-refusal $W "s/if \(last && cp\.seq < last\.subject\.seq\)/if (false)/" $WT
run W02-fork-refusal $W "s/if \(same\.subject\.hash === cp\.hash\) return \{ ok: true, receipt: this\.receipt\(same\), replay: true \};/return { ok: true, receipt: this.receipt(same), replay: true };/" $WT
run W03-receipt-key $W "s/if \(\!r \|\| typeof r\.sig \!== 'string' \|\| r\.witness \!== witnessId\(publicKeyPem\)\) return false;/if (!r) return false;/" $WT
run W04-truncation-check $A2 "s/if \(\!head \|\| head\.seq < e\.subject\.seq\) problems\.push/if (false) problems.push/" $WT
run W05-rewrite-check $A2 "s/else if \(bySeq\.get\(e\.subject\.seq\) \!== e\.subject\.hash\) problems\.push/else if (false) problems.push/" $WT
run W06-witness-log-chain $W "s/if \(e\.prev \!== prev\) problems\.push/if (false) problems.push/" $WT
M=src/mcp/gateway.ts; MT="test/session3/mcp-derived-ids.test.ts test/completion/mcp-gateway.test.ts"
run M01-derived-ids $M "s/const requestId = supplied \?\? derived;/const requestId = supplied ?? 'mcp.' + Math.random().toString(16).slice(2);/" "$MT"
run M02-derived-idempotency $M "s/idempotencyKey: idemSupplied \?\? \(supplied \? undefined : derived\)/idempotencyKey: idemSupplied/" "$MT"
CN=test/session3/criteria-negative.test.ts
run G01-delegation $G "s/if \(claimed\.length\) \{/if (false) {/" $CN
run G02-restore-agent-keys src/sqlite/index.ts "s/const agentKeysRevoked = db\.run\([^;]*;/const agentKeysRevoked = 0;/" $CN
run G03-adapter-breaker $G "s/>= this\.o\.adapterFailureThreshold\)/>= Infinity)/" $CN
run G04-notifier-retry src/notifier.ts "s/if \(i < this\.o\.attempts\) await/if (false) await/" $CN
run G05-notifier-honest src/notifier.ts "s/return \{ delivered: false, detail: \`NOT delivered after retries/return { delivered: true, detail: \`NOT delivered after retries/" $CN
