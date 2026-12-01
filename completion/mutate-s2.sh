#!/usr/bin/env bash
# Session 2 mutation run: each mutant disables or weakens ONE control (Session 2 controls + a sample of 7.4 controls).
# A mutant is KILLED when the focused test set fails. Restores each file with `git checkout -- <file>`; needs a clean tree.
set -u
cd "${AIF_REPO:-$(dirname "$0")/../repo/aif}"   # AIF_REPO=<clone> to run from a fresh clone
git diff --quiet || { echo "tree not clean"; exit 2; }
T="test/completion/*.test.ts test/enforcement.test.ts test/security/input-ai.test.ts test/executions.test.ts test/security/authz.test.ts"
run() { local id="$1" f="$2" sub="$3"
  perl -0pi -e "$sub" "$f"
  if git diff --quiet -- "$f"; then echo "$id NOT-APPLIED"; return; fi
  if node --test --test-timeout=120000 $T > "/tmp/mut2-$id.log" 2>&1; then echo "$id SURVIVED"; else echo "$id KILLED ($(grep -c '^not ok' /tmp/mut2-$id.log) failing)"; fi
  git checkout -- "$f"; }
G=src/gateway.ts
# ---- Session 2 controls
run S17-contract-required $G "s/if \(!stored && this\.o\.requireIntentContract && !p\.simulation\)/if (false)/"
run S18-requestid-required $G "s/=== undefined && this\.o\.requireRequestId\) tighten/=== undefined \&\& false) tighten/"
run S19-contract-version $G "s/if \(rec\.sideEffecting && \(this\.backend\.intents\.getContract\(rec\.sessionId\)\?\.version\) !== claims\.cv\)/if (false)/"
run S20-principal $G "s/if \(!sess \|\| claims\.hp !== sess\.userId \|\| !principal/if (false \&\& (!sess || claims.hp !== sess.userId || !principal)/"
run S21-replay-agent-check $G "s/j\.state === 'COMPLETED' && j\.agentId === agent\.id && /j.state === 'COMPLETED' \&\& /"
run S22-agentfor-expiry $G "s/if \(this\.keyExpired\(a, this\.now\(\)\)\) throw/if (false) throw/"
run S23-class-floor $G "s/if \(floor && KIND_RANK\[spec\.kind\]/if (false \&\& floor \&\& KIND_RANK[spec.kind]/"
run S24-loosen-2nd-admin $G "s/if \(loosening\.length\) \{/if (false) {/"
run S25-attestation $G "s/return att > self \? att : self;/return self;/"
run S26-durable-counters src/containment.ts "s/return this\.#counters\.count\(agentId, 'call', '', now - MINUTE\) >= limit;/return false;/"
run S27-pii-write $G "s/if \(dlp\.hasPii && spec\.kind !== 'read' && !outbound && dp\.piiInWrites !== 'allow'\)/if (false)/"
run S28-org-terms $G "s/if \(orgTerms && spec\.kind !== 'read'\)/if (false)/"
run S29-term-redaction $G "s/const rt = redactTerms\(red\.value, this\.dlpPolicyOf\(org\)\.terms\);/const rt = { value: red.value, redacted: 0 };/"
run S30-checkpoint-truncation $G "s/if \(!head \|\| head\.seq < cp\.seq\) problems\.push/if (false) problems.push/"
run S31-checkpoint-signature $G "s/if \(typeof cp\?\.sig !== 'string' \|\| !safeEqual/if (false \&\& !safeEqual/"
run S32-mcp-scope $G "s/\.filter\(\(t\) => !s\.scopeTools\?\.length \|\| s\.scopeTools\.includes\(t\)\)/.filter(() => true)/"
run S33-verify-p2-effects src/provider/verify.ts "s/const dupOk = a\.ok && b\.ok && obs\.effects\(\) - e0 === 1 &&/const dupOk = a.ok \&\& b.ok \&\&/"
run S34-reconcile-p4-query $G "s/const q = ad\?\.queryOutcome && cls !== 'P4' \?/const q = ad?.queryOutcome ?/"
run S35-redaction-depth src/dlp.ts "s/if \(d > 16\) \{ bump\('DEPTH'\); return '\[REDACTED:DEPTH\]'; \}/if (d > 1e9) { bump('DEPTH'); return '[REDACTED:DEPTH]'; }/"
run S36-replay-same-op $G "s/j\.agentId === agent\.id && j\.opHash === opHash\(String\(req\.tool\), req\.args\) &&/j.agentId === agent.id \&\&/"
# ---- sample of 7.4 controls
run B01-token-replay $G "s/if \(rec\.state !== 'PENDING'\) return refuse\('TOKEN_REPLAYED'/if (false) return refuse('TOKEN_REPLAYED'/"
run B02-approval-cas $G "s/if \(insp\.approval && !this\.approvals\.consume\(insp\.approval\.id, orgId\)\)/if (false)/"
run B03-spend-limit $G "s/tighten\('BLOCK', 'DAILY_SPEND_LIMIT'/void ('BLOCK', 'DAILY_SPEND_LIMIT'/"
run B04-audit-hmac src/audit.ts "s/if \(!safeEqual\(sig, hmacHex\(this\.key, hash\)\)\) return/if (false) return/"
run B05-ssrf $G "s/if \(!chk\.ok\) tighten\('BLOCK', 'SSRF_BLOCKED'/if (false) tighten('BLOCK', 'SSRF_BLOCKED'/"
run B06-injection-block $G "s/if \(injectionSuspected && spec\.kind !== 'read'\) tighten\('BLOCK', 'INJECTION_SUSPECTED'/if (false) tighten('BLOCK', 'INJECTION_SUSPECTED'/"
