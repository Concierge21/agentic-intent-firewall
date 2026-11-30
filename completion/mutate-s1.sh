#!/usr/bin/env bash
# Session 1 mutation check: each mutant disables or weakens ONE new control; the focused tests must FAIL.
# Runs in the repo working tree, restores each file with `git checkout -- <file>` (the tree must be clean before).
set -u
cd "$(dirname "$0")/../repo/aif"
git diff --quiet || { echo "tree not clean"; exit 2; }
T="test/completion/gateway-hardening.test.ts test/security/input-ai.test.ts"
run() { # id file perl-substitution
  local id="$1" f="$2" sub="$3"
  perl -0pi -e "$sub" "$f"
  if git diff --quiet -- "$f"; then echo "$id NOT-APPLIED"; return; fi
  if node --test $T > "/tmp/mut-$id.log" 2>&1; then echo "$id SURVIVED (tests passed)"; else echo "$id KILLED ($(grep -c '^not ok' /tmp/mut-$id.log) failing)"; fi
  git checkout -- "$f"
}
run M1-record-binding src/gateway.ts 's/if \(rec\.tool !== claims\.tool \|\| rec\.argsHash !== claims\.argsHash/if (false \&\& rec.tool !== claims.tool || false \&\& rec.argsHash !== claims.argsHash/'
run M2-taint-gate src/gateway.ts "s/else if \(tainted && spec\.kind !== 'read'\)/else if (false)/"
run M3-untrusted-default src/gateway.ts "s/if \(spec\.outputTrust !== 'TRUSTED_SYSTEM' && spec\.outputTrust !== 'OWNER'\)/if (spec.outputTrust === 'UNTRUSTED_EXTERNAL')/"
run M4-dest-deny src/gateway.ts "s/if \(offList\.length\) tighten/if (false) tighten/"
run M5-secret-floor src/gateway.ts "s/if \(dlp\.hasSecrets && spec\.kind !== 'read'\)/if (dlp.hasSecrets \&\& outbound)/"
run M6-encoded src/gateway.ts "s/if \(dlp\.encoded && spec\.kind !== 'read'\)/if (false)/"
run M7-redaction src/gateway.ts "s/if \(spec\.resultRedaction !== 'none'\)/if (false)/"
run M8-dispatch-cas src/gateway.ts "s/if \(!d\.ok\) throw new DispatchRefused\(d\.code\);/void d;/"
run M9-journal-lookup src/gateway.ts "s/const j = this\.backend\.intents\.journal\.get\(agent\.orgId, p\.requestId\);/const j = undefined as any;/"
run M10-contract-check src/gateway.ts "s/for \(const d of ck\.deviations\) tighten/for (const d of [] as any[]) tighten/"
run M11-cumulative-in-tx src/gateway.ts "s/if \(ck\.deviations\.length\) return fail/if (false) return fail/"
run M12-key-ttl src/gateway.ts "s/return a\.keyIssuedAt !== undefined && now - a\.keyIssuedAt > this\.o\.agentKeyTtlMs;/return false;/"
run M13-provider-class src/gateway.ts "s/if \(!pp\.allowAutomatic\) tighten/if (false) tighten/"
run M14-normalize-confusables src/normalize.ts "s/\.replace\(CONF_RE, \(c\) => CONFUSABLES\[c\] \?\? c\)//"
run M15-decode src/normalize.ts "s/for \(const d1 of decodeSegments\(s\)\)/for (const d1 of [] as string[])/"
run M16-ml-signals src/injection.ts "s/\\['override-instructions-ml', \\//['override-instructions-ml', \\/(?!)/"
