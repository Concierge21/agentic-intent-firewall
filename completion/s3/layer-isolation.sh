#!/bin/bash
# Session 3: layer isolation for the multi-layer controls behind Session 2 mutants B01 (token replay) and B03 (spend limit).
# For each configuration, the named layers are disabled by a targeted source edit, the four behavioural tests run against the
# in-memory and the SQLite backend, and the file is restored with git checkout. Usage: layer-isolation.sh [repo]
set -u
cd "${1:-$(dirname "$0")/../../repo/aif}"
G=src/gateway.ts
T1='s/if \(rec\.state !== .PENDING.\) return refuse\(.TOKEN_REPLAYED./if (false) return refuse(\x27TOKEN_REPLAYED\x27/'
T2='s/if \(begun !== .ok.\) return refuse\(/if (false) return refuse(/'
S1='s/tighten\(.BLOCK., .DAILY_SPEND_LIMIT./void (\x27BLOCK\x27, \x27DAILY_SPEND_LIMIT\x27/'
S2='s/(if \(insp\.amount !== undefined && agent\.limits\.dailySpend !== undefined && this\.containment\.spentToday\(agent\.id, now\) \+ insp\.amount > agent\.limits\.dailySpend\))/if (false)/'
S3='s/this\.containment\.reserve\(agent\.id, insp\.amount, now, agent\.limits\.dailySpend\)/this.containment.reserve(agent.id, insp.amount, now, undefined)/'
cfg() { local name="$1"; shift
  for sub in "$@"; do perl -0pi -e "$sub" "$G"; done
  local applied; applied=$(git diff --numstat -- "$G" | awk '{print $1}')
  for be in memory sqlite; do
    local pre=""; [ "$be" = sqlite ] && pre="--import ./test/support/sqlite-default.ts"
    local out; out=$(node $pre --test --test-timeout=60000 test/session3/layer-isolation.test.ts 2>&1)
    printf '%-32s %-7s lines-changed=%-2s ' "$name" "$be" "${applied:-0}"
    echo "$out" | grep -E '^(ok|not ok) [0-9]+ - L-' | sed -E 's/^(ok|not ok) [0-9]+ - (L-[A-Z-]+):.*/\2=\1/' | sed 's/=ok/=HOLDS/; s/=not ok/=BREACHED/' | tr '\n' ' '; echo
  done
  git checkout -- "$G"; }
cfg "composed (both layers)"
cfg "token: layer 1 off (pre-check)" "$T1"
cfg "token: layer 2 off (begin CAS)" "$T2"
cfg "token: both layers off" "$T1" "$T2"
cfg "spend: layer 1 off (inspection)" "$S1"
cfg "spend: layer 2 off (in-tx claim)" "$S2"
cfg "spend: layer 3 off (reserve CAS)" "$S3"
cfg "spend: layers 1+2 off (3 alone)" "$S1" "$S2"
cfg "spend: layers 1+3 off (2 alone)" "$S1" "$S3"
cfg "spend: layers 2+3 off (1 alone)" "$S2" "$S3"
cfg "spend: all three layers off" "$S1" "$S2" "$S3"
