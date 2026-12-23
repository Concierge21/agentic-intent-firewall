#!/bin/bash
# Attacks 1 to 9 and case B2 against the shipped programs inside the boundary (Linux, root). usage: attacks.sh results.jsonl     one line for each attempt
set -euo pipefail; H=$(cd "$(dirname "$0")" && pwd); O=$(realpath -m "${1:?file for the results}"); [ ! -e "$O" ] || { echo "$O exists"; exit 2; }
cd "$H/../.."; AIF_EVIDENCE_FILE="$O" node --no-warnings --test test/boundary/boundary.test.ts | grep -E '^(not ok|# (tests|pass|fail|skipped))'
