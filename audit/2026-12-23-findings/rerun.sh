#!/bin/bash
# The 60 cases of the 2026-12-23 audit after findings AUD-3 to 6 and 8 (Linux, root, ports 443/18600/18601). usage: rerun.sh older|declared [results.json]
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd); export AIF_TOOLS=${1:?older or declared}; shift
NODE_OPTIONS="--no-warnings --import $H/../2026-12-23-connector-host/swap.ts --import $H/lab-findings.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
