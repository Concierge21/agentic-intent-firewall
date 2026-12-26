#!/bin/bash
# The unchanged 60 cases of the 2026-12-23 audit with the payment rules of 2026-12-26 (Linux, root, ports 443/18600/18601). usage: rerun.sh default|vouched [results.json]
# The only difference to ../2026-12-23-execution-boundary/rerun.sh: the owner says what identifies a refund.
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd); export AIF_LAB_MODE=${1:?default or vouched} AIF_LAB=default; shift; export AIF_LAB_TICKETS=$(mktemp -d)
NODE_OPTIONS="--no-warnings --import $H/../2026-12-23-connector-host/swap.ts --import $H/lab.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
