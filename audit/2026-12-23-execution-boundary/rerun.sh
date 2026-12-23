#!/bin/bash
# The unchanged 60 cases of the 2026-12-23 audit (Linux, root, ports 443/18600/18601). usage: rerun.sh default|vouched [results.json]
# default: nothing is written down in advance. vouched: the owner wrote down the four legitimate calls of the lab, word for word.
# The lab runs AIF WITHOUT its boundary, with the development exception, and reads the provider password under AIF's own account: B2 gets through there, today as before.
# The same attack against an installation inside the boundary: attacks.sh.
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd); export AIF_LAB_MODE=${1:?default or vouched} AIF_LAB=default; shift; export AIF_LAB_TICKETS=$(mktemp -d)
NODE_OPTIONS="--no-warnings --import $H/../2026-12-23-connector-host/swap.ts --import $H/lab.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
