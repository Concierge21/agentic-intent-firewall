#!/bin/bash
# The 60 cases of the 2026-12-23 audit, connector host in place, with default-deny isolation (Linux, root, ports 443/18600/18601). usage: rerun.sh default|exception [results.json]
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd); export AIF_LAB=${1:?default or exception}; shift
NODE_OPTIONS="--no-warnings --import $H/../2026-12-23-connector-host/swap.ts --import $H/lab-isolation.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
