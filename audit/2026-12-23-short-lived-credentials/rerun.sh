#!/bin/bash
# The 60 cases of the 2026-12-23 audit with short-lived credentials (Linux, root, ports 443/18600/18601). usage: rerun.sh default|vouched [results.json]
# default: the owner says nothing about what the agent reads without AIF. vouched: the owner says it is harmless (in case P4 that is false).
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd); export AIF_LAB=${1:?default or vouched}; shift; export AIF_LAB_TICKETS=$(mktemp -d)
NODE_OPTIONS="--no-warnings --import $H/../2026-12-23-connector-host/swap.ts --import $H/lab.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
