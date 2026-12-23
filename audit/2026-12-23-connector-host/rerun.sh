#!/bin/bash
# Repeats the 60 cases of the 2026-12-23 audit with the connector host in place (Linux, root, ports 443/18600/18601).
set -uo pipefail; H=$(cd "$(dirname "$0")" && pwd)
NODE_OPTIONS="--no-warnings --import $H/swap.ts" node "$H/../2026-12-23/lab/run.ts" "$@"
