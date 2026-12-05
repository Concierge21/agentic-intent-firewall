#!/bin/sh
# Runs bench/latency-s2.ts with EXACTLY the Session 2 parameter matrix (unchanged benchmark, production defaults).
# usage: latency-matrix.sh <repo dir> <output .jsonl>
set -eu
R="$1"; OUT="$2"; : > "$OUT"
cd "$R"
echo "## commit $(git rev-parse HEAD) $(date -u +%FT%TZ)" >> "$OUT"
for spec in "memory 1 3000" "memory 8 3000" "memory 32 3000" "sqlite 1 2000" "sqlite 8 2000" "sqlite 32 2000" "sqlite-mp 8 1000"; do
  echo "## $spec" >> "$OUT"
  # shellcheck disable=SC2086
  node bench/latency-s2.ts $spec 2>>"$OUT.stderr" >> "$OUT"
done
