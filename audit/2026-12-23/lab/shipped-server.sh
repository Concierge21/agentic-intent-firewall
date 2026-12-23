#!/bin/bash
# Audit: what the server that AIF actually ships (src/server-main.ts, also started by "npm start") does with an allowed request.
set -euo pipefail; REPO=$(cd "$(dirname "$0")/../../.." && pwd); W=$(mktemp -d /tmp/aif-shipped-XXXXXX)
node --no-warnings "$REPO/sandbox/provision.ts" init "$W/state" >/dev/null
AIF_DB_PATH="$W/state/aif.db" AIF_ANCHOR_DIR="$W/state/anchors" AIF_SIGNING_KEY_FILE="$W/state/signing.key" AIF_KEYRING_DIR="$W/state/keyring" AIF_HTTP_PORT=18655 node --no-warnings "$REPO/src/server-main.ts" 2>"$W/server.log" & P=$!; trap 'kill $P' EXIT
for i in $(seq 50); do curl -sf http://127.0.0.1:18655/v1/health >/dev/null && break; sleep 0.1; done
for t in '"get_customer","args":{"id":7}' '"bulk_update","args":{"ids":[1],"note":"x"}' '"delete_user","args":{"user_id":1}'; do
  curl -s -X POST http://127.0.0.1:18655/v1/agent/submit -H "authorization: Bearer $(cat "$W/state/agent.key")" -H 'content-type: application/json' -d "{\"sessionId\":\"$(cat "$W/state/session.id")\",\"requestId\":\"shipped-$RANDOM$RANDOM\",\"tool\":$t}" | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("data",d); print(sys.argv[1].split(",")[0], "->", d.get("decision"), d.get("status"), [f["code"] for f in d.get("findings",[])])' "$t"
done
