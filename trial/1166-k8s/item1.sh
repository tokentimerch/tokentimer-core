#!/usr/bin/env bash
# Item 1: admin, workspace, auto-sync configuration and one asset on 0.23.0; "Sync now" waits for the CronJob.
source "$(dirname "$0")/lib.sh"
pf_start || { assert item1-port-forward 0 "no API"; exit 0; }
api_login; assert item1-login "$([[ $? == 0 ]] && echo 1 || echo 0)" "$(cat "$STATE/login.json" | head -c 200)"
WS_RAW=$(api POST /api/v1/workspaces '{"name":"Trial workspace"}'); echo "$WS_RAW" | api_body | head -c 400; echo
WS=$(echo "$WS_RAW" | api_body | jq -r '.id // .workspace.id // empty')
echo "$WS" > "$STATE/ws"
CFG_RAW=$(api POST "/api/v1/workspaces/$WS/auto-sync" '{"provider":"gitlab","name":"Trial GitLab","credentials":{"baseUrl":"http://tt1166-fake-gitlab.tokentimer.svc.cluster.local:443","token":"synthetic-provider-credential"},"scan_params":{"include":{"tokens":true,"keys":false},"filters":{"includePATs":true}}}')
echo "$CFG_RAW" | api_body | head -c 600; echo
CID=$(echo "$CFG_RAW" | api_body | jq -r '.id // .config.id // empty')
echo "$CID" > "$STATE/cid"
assert item1-config "$([[ -n $CID ]] && echo 1 || echo 0)" "config $CID HTTP $(echo "$CFG_RAW" | api_code)"
# Wait for the first scheduled pass to create the asset.
for _ in $(seq 1 30); do
  N=$(sql "SELECT count(*) FROM tokens WHERE workspace_id='$WS'" 2>/dev/null || echo 0)
  [[ "$N" -ge 1 ]] && break; sleep 10
done
assert item1-asset "$([[ ${N:-0} -ge 1 ]] && echo 1 || echo 0)" "tokens in workspace: ${N:-0}"
# Sync now on 0.23.0.
T0=$(now)
REQ_RAW=$(api POST "/api/v1/workspaces/$WS/auto-sync/$CID/run")
echo "Sync now on 0.23.0 -> $(echo "$REQ_RAW" | api_body)"
echo "Sync now HTTP $(echo "$REQ_RAW" | api_code)"
BEFORE=$(sql "SELECT COALESCE(max(generation),0) FROM auto_sync_runs WHERE config_id_snapshot='$CID'" 2>/dev/null || echo 0)
for _ in $(seq 1 150); do
  LAST=$(sql "SELECT extract(epoch FROM started_at)||' '||status FROM auto_sync_runs WHERE config_id_snapshot='$CID' AND generation > $BEFORE ORDER BY generation LIMIT 1" 2>/dev/null)
  [[ -n "$LAST" ]] && break; sleep 2
done
note "first run after request: $LAST"
if [[ -n "$LAST" ]]; then
  S=$(echo "$LAST" | awk '{print $1}')
  DELAY=$(delta "$T0" "$S")
  assert item1-waits-for-cronjob "$([[ $(awk -v d="$DELAY" 'BEGIN{print (d>=0)}') == 1 ]] && echo 1 || echo 0)" "start after request: ${DELAY}s (default schedule every minute)"
else
  assert item1-run "0" "no run appeared within 5 min"
fi
echo "0.23.0 run history:"; sql "SELECT generation, status, trigger FROM auto_sync_runs WHERE config_id_snapshot='$CID' ORDER BY generation" || true
pf_stop
