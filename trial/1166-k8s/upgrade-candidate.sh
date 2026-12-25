#!/usr/bin/env bash
# Item 2: helm upgrade from 0.23.0 to the candidate chart and images, data kept, six CronJobs still run.
source "$(dirname "$0")/lib.sh"
PODS_BEFORE=$(K get pods --no-headers | wc -l)
pf_start >/dev/null 2>&1 && api_login >/dev/null 2>&1
WS=$(cat "$STATE/ws" 2>/dev/null); CID=$(cat "$STATE/cid" 2>/dev/null)
RUNS_BEFORE=$(sql "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$CID'" 2>/dev/null || echo ?)
pf_stop
echo "pods before: $PODS_BEFORE; auto-sync runs before: $RUNS_BEFORE"
candidate_upgrade '*/1 * * * *'
rc=$?
assert item2-helm-upgrade "$([[ $rc == 0 ]] && echo 1 || echo 0)" "helm exit $rc"
K get deploy -o wide
K get pods -o wide
PODS_AFTER=$(K get pods --no-headers | wc -l)
echo "pods after: $PODS_AFTER"
K get deploy "$REL-auto-sync-requests" >/dev/null 2>&1 || K get deploy -o name
K rollout status "deploy/$REL-auto-sync-requests" --timeout=240s
assert item2-listener-ready "$([[ $(K get deploy "$REL-auto-sync-requests" -o jsonpath='{.status.readyReplicas}') == 1 ]] && echo 1 || echo 0)" "auto-sync-requests readyReplicas=$(K get deploy "$REL-auto-sync-requests" -o jsonpath='{.status.readyReplicas}')"
bash "$GITHUB_WORKSPACE/scripts/helm-smoke-verify.sh" "$CTX" > "$STATE/verify.log" 2>&1
vrc=$?
cat "$STATE/verify.log"
assert item2-six-cronjobs-and-deployments "$([[ $vrc == 0 ]] && echo 1 || echo 0)" "scripts/helm-smoke-verify.sh exit $vrc"
pf_start >/dev/null 2>&1 && api_login >/dev/null 2>&1
RUNS_AFTER=$(sql "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$CID'" 2>/dev/null || echo ?)
CFG_OK=$(api GET "/api/v1/workspaces/$WS/auto-sync" | api_code)
assert item2-data-kept "$([[ "$RUNS_AFTER" == "$RUNS_BEFORE" || "$RUNS_AFTER" -ge "$RUNS_BEFORE" ]] && [[ "$CFG_OK" == 200 ]] && echo 1 || echo 0)" "runs before=$RUNS_BEFORE after=$RUNS_AFTER, config list HTTP $CFG_OK"
note "pod count before=$PODS_BEFORE after=$PODS_AFTER"
pf_stop
