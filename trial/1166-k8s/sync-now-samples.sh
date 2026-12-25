#!/usr/bin/env bash
# Item 3: "Sync now" starts at once while the autoSync CronJob has a long schedule, then with the default schedule.
source "$(dirname "$0")/lib.sh"
MODE=${1:?long|default}
WS=$(cat "$STATE/ws"); CID=$(cat "$STATE/cid")
if [[ "$MODE" == long ]]; then candidate_upgrade '0 0 1 1 *' > "$STATE/up-long.log" 2>&1; echo "upgrade to long schedule exit $?"; else candidate_upgrade '*/1 * * * *' > "$STATE/up-default.log" 2>&1; echo "upgrade to default schedule exit $?"; fi
K get cronjob "$REL-auto-sync" -o jsonpath='schedule={.spec.schedule} suspend={.spec.suspend}{"\n"}'
pf_start >/dev/null 2>&1 && api_login >/dev/null 2>&1 || { assert "item3-$MODE-api" 0 "no login"; exit 0; }
DELAYS=()
for i in 1 2 3 4 5; do
  REQ=$(api POST "/api/v1/workspaces/$WS/auto-sync/$CID/run")
  BODY=$(echo "$REQ" | api_body); CODE=$(echo "$REQ" | api_code)
  REQ_AT=$(echo "$BODY" | jq -r '.requested_at // empty'); GEN=$(echo "$BODY" | jq -r '.run_generation // empty')
  echo "sample $i HTTP $CODE: $BODY"
  [[ -n "$GEN" ]] || GEN=$(sql "SELECT max(generation) FROM auto_sync_runs WHERE config_id_snapshot='$CID'")
  ST=""
  for _ in $(seq 1 90); do
    ST=$(sql "SELECT status FROM auto_sync_runs WHERE config_id_snapshot='$CID' AND generation=$GEN" 2>/dev/null)
    [[ "$ST" == success || "$ST" == failed ]] && break; sleep 2
  done
  START=$(sql "SELECT extract(epoch FROM started_at) FROM auto_sync_runs WHERE config_id_snapshot='$CID' AND generation=$GEN")
  REQS=$(date -d "$REQ_AT" +%s.%N 2>/dev/null)
  D=$(delta "$REQS" "$START"); DELAYS+=("$D")
  echo "sample $i: generation=$GEN status=$ST requested_at=$REQ_AT delay=${D}s"
done
sql "SELECT generation, trigger, status FROM auto_sync_runs WHERE config_id_snapshot='$CID' ORDER BY generation DESC LIMIT 12"
OKD=$(awk -v d="${DELAYS[*]}" 'BEGIN{n=split(d,a," "); ok=(n>0); for(i=1;i<=n;i++) if(a[i]>10) ok=0; print ok}')
assert "item3-$MODE-sync-now-starts-at-once" "$([[ $OKD == 1 ]] && echo 1 || echo 0)" "delays (s): ${DELAYS[*]}"
if [[ "$MODE" == default ]]; then
  # The scheduled pass still runs: a run whose trigger is not manual must appear.
  for _ in $(seq 1 100); do
    S=$(sql "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$CID' AND trigger <> 'manual'")
    [[ "${S:-0}" -ge 1 ]] && break; sleep 3
  done
  assert item3-scheduled-run-still-happens "$([[ ${S:-0} -ge 1 ]] && echo 1 || echo 0)" "non-manual runs: ${S:-0}"
fi
pf_stop
