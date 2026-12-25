#!/usr/bin/env bash
# Full Compose trial on synthetic data: the published 0.23.0 stack first, then
# the candidate built from this checkout, with the checks for items 1b to 7.
# Every check is written to assertions.txt as PASS, FAIL or INFO. The script
# keeps going after a failed check so that one run gives the most evidence.
set -uo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
W="${RUNNER_TEMP:-/tmp}/tt1166-compose"
EV="$W/evidence"
INSTALL="$W/install/deploy/compose"
ENVF="$INSTALL/.env"
PROJECT=tt1166-compose
API=http://localhost:4000
BASE_TAG=0.23.0
CAND_TAG=candidate
REG=127.0.0.1:5000
MOCK_NAME=tt1166-compose-gitlab-mock
MOCK_URL="http://${MOCK_NAME}:8099"
MOCK_CTL=http://127.0.0.1:8099
WORKER=tokentimer-worker-auto-sync
JAR="$W/cookies.txt"
DB_USER=tokentimer
DB_NAME=tokentimer
DEFAULT_CRON='*/1 * * * *'
LONG_CRON='*/5 * * * *'

mkdir -p "$W/install" "$EV"
: > "$EV/assertions.txt"
ADMIN_EMAIL=admin@example.test
ADMIN_PASSWORD="Trial-$(openssl rand -hex 12)-Aa1!"
echo "::add-mask::$ADMIN_PASSWORD"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
step() { printf '\n==================== %s ====================\n' "$*"; }
ms() { date +%s%3N; }
record() { printf '%s | %s | %s\n' "$1" "$2" "$3" | tee -a "$EV/assertions.txt"; }
dc() { (cd "$INSTALL" && docker compose -f docker-compose.yml -f docker-compose.images.yml "$@"); }
dcmix() { local ov="$1"; shift; (cd "$INSTALL" && docker compose -f docker-compose.yml -f docker-compose.images.yml -f "$ov" "$@"); }
psql_q() { dc exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -At -c "$1"; }
setenv() {
  sed -i -E "/^#?[[:space:]]*$1=/d" "$ENVF"
  printf '%s=%s\n' "$1" "$2" >> "$ENVF"
}

wait_stack() { # seconds
  local deadline=$(( $(date +%s) + $1 )) out=""
  while (( $(date +%s) < deadline )); do
    out="$(dc ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}' 2>/dev/null || true)"
    if awk -F'|' '
      $1=="migrations" { if ($2!="exited" || $4!="0") bad=1; next }
      { if ($2!="running" || ($3!="" && $3!="healthy")) bad=1 }
      END { exit bad }' <<<"$out"; then
      printf '%s\n' "$out" > "$EV/ps-$LABEL.txt"
      return 0
    fi
    sleep 10
  done
  printf '%s\n' "$out" > "$EV/ps-$LABEL-UNHEALTHY.txt"
  dc logs --no-color --tail 300 > "$EV/logs-$LABEL-UNHEALTHY.txt" 2>&1 || true
  return 1
}

# ---- API helpers. req prints the body, then the HTTP status on the last line.
csrf() { curl -fsS -c "$JAR" -b "$JAR" "$API/api/csrf-token" | jq -r .csrfToken; }
req() { # method path [json]
  local method="$1" path="$2" body="${3:-}" token
  token="$(csrf)"
  if [ "$method" = GET ]; then
    curl -sS -c "$JAR" -b "$JAR" -w '\n%{http_code}' "$API$path"
  else
    curl -sS -c "$JAR" -b "$JAR" -H 'Content-Type: application/json' -H "x-csrf-token: $token" \
      -X "$method" --data "${body:-"{}"}" -w '\n%{http_code}' "$API$path"
  fi
}
code() { tail -1; }
bod() { sed '$d'; }

login() {
  rm -f "$JAR"
  local token; token="$(csrf)"
  curl -sS -c "$JAR" -b "$JAR" -H 'Content-Type: application/json' -H "x-csrf-token: $token" -X POST \
    --data "$(jq -n --arg e "$ADMIN_EMAIL" --arg p "$ADMIN_PASSWORD" '{email:$e,password:$p}')" \
    -w '\n%{http_code}\n' "$API/auth/login" | tail -1
}

mkcfg() { # workspace name token scan_params cleanup -> prints the configuration id
  local resp
  resp="$(req POST "/api/v1/workspaces/$1/auto-sync" "$(jq -n --arg n "$2" --arg t "$3" --arg u "$MOCK_URL" \
    --argjson s "$4" --argjson c "$5" '{provider:"gitlab",name:$n,credentials:{baseUrl:$u,token:$t},
    scan_params:$s,frequency:"daily",schedule_time:"03:00",schedule_tz:"UTC",cleanup_obsolete:$c}')")"
  echo "config $2 http=$(code <<<"$resp")" >> "$EV/config-create.txt"
  bod <<<"$resp" | jq -r '.id // empty'
}

# Waits until the newest run of a configuration is no longer running.
wait_run_done() { # cfg
  local st="" i
  for i in $(seq 1 180); do
    st="$(psql_q "SELECT status FROM auto_sync_runs WHERE config_id_snapshot='$1' ORDER BY generation DESC LIMIT 1" 2>/dev/null || true)"
    if [ -n "$st" ] && [ "$st" != running ]; then echo "$st"; return 0; fi
    sleep 2
  done
  echo "${st:-none}"
  return 1
}

run_count() { psql_q "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$1'" 2>/dev/null || echo 0; }

# Waits until a run newer than the count taken before the request exists, then until it ends.
await_new_run() { # cfg previous_count -> prints the final status
  local i
  for i in $(seq 1 150); do
    if [ "$(run_count "$1")" -gt "$2" ]; then wait_run_done "$1"; return 0; fi
    sleep 2
  done
  echo "NO_NEW_RUN"
  return 1
}

# Sync now through the API, then wait for the run it creates.
run_now() { # cfg ws -> prints the final status
  local prev
  prev="$(run_count "$1")"
  req POST "/api/v1/workspaces/$2/auto-sync/$1/run" '{}' > /dev/null
  await_new_run "$1" "$prev"
}

# Sync now, then the start time of the run that it created (database clock).
sync_sample() { # tag cfg ws
  local tag="$1" cfg="$2" ws="$3" t0 resp rc line started="" sms sst done_st
  t0="$(ms)"
  resp="$(req POST "/api/v1/workspaces/$ws/auto-sync/$cfg/run" '{}')"
  rc="$(code <<<"$resp")"
  for _ in $(seq 1 150); do
    line="$(psql_q "SELECT floor(extract(epoch from started_at)*1000)::bigint||'|'||status FROM auto_sync_runs WHERE config_id_snapshot='$cfg' AND started_at >= to_timestamp($t0/1000.0) ORDER BY generation LIMIT 1" 2>/dev/null || true)"
    if [ -n "$line" ]; then started="$line"; break; fi
    sleep 1
  done
  if [ -n "$started" ]; then
    IFS='|' read -r sms sst <<<"$started"
    done_st="$(wait_run_done "$cfg")"
    echo "$tag http=$rc delay_ms=$((sms - t0)) run_status=$done_st" | tee -a "$EV/delays.txt"
  else
    echo "$tag http=$rc delay_ms=NO_RUN_STARTED" | tee -a "$EV/delays.txt"
  fi
}

# Scheduled pass: make the configuration due now and measure when its run starts.
sched_sample() { # tag cfg
  local tag="$1" cfg="$2" t0 line="" tr
  t0="$(psql_q "UPDATE auto_sync_configs SET next_sync_at = now() - interval '1 second' WHERE id='$cfg' RETURNING floor(extract(epoch from now())*1000)::bigint")"
  for _ in $(seq 1 150); do
    line="$(psql_q "SELECT floor(extract(epoch from started_at)*1000)::bigint||'|'||status||'|'||\"trigger\" FROM auto_sync_runs WHERE config_id_snapshot='$cfg' AND started_at >= to_timestamp($t0/1000.0) ORDER BY generation LIMIT 1" 2>/dev/null || true)"
    [ -n "$line" ] && break
    sleep 1
  done
  if [ -n "$line" ]; then
    IFS='|' read -r sms sst tr <<<"$line"
    echo "$tag scheduled_delay_ms=$((sms - t0)) run_status=$sst trigger=$tr" | tee -a "$EV/delays.txt"
  else
    echo "$tag scheduled_delay_ms=NO_RUN_STARTED" | tee -a "$EV/delays.txt"
  fi
}

restart_counts() { # tag
  docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}}' | while read -r n; do
    echo "$1 $n restarts=$(docker inspect -f '{{.RestartCount}}' "$n") state=$(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' "$n")"
  done | tee -a "$EV/restarts.txt"
}

snap() { # name: the auto-sync tables, without credentials and lease fields
  psql_q "SELECT (to_jsonb(c)-'credentials_encrypted'-'lease_owner'-'lease_until')::text FROM auto_sync_configs c ORDER BY 1" > "$EV/snap-$1-configs.txt"
  psql_q "SELECT to_jsonb(t)::text FROM tokens t ORDER BY 1" > "$EV/snap-$1-tokens.txt"
  psql_q "SELECT to_jsonb(r)::text FROM auto_sync_runs r ORDER BY 1" > "$EV/snap-$1-runs.txt"
}

# Stop worker-auto-sync while a slow run is in progress, then bring it back.
stop_test() { # tag cfg ws
  local tag="$1" cfg="$2" ws="$3" st="" t0 t1 ec i
  req POST "/api/v1/workspaces/$ws/auto-sync/$cfg/run" '{}' | code > /dev/null
  for i in $(seq 1 60); do
    st="$(psql_q "SELECT status FROM auto_sync_runs WHERE config_id_snapshot='$cfg' ORDER BY generation DESC LIMIT 1" 2>/dev/null || true)"
    [ "$st" = running ] && break
    sleep 1
  done
  echo "$tag status before stop: ${st:-none}" | tee -a "$EV/stop.txt"
  t0="$(ms)"
  dc stop worker-auto-sync >> "$EV/stop.txt" 2>&1
  t1="$(ms)"
  ec="$(docker inspect -f 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' "$WORKER")"
  echo "$tag stop_ms=$((t1 - t0)) container $ec (Compose default grace: 10 s)" | tee -a "$EV/stop.txt"
  echo "$tag run row right after stop:" >> "$EV/stop.txt"
  psql_q "SELECT status, started_at, finished_at, lease_until, error_text FROM auto_sync_runs WHERE config_id_snapshot='$cfg' ORDER BY generation DESC LIMIT 1" >> "$EV/stop.txt"
  sleep 45
  echo "$tag run row 45 s after stop:" >> "$EV/stop.txt"
  psql_q "SELECT status, started_at, finished_at, lease_until, error_text FROM auto_sync_runs WHERE config_id_snapshot='$cfg' ORDER BY generation DESC LIMIT 1" >> "$EV/stop.txt"
  dc up -d worker-auto-sync >> "$EV/stop.txt" 2>&1
  wait_stack 600
  sleep 120
  echo "$tag run row 2 min after worker restart:" >> "$EV/stop.txt"
  psql_q "SELECT generation, status, started_at, finished_at, error_text FROM auto_sync_runs WHERE config_id_snapshot='$cfg' ORDER BY generation" >> "$EV/stop.txt"
}

pg_restart_test() { # tag cfg ws
  local tag="$1" t0 t1
  t0="$(ms)"
  dc restart postgres >> "$EV/pg-restart.txt" 2>&1
  t1="$(ms)"
  echo "$tag postgres restart_ms=$((t1 - t0))" | tee -a "$EV/pg-restart.txt"
  LABEL="$tag-after-pg-restart" wait_stack 600
  restart_counts "$tag-after-pg-restart"
  sync_sample "$tag-pg-sync-now" "$2" "$3"
  sched_sample "$tag-pg-scheduled" "$2"
}

resources() { # tag: three samples, 20 s apart, then PostgreSQL connections
  local tag="$1" i
  for i in 1 2 3; do
    docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' \
      $(docker ps --filter "label=com.docker.compose.project=$PROJECT" -q) | sed "s/^/$tag /" >> "$EV/resources.txt"
    sleep 20
  done
  psql_q "SELECT coalesce(application_name,'-')||' '||coalesce(state,'-')||' '||count(*) FROM pg_stat_activity WHERE datname='$DB_NAME' GROUP BY application_name, state ORDER BY 1" \
    | sed "s/^/$tag pg /" | tee -a "$EV/resources.txt"
}

mixed_override() { # file service image
  printf 'services:\n  %s:\n    image: %s\n' "$2" "$3" > "$INSTALL/$1"
}

# ================================================================ 0.23.0
step "P0 install published $BASE_TAG"
LABEL=install-0.23.0
git -C "$SRC" archive "v$BASE_TAG" deploy/compose | tar -x -C "$W/install"
cp "$INSTALL/.env.example" "$ENVF"
setenv COMPOSE_PROJECT_NAME "$PROJECT"
setenv TT_IMAGE_TAG "$BASE_TAG"
setenv DB_PASSWORD "$(openssl rand -hex 16)"
setenv SESSION_SECRET "$(openssl rand -hex 32)"
setenv WORKER_API_KEY "$(openssl rand -hex 32)"
setenv CERTOPS_SIGNING_ENCRYPTION_KEY "$(openssl rand -hex 32)"
setenv CERTOPS_REGISTRATION_ENCRYPTION_KEY "$(openssl rand -hex 32)"
setenv ADMIN_EMAIL "$ADMIN_EMAIL"
setenv ADMIN_PASSWORD "$ADMIN_PASSWORD"
setenv APP_URL "http://localhost:4000"
setenv SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE "true"
# Trial-only: the synthetic provider runs on a private Docker address, which the default guard blocks.
setenv INTEGRATION_ALLOW_PRIVATE_IPS "true"
setenv WORKER_AUTO_SYNC_CRON "$DEFAULT_CRON"
dc pull > "$EV/pull-$BASE_TAG.txt" 2>&1
dc up -d --no-build > "$EV/up-$BASE_TAG.txt" 2>&1
if wait_stack 900; then record "1-install-$BASE_TAG" PASS "all services healthy, migrations exit 0"; else record "1-install-$BASE_TAG" FAIL "stack not healthy"; fi
dc logs --no-color --tail 120 migrations api > "$EV/logs-migrations-api-$BASE_TAG.txt" 2>&1 || true
docker run -d --name "$MOCK_NAME" --network tokentimer-network -p 127.0.0.1:8099:8099 \
  -v "$SRC/scripts/trial-1166/compose:/mock:ro" python:3.12-alpine python /mock/synthetic-gitlab.py >/dev/null

step "P1 admin, two workspaces, configurations, activation"
login | tee "$EV/login-$BASE_TAG.txt"
WS1="$(req POST /api/v1/workspaces '{"name":"Trial one"}' | bod | jq -r '.id // empty')"
WS2="$(req POST /api/v1/workspaces '{"name":"Trial two"}' | bod | jq -r '.id // empty')"
echo "workspaces $WS1 $WS2" | tee -a "$EV/config-create.txt"
req POST /api/v1/admin/auto-sync/activation '{"workers_drained":true,"worker_image_verified":true}' | tee "$EV/activation-$BASE_TAG.txt" | code
CFG_DAILY="$(mkcfg "$WS1" daily good-token '{}' false)"
CFG_DISABLED="$(mkcfg "$WS1" disabled good-token '{}' false)"
CFG_FILTERED="$(mkcfg "$WS2" filtered good-token '{"filterRules":[{"field":"name","action":"exclude","matchType":"exact","value":"skip-me"}]}' true)"
CFG_FAILING="$(mkcfg "$WS2" failing bad-token '{}' false)"
CFG_SLOW="$(mkcfg "$WS2" slow slow-token '{}' false)"
echo "ids daily=$CFG_DAILY disabled=$CFG_DISABLED filtered=$CFG_FILTERED failing=$CFG_FAILING slow=$CFG_SLOW" | tee -a "$EV/config-create.txt"
psql_q "UPDATE auto_sync_configs SET enabled = FALSE WHERE id = '$CFG_DISABLED'" > /dev/null
[ -n "$CFG_DAILY$CFG_FILTERED$CFG_FAILING$CFG_SLOW" ] && record "1b-configs-created" PASS "five configurations created" || record "1b-configs-created" FAIL "a configuration was not created"

step "P2 first runs on $BASE_TAG"
S="$(run_now "$CFG_DAILY" "$WS1")"; record "1b-daily-$BASE_TAG" "$([ "$S" = completed ] && echo PASS || echo FAIL)" "status=$S"
S="$(run_now "$CFG_FILTERED" "$WS2")"; record "2b-filtered-$BASE_TAG" "$([ "$S" = completed ] && echo PASS || echo FAIL)" "status=$S (skip-me must be excluded)"
S="$(run_now "$CFG_FAILING" "$WS2")"; record "1b-failing-$BASE_TAG" "$([ "$S" = failed ] && echo PASS || echo FAIL)" "status=$S (expected failed)"
DRC="$(req POST "/api/v1/workspaces/$WS1/auto-sync/$CFG_DISABLED/run" '{}' | code)"
DRUNS="$(psql_q "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$CFG_DISABLED'")"
record "2b-disabled-$BASE_TAG" "$([ "$DRC" = 404 ] && [ "$DRUNS" = 0 ] && echo PASS || echo FAIL)" "sync-now http=$DRC runs=$DRUNS"
psql_q "SELECT connection_key, last_sync_error FROM auto_sync_configs" | tee "$EV/config-errors-$BASE_TAG.txt" > /dev/null
snap S0-$BASE_TAG
echo "tokens before revoke: $(psql_q "SELECT string_agg(coalesce(to_jsonb(t)->>'name','?'), ',' ORDER BY 1) FROM tokens t WHERE workspace_id='$WS2'")" | tee -a "$EV/cleanup.txt"

step "P2b cleanup of an obsolete asset on $BASE_TAG"
curl -fsS "$MOCK_CTL/control/revoke/43" >> "$EV/cleanup.txt" 2>&1
run_now "$CFG_FILTERED" "$WS2" > /dev/null
AFTER="$(psql_q "SELECT string_agg(coalesce(to_jsonb(t)->>'name','?'), ',' ORDER BY 1) FROM tokens t WHERE workspace_id='$WS2'")"
echo "tokens after revoke of token 43: $AFTER" | tee -a "$EV/cleanup.txt"
case "$AFTER" in *"CI reader"*) record "2b-cleanup-$BASE_TAG" FAIL "revoked token still present: $AFTER" ;;
  *) record "2b-cleanup-$BASE_TAG" PASS "revoked token removed by cleanup: $AFTER" ;; esac

step "P3 Sync-now delays and scheduled runs on $BASE_TAG (default cron)"
for i in $(seq 1 20); do sync_sample "$BASE_TAG-default" "$CFG_DAILY" "$WS1"; done
for i in 1 2 3; do sched_sample "$BASE_TAG-default" "$CFG_DAILY"; done

step "P4 Sync-now delays and scheduled runs on $BASE_TAG (cron $LONG_CRON)"
setenv WORKER_AUTO_SYNC_CRON "$LONG_CRON"
dc up -d worker-auto-sync > /dev/null 2>&1; LABEL=long-cron-$BASE_TAG wait_stack 300
for i in 1 2 3 4; do sync_sample "$BASE_TAG-cron5" "$CFG_DAILY" "$WS1"; done
sched_sample "$BASE_TAG-cron5" "$CFG_DAILY"
setenv WORKER_AUTO_SYNC_CRON "$DEFAULT_CRON"
dc up -d worker-auto-sync > /dev/null 2>&1; LABEL=default-cron-$BASE_TAG wait_stack 300

step "P5 stop worker during a run and PostgreSQL restart on $BASE_TAG"
stop_test "$BASE_TAG" "$CFG_SLOW" "$WS2"
LABEL=after-stop-$BASE_TAG wait_stack 600
pg_restart_test "$BASE_TAG" "$CFG_DAILY" "$WS1"

step "P6 resources on $BASE_TAG"
resources "$BASE_TAG"

step "P7 pending request, then upgrade to the candidate"
dc stop worker-auto-sync > /dev/null 2>&1
PREV_PENDING="$(run_count "$CFG_DAILY")"
req POST "/api/v1/workspaces/$WS1/auto-sync/$CFG_DAILY/run" '{}' > "$EV/run-pending-$BASE_TAG.txt"
snap pre-upgrade
psql_q "SELECT 'pending_manual_run='||pending_manual_run FROM auto_sync_configs WHERE id='$CFG_DAILY'" | tee -a "$EV/cleanup.txt" > /dev/null

docker run -d --name tt1166-compose-registry -p 127.0.0.1:5000:5000 registry:2 > /dev/null
for pair in api:tokentimer-core-api worker:tokentimer-core-worker dashboard:tokentimer-core-dashboard; do
  part="${pair%%:*}"; name="${pair##*:}"
  docker build -q -f "$SRC/deploy/compose/Dockerfile.$part" -t "$REG/tokentimerch/$name:$CAND_TAG" "$SRC" > /dev/null
  docker push "$REG/tokentimerch/$name:$CAND_TAG" > /dev/null
done
cp -r "$SRC/deploy/compose/." "$INSTALL/"
setenv TT_IMAGE_REGISTRY "$REG"
setenv TT_IMAGE_TAG "$CAND_TAG"
LABEL=upgrade-candidate
dc pull > "$EV/pull-candidate.txt" 2>&1
dc up -d --no-build > "$EV/up-candidate.txt" 2>&1
if wait_stack 900; then record "2-upgrade-healthy" PASS "all services healthy after the upgrade"; else record "2-upgrade-healthy" FAIL "not healthy after the upgrade"; fi
docker inspect -f '{{.Name}} exit={{.State.ExitCode}}' "$(dc ps -aq migrations)" | tee "$EV/migrations-exit.txt"
MIG="$(docker inspect -f '{{.State.ExitCode}}' "$(dc ps -aq migrations)")"
record "2-migrations-exit" "$([ "$MIG" = 0 ] && echo PASS || echo FAIL)" "exit=$MIG"
S="$(await_new_run "$CFG_DAILY" "$PREV_PENDING")"
record "2-pending-executed" "$([ "$S" != running ] && echo PASS || echo FAIL)" "latest run status=$S"
snap post-upgrade
diff "$EV/snap-pre-upgrade-configs.txt" "$EV/snap-post-upgrade-configs.txt" > "$EV/diff-configs.txt" || true
diff "$EV/snap-pre-upgrade-runs.txt" "$EV/snap-post-upgrade-runs.txt" > "$EV/diff-runs.txt" || true
diff "$EV/snap-pre-upgrade-tokens.txt" "$EV/snap-post-upgrade-tokens.txt" > "$EV/diff-tokens.txt" || true
diff "$EV/snap-S0-$BASE_TAG-tokens.txt" "$EV/snap-post-upgrade-tokens.txt" > "$EV/diff-tokens-S0-to-post.txt" || true
diff "$EV/snap-S0-$BASE_TAG-configs.txt" "$EV/snap-post-upgrade-configs.txt" > "$EV/diff-configs-S0-to-post.txt" || true
record "2b-tokens-unchanged-by-upgrade" "$([ -s "$EV/diff-tokens.txt" ] && echo FAIL || echo PASS)" "tokens pre-upgrade vs post-upgrade (diff file: diff-tokens.txt)"
DIS="$(psql_q "SELECT count(*) FROM auto_sync_runs WHERE config_id_snapshot='$CFG_DISABLED'")"
record "2b-disabled-after-upgrade" "$([ "$DIS" = 0 ] && echo PASS || echo FAIL)" "runs of the disabled configuration: $DIS"
restart_counts "upgrade-candidate"

# ================================================================ candidate
step "P8 item 3 on the candidate (default cron)"
for i in $(seq 1 20); do sync_sample "$CAND_TAG-default" "$CFG_DAILY" "$WS1"; done
for i in 1 2 3; do sched_sample "$CAND_TAG-default" "$CFG_DAILY"; done

step "P9 item 3 on the candidate (cron $LONG_CRON)"
setenv WORKER_AUTO_SYNC_CRON "$LONG_CRON"
dc up -d worker-auto-sync > /dev/null 2>&1; LABEL=long-cron-$CAND_TAG wait_stack 300
for i in 1 2 3 4; do sync_sample "$CAND_TAG-cron5" "$CFG_DAILY" "$WS1"; done
sched_sample "$CAND_TAG-cron5" "$CFG_DAILY"
setenv WORKER_AUTO_SYNC_CRON "$DEFAULT_CRON"
dc up -d worker-auto-sync > /dev/null 2>&1; LABEL=default-cron-$CAND_TAG wait_stack 300

step "P10 item 6 on the candidate"
stop_test "$CAND_TAG" "$CFG_SLOW" "$WS2"
LABEL=after-stop-$CAND_TAG wait_stack 600
pg_restart_test "$CAND_TAG" "$CFG_DAILY" "$WS1"

step "P11 item 7 on the candidate"
resources "$CAND_TAG"

step "P12 item 4 mixed versions"
mixed_override mix-api.yml api "ghcr.io/tokentimerch/tokentimer-core-api:$BASE_TAG"
dcmix mix-api.yml up -d api > "$EV/mix-a.txt" 2>&1; LABEL=mix-a wait_stack 600
login > /dev/null
sync_sample "mixA-old-API-new-worker" "$CFG_DAILY" "$WS1"
dc up -d api >> "$EV/mix-a.txt" 2>&1; LABEL=mix-a-restore wait_stack 600; login > /dev/null
mixed_override mix-worker.yml worker-auto-sync "ghcr.io/tokentimerch/tokentimer-core-worker:$BASE_TAG"
dcmix mix-worker.yml up -d worker-auto-sync > "$EV/mix-b.txt" 2>&1; LABEL=mix-b wait_stack 600
for i in 1 2 3; do sync_sample "mixB-new-API-old-worker" "$CFG_DAILY" "$WS1"; done
dc up -d worker-auto-sync >> "$EV/mix-b.txt" 2>&1; LABEL=mix-b-restore wait_stack 600

step "P13 item 5 roll back to $BASE_TAG with a pending request, then upgrade again"
dc stop worker-auto-sync > /dev/null 2>&1
PREV_RB="$(run_count "$CFG_DAILY")"
req POST "/api/v1/workspaces/$WS1/auto-sync/$CFG_DAILY/run" '{}' > "$EV/run-pending-rollback.txt"
snap rollback-pre
(cd "$W/install" && git -C "$SRC" archive "v$BASE_TAG" deploy/compose | tar -x -C "$W/install")
setenv TT_IMAGE_REGISTRY "ghcr.io"
setenv TT_IMAGE_TAG "$BASE_TAG"
LABEL=rollback-$BASE_TAG
dc pull > "$EV/pull-rollback.txt" 2>&1
dc up -d --no-build > "$EV/up-rollback.txt" 2>&1
if wait_stack 900; then record "5-rollback-healthy" PASS "0.23.0 images healthy on the upgraded database"; else record "5-rollback-healthy" FAIL "0.23.0 stack not healthy on the upgraded database"; fi
docker inspect -f '{{.Name}} exit={{.State.ExitCode}}' "$(dc ps -aq migrations)" | tee -a "$EV/migrations-exit.txt" > /dev/null
login > /dev/null
S="$(await_new_run "$CFG_DAILY" "$PREV_RB")"
record "5-rollback-pending-executed" "$([ "$S" != running ] && echo PASS || echo FAIL)" "latest run status=$S"
snap rollback-post
diff "$EV/snap-rollback-pre-runs.txt" "$EV/snap-rollback-post-runs.txt" > "$EV/diff-runs-rollback.txt" || true
dc logs --no-color --tail 200 api > "$EV/logs-api-rollback.txt" 2>&1 || true

step "P14 upgrade again with a pending request"
dc stop worker-auto-sync > /dev/null 2>&1
PREV_RU="$(run_count "$CFG_DAILY")"
req POST "/api/v1/workspaces/$WS1/auto-sync/$CFG_DAILY/run" '{}' > "$EV/run-pending-reupgrade.txt"
cp -r "$SRC/deploy/compose/." "$INSTALL/"
setenv TT_IMAGE_REGISTRY "$REG"
setenv TT_IMAGE_TAG "$CAND_TAG"
LABEL=reupgrade-candidate
dc pull > "$EV/pull-reupgrade.txt" 2>&1
dc up -d --no-build > "$EV/up-reupgrade.txt" 2>&1
if wait_stack 900; then record "5-reupgrade-healthy" PASS "candidate healthy again"; else record "5-reupgrade-healthy" FAIL "candidate not healthy after the second upgrade"; fi
docker inspect -f '{{.Name}} exit={{.State.ExitCode}}' "$(dc ps -aq migrations)" | tee -a "$EV/migrations-exit.txt" > /dev/null
login > /dev/null
S="$(await_new_run "$CFG_DAILY" "$PREV_RU")"
record "5-reupgrade-pending-executed" "$([ "$S" != running ] && echo PASS || echo FAIL)" "latest run status=$S"
snap final
restart_counts "final"
docker logs "$MOCK_NAME" > "$EV/mock-requests-final.txt" 2>&1 || true

step "Summary"
cat "$EV/assertions.txt"
FAILS="$(grep -c ' | FAIL | ' "$EV/assertions.txt" || true)"
log "failed checks: $FAILS (evidence in $EV)"
exit $(( FAILS > 0 ))
