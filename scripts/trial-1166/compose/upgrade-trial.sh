#!/usr/bin/env bash
# Compose upgrade trial: published 0.23.0 install, pending "Sync now" request,
# upgrade to the candidate images built from this checkout. Synthetic data only.
set -euo pipefail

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
JAR="$W/cookies.txt"
DB_USER=tokentimer
DB_NAME=tokentimer

mkdir -p "$W/install" "$EV"
ADMIN_EMAIL=admin@example.test
ADMIN_PASSWORD="Trial-$(openssl rand -hex 12)-Aa1!"
echo "::add-mask::$ADMIN_PASSWORD"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
step() { printf '\n==================== %s ====================\n' "$*"; }
dc() { (cd "$INSTALL" && docker compose -f docker-compose.yml -f docker-compose.images.yml "$@"); }
dcx() { (cd "$INSTALL" && docker compose -f docker-compose.yml -f docker-compose.images.yml exec -T "$@"); }
psql_q() { dcx postgres psql -U "$DB_USER" -d "$DB_NAME" -At -c "$1"; }
setenv() {
  sed -i -E "/^#?[[:space:]]*$1=/d" "$ENVF"
  printf '%s=%s\n' "$1" "$2" >> "$ENVF"
}

# Wait until every service is running and healthy, and migrations exited 0.
wait_stack() {
  local deadline=$(( $(date +%s) + $1 )) out
  while (( $(date +%s) < deadline )); do
    out="$(dc ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}')"
    if awk -F'|' '
      $1=="migrations" { if ($2!="exited" || $4!="0") bad=1; next }
      { if ($2!="running" || ($3!="" && $3!="healthy")) bad=1 }
      END { exit bad }' <<<"$out"; then
      printf '%s\n' "$out" > "$EV/ps-healthy.txt"
      log "stack healthy"
      return 0
    fi
    sleep 10
  done
  printf '%s\n' "$out"
  dc logs --tail 200 >"$EV/logs-timeout.txt" 2>&1 || true
  return 1
}

csrf() { curl -fsS -c "$JAR" -b "$JAR" "$API/api/csrf-token" | jq -r .csrfToken; }

# POST helper: prints the body, then the HTTP status on the last line.
post() {
  local path="$1" body="$2" token
  token="$(csrf)"
  curl -sS -c "$JAR" -b "$JAR" -H 'Content-Type: application/json' \
    -H "x-csrf-token: $token" -X POST --data "$body" \
    -w '\n%{http_code}' "$API$path"
}
get() { curl -sS -c "$JAR" -b "$JAR" -w '\n%{http_code}' "$API$1"; }

# ---------------------------------------------------------------- 0.23.0
step "1. Install the published $BASE_TAG Compose files"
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
setenv WORKER_AUTO_SYNC_CRON "*/1 * * * *"

log "pulling $BASE_TAG images from the registry"
dc pull 2>&1 | tee "$EV/pull-$BASE_TAG.txt"
dc up -d --no-build 2>&1 | tee "$EV/up-$BASE_TAG.txt"
wait_stack 900
dc ps -a > "$EV/ps-$BASE_TAG.txt"
dc logs --tail 100 migrations api > "$EV/logs-migrations-api-$BASE_TAG.txt" 2>&1 || true
curl -fsS "$API/health" > "$EV/health-$BASE_TAG.txt" && cat "$EV/health-$BASE_TAG.txt" && echo

# Synthetic GitLab-compatible server on the project network.
docker run -d --name "$MOCK_NAME" --network tokentimer-network \
  -v "$SRC/scripts/trial-1166/compose:/mock:ro" python:3.12-alpine \
  python /mock/synthetic-gitlab.py >/dev/null

step "2. Admin, workspace and GitLab-type configurations"
rm -f "$JAR"
curl -sS -c "$JAR" -b "$JAR" -H "Content-Type: application/json" -H "x-csrf-token: $(csrf)" -X POST \
  --data "$(jq -n --arg e "$ADMIN_EMAIL" --arg p "$ADMIN_PASSWORD" '{email:$e,password:$p}')" \
  -w '\n%{http_code}\n' "$API/auth/login" | tail -c 300 | tee "$EV/login-$BASE_TAG.txt"

WS_RESP="$(post /api/v1/workspaces '{"name":"Trial workspace"}')"
echo "$WS_RESP" | tee "$EV/workspace-$BASE_TAG.txt"
WS="$(echo "$WS_RESP" | sed '$d' | jq -r '.id // .workspace.id')"
log "workspace $WS"
# A fresh install needs operator activation before a second configuration.
post /api/v1/admin/auto-sync/activation '{"workers_drained":true,"worker_image_verified":true}' | tee "$EV/activation-$BASE_TAG.txt"

cfg() { # name token scan_params-json cleanup
  post "/api/v1/workspaces/$WS/auto-sync" "$(jq -n \
    --arg n "$1" --arg t "$2" --arg u "$MOCK_URL" --argjson s "$3" --argjson c "$4" '{
      provider:"gitlab", name:$n, credentials:{baseUrl:$u, token:$t},
      scan_params:$s, frequency:"daily", schedule_time:"03:00", schedule_tz:"UTC",
      cleanup_obsolete:$c }')"
}
cfg daily good-token '{}' false | tee "$EV/config-daily-$BASE_TAG.txt"
CFG_DAILY="$(sed '$d' "$EV/config-daily-$BASE_TAG.txt" | jq -r '.id // .config.id')"
cfg disabled good-token '{}' false | tee "$EV/config-disabled-$BASE_TAG.txt"
CFG_DISABLED="$(sed '$d' "$EV/config-disabled-$BASE_TAG.txt" | jq -r '.id // .config.id')"
cfg filtered good-token '{"filterRules":[{"field":"name","action":"exclude","matchType":"exact","value":"skip-me"}]}' true | tee "$EV/config-filtered-$BASE_TAG.txt"
cfg failing bad-token '{}' false | tee "$EV/config-failing-$BASE_TAG.txt"
CFG_FAILING="$(sed '$d' "$EV/config-failing-$BASE_TAG.txt" | jq -r '.id // .config.id')"

step "3. First run on $BASE_TAG"
psql_q "UPDATE auto_sync_configs SET enabled = FALSE WHERE id = '$CFG_DISABLED'" >/dev/null
post "/api/v1/workspaces/$WS/auto-sync/$CFG_DAILY/run" '{}' | tee "$EV/run-daily-$BASE_TAG.txt"
log "waiting for the first run of the daily configuration"
for _ in $(seq 1 60); do
  STATUS="$(psql_q "SELECT status FROM auto_sync_runs WHERE config_id_snapshot = '$CFG_DAILY' ORDER BY generation DESC LIMIT 1" || true)"
  [[ "$STATUS" == "completed" || "$STATUS" == "failed" ]] && break
  sleep 10
done
log "first run status: ${STATUS:-none}"
psql_q "SELECT to_jsonb(r)::text FROM auto_sync_runs r" > "$EV/first-runs-$BASE_TAG.txt" || true
psql_q "SELECT connection_key, last_sync_error FROM auto_sync_configs" | tee "$EV/config-errors-$BASE_TAG.txt" || true
docker logs "$MOCK_NAME" > "$EV/mock-requests-$BASE_TAG.txt" 2>&1 || true
dc logs --no-color --tail 400 api worker-auto-sync > "$EV/logs-api-worker-$BASE_TAG.txt" 2>&1 || true

# ---------------------------------------------------------- pending request
step "4. Pending request on $BASE_TAG, then upgrade"
dc stop worker-auto-sync
post "/api/v1/workspaces/$WS/auto-sync/$CFG_DAILY/run" '{}' | tee "$EV/run-pending-$BASE_TAG.txt"
psql_q "SELECT (to_jsonb(c) - 'credentials_encrypted')::text FROM auto_sync_configs c ORDER BY id" > "$EV/pre-configs.txt"
psql_q "SELECT to_jsonb(r)::text FROM auto_sync_runs r ORDER BY config_id_snapshot, generation" > "$EV/pre-runs.txt"
psql_q "SELECT count(*) FROM assets" > "$EV/pre-assets-count.txt" || true
PENDING_T0="$(date +%s)"

# Build the candidate images from this checkout and push them to a local registry.
docker run -d --name tt1166-compose-registry -p 127.0.0.1:5000:5000 registry:2 >/dev/null
for pair in api:api worker:worker dashboard:dashboard; do
  part="${pair%%:*}"; name="tokentimer-core-${pair##*:}"
  log "building candidate $part"
  docker build -q -f "$SRC/deploy/compose/Dockerfile.$part" -t "$REG/tokentimerch/$name:$CAND_TAG" "$SRC" >/dev/null
  docker push "$REG/tokentimerch/$name:$CAND_TAG" >/dev/null
done
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep "$REG" | tee "$EV/candidate-images.txt"

# Target release files replace the installed ones; .env is kept.
cp -r "$SRC/deploy/compose/." "$INSTALL/"
rm -f "$INSTALL/.env.bak"
setenv TT_IMAGE_REGISTRY "$REG"
setenv TT_IMAGE_TAG "$CAND_TAG"
dc pull 2>&1 | tee "$EV/pull-candidate.txt"
dc up -d --no-build 2>&1 | tee "$EV/up-candidate.txt"
wait_stack 900
dc ps -a > "$EV/ps-candidate.txt"
dc logs --tail 200 migrations api > "$EV/logs-migrations-api-candidate.txt" 2>&1 || true
docker inspect -f '{{.Name}} exit={{.State.ExitCode}}' "$(dc ps -aq migrations)" | tee "$EV/migrations-exit.txt"

log "waiting for the pending request to run"
for _ in $(seq 1 60); do
  STATUS="$(psql_q "SELECT status FROM auto_sync_runs WHERE config_id_snapshot = '$CFG_DAILY' ORDER BY generation DESC LIMIT 1" || true)"
  [[ "$STATUS" == "completed" || "$STATUS" == "failed" ]] && break
  sleep 5
done
echo "pending request finished after $(( $(date +%s) - PENDING_T0 )) s, latest status ${STATUS:-none}" | tee "$EV/pending-after-upgrade.txt"

psql_q "SELECT (to_jsonb(c) - 'credentials_encrypted')::text FROM auto_sync_configs c ORDER BY id" > "$EV/post-configs.txt"
psql_q "SELECT to_jsonb(r)::text FROM auto_sync_runs r ORDER BY config_id_snapshot, generation" > "$EV/post-runs.txt"
step "5. Comparison of the auto-sync tables before and after"
echo "--- configurations: diff pre vs post (expected: only pending/run fields)"
diff "$EV/pre-configs.txt" "$EV/post-configs.txt" | tee "$EV/diff-configs.txt" || true
echo "--- runs: diff pre vs post (expected: one new run row)"
diff "$EV/pre-runs.txt" "$EV/post-runs.txt" | tee "$EV/diff-runs.txt" || true
echo "--- disabled configuration run count before and after"
grep -c "$CFG_DISABLED" "$EV/pre-runs.txt" "$EV/post-runs.txt" || true

step "6. Restart counts and resources after the upgrade"
docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}} {{.Status}}' | tee "$EV/restarts.txt"
docker inspect -f '{{.Name}} restarts={{.RestartCount}} exit={{.State.ExitCode}}' $(dc ps -aq) | tee -a "$EV/restarts.txt"
docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' | tee "$EV/stats-rest.txt"
psql_q "SELECT count(*) FROM pg_stat_activity WHERE datname = '$DB_NAME'" | tee "$EV/pg-connections.txt"

step "Trial finished"
log "evidence in $EV"
docker logs "$MOCK_NAME" > "$EV/mock-requests-final.txt" 2>&1 || true
