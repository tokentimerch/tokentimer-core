#!/usr/bin/env bash
# Shared helpers for the 1166 Helm trial. Synthetic data only; logs are plain text.
# Every check prints "ASSERT <name>: PASS|FAIL <raw detail>". Failures are recorded
# and do not stop later steps, so each workflow step yields a result.
set -uo pipefail
NS=tokentimer
REL=tokentimer
CTX=kind-tt1166-k8s
STATE="${RUNNER_TEMP:-/tmp}/tt1166-k8s"
mkdir -p "$STATE"
API_PORT=14000
BASE="http://127.0.0.1:${API_PORT}"
JAR="$STATE/jar"
K() { kubectl --context "$CTX" -n "$NS" "$@"; }

assert() { # name, 1|0, detail
  if [[ "$2" == 1 ]]; then
    echo "ASSERT $1: PASS $3"
  else
    echo "ASSERT $1: FAIL $3"
    echo "$1" >> "$STATE/failures"
  fi
}
note() { echo "NOTE $*"; }
now() { date +%s.%N; }
delta() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }

pf_start() {
  K port-forward "svc/${REL}-api" "${API_PORT}:4000" > "$STATE/pf.log" 2>&1 &
  echo $! > "$STATE/pf.pid"
  for _ in $(seq 1 40); do
    curl -fsS "$BASE/health" > /dev/null 2>&1 && return 0
    sleep 1
  done
  echo "port-forward to API did not answer"; cat "$STATE/pf.log"; return 1
}
pf_stop() {
  if [[ -f "$STATE/pf.pid" ]]; then kill "$(cat "$STATE/pf.pid")" 2>/dev/null; rm -f "$STATE/pf.pid"; fi
}

api_login() { # admin login; sets CSRF in $STATE/csrf
  rm -f "$JAR"
  local email pass code
  email=$(K get secret custom-app -o jsonpath='{.data.ADMIN_EMAIL}' | base64 -d)
  pass=$(K get secret custom-app -o jsonpath='{.data.ADMIN_PASSWORD}' | base64 -d)
  code=$(jq -n --arg e "$email" --arg p "$pass" '{email:$e,password:$p}' |
    curl -sS -c "$JAR" -b "$JAR" -H 'Content-Type: application/json' -X POST "$BASE/auth/login" \
      --data-binary @- -o "$STATE/login.json" -w '%{http_code}')
  local csrf
  csrf=$(curl -sS -c "$JAR" -b "$JAR" "$BASE/api/csrf-token" | jq -r .csrfToken)
  echo "$csrf" > "$STATE/csrf"
  echo "login HTTP $code"
  [[ "$code" == 200 ]]
}

# api METHOD PATH [JSON] -> prints body, then a line with the HTTP code
api() {
  local csrf; csrf=$(cat "$STATE/csrf")
  local args=(-sS -b "$JAR" -c "$JAR" -H "x-csrf-token: $csrf" -X "$1" "$BASE$2" -w $'\n%{http_code}')
  if [[ -n "${3:-}" ]]; then args+=(-H 'Content-Type: application/json' --data-binary "$3"); fi
  curl "${args[@]}"
}
api_code() { tail -n1; }
api_body() { sed '$d'; }

primary_pod() {
  K get pods -l "cnpg.io/cluster=${REL}-pg,cnpg.io/instanceRole=primary" -o jsonpath='{.items[0].metadata.name}'
}
sql() {
  K exec "$(primary_pod)" -c postgres -- psql --host=/controller/run --username=postgres \
    --dbname=tokentimer -tAc "$1"
}

# Upgrade (or first install) of the candidate chart with candidate images.
# $1 = autoSync CronJob schedule. Image tags come from TT_TAG.
candidate_upgrade() {
  local api_ip
  api_ip=$(kubectl --context "$CTX" get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')
  helm upgrade "$REL" "$GITHUB_WORKSPACE/deploy/helm" --kube-context "$CTX" --namespace "$NS" \
    -f "$GITHUB_WORKSPACE/trial/1166-k8s/values-common.yaml" \
    --set-json "networkPolicy.egress.kubeApiServerCidrs=[\"${api_ip}/32\"]" \
    --set-string "worker.cronjobs.autoSync.schedule=$1" \
    --set-string "api.image.tag=$TT_TAG" \
    --set-string "dashboard.image.tag=$TT_TAG" \
    --set-string "worker.image.tag=$TT_TAG" \
    --set-string "certops.controller.image.tag=$TT_TAG" \
    --wait --timeout 10m
}
