#!/usr/bin/env bash
# Probes the GitHub endpoints that the auto-sync GitHub provider calls, using
# only the job's ephemeral GITHUB_TOKEN. The token is never printed or stored.
set -uo pipefail

OUT="${RUNNER_TEMP:-/tmp}/tt1166-github"
mkdir -p "$OUT"
API=https://api.github.com
REPO=tokentimerch/tokentimer-core
: "${GITHUB_TOKEN:?the job token is not set}"

probe() { # label path
  local label="$1" path="$2" body status msg
  body="$(mktemp)"
  status="$(curl -sS -o "$body" -w '%{http_code}' \
    -H "Authorization: Bearer ${GITHUB_TOKEN}" \
    -H 'Accept: application/vnd.github+json' \
    -H 'X-GitHub-Api-Version: 2022-11-28' \
    "$API$path" || echo "curl-error")"
  msg="$(jq -r '.message // empty' "$body" 2>/dev/null | head -c 200)"
  [ -z "$msg" ] && msg="(no message; $(jq -c 'if type=="array" then "array of \(length)" else keys? // "non-json" end' "$body" 2>/dev/null | head -c 120))"
  printf '%-28s %-4s %-60s %s\n' "$label" "$status" "$path" "$msg" | tee -a "$OUT/probe.txt"
  rm -f "$body"
}

: > "$OUT/probe.txt"
echo "label status path message" | tee -a "$OUT/probe.txt"
probe "user (account info)"        "/user"
probe "user repos (list)"          "/user/repos?per_page=1"
probe "user keys (SSH)"            "/user/keys?per_page=1"
probe "repo actions secrets"       "/repos/$REPO/actions/secrets?per_page=1"
probe "repo deploy keys"           "/repos/$REPO/keys?per_page=1"
probe "public repo (no scope)"     "/repos/$REPO"
probe "rate limit"                 "/rate_limit"
