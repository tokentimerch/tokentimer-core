#!/usr/bin/env bash
# Synthetic objects in the disposable GitLab server.
set -euo pipefail
api() { curl -fsS -X "$1" -H "PRIVATE-TOKEN: $GITLAB_TOKEN" -H 'Content-Type: application/json' "$GITLAB_URL/api/v4$2" ${3:+--data "$3"}; }
in90=$(date -u -d '+90 days' +%F); in45=$(date -u -d '+45 days' +%F)
group=$(api POST /groups '{"name":"trial-group","path":"trial-group"}' | jq -r .id)
project=$(api POST /projects "{\"name\":\"trial-project\",\"namespace_id\":$group}" | jq -r .id)
other=$(api POST /projects "{\"name\":\"second-project\",\"namespace_id\":$group}" | jq -r .id)
api POST "/projects/$project/access_tokens" "{\"name\":\"Release bot\",\"scopes\":[\"read_api\"],\"expires_at\":\"$in90\"}" | jq -c '{name,expires_at}'
api POST "/projects/$other/access_tokens" "{\"name\":\"Mirror bot\",\"scopes\":[\"read_repository\"],\"expires_at\":\"$in45\"}" | jq -c '{name,expires_at}'
api POST "/groups/$group/access_tokens" "{\"name\":\"Group reader\",\"scopes\":[\"read_api\"],\"expires_at\":\"$in90\"}" | jq -c '{name,expires_at}'
api POST "/projects/$project/deploy_tokens" "{\"name\":\"Registry pull\",\"scopes\":[\"read_repository\"],\"expires_at\":\"${in45}T00:00:00Z\"}" | jq -c '{name,expires_at}'
ssh-keygen -q -t ed25519 -N '' -C trial@example.test -f "$RUNNER_TEMP/trial-key"
api POST /user/keys "{\"title\":\"Trial key\",\"key\":\"$(cat "$RUNNER_TEMP/trial-key.pub")\",\"expires_at\":\"${in90}T00:00:00Z\"}" | jq -c '{title,expires_at}'
