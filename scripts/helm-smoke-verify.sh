#!/usr/bin/env bash
set -euo pipefail

context="${1:?pass the disposable Kind context}"
kubectl=(kubectl --context "$context" --namespace tokentimer)

# This fixture enables all four Deployments and six worker CronJobs.
for deployment in api dashboard certops-controller auto-sync-requests; do
  "${kubectl[@]}" rollout status "deployment/tokentimer-$deployment" --timeout=240s
done

workers=(alert-discovery alert-delivery weekly-digest endpoint-check auto-sync certops)
jobs=()
for worker in "${workers[@]}"; do
  cronjob="cronjob/tokentimer-$worker"
  suspended=$("${kubectl[@]}" get "$cronjob" -o jsonpath='{.spec.suspend}')
  if [[ "$suspended" == true ]]; then
    echo "$cronjob is suspended" >&2
    exit 1
  fi
  name="helm-smoke-$worker"
  "${kubectl[@]}" create job "$name" --from="$cronjob"
  jobs+=("job/$name")
done

deadline=$((SECONDS + 240))
completed=0
statuses=
while (( SECONDS < deadline )); do
  statuses=$("${kubectl[@]}" get "${jobs[@]}" \
    -o 'jsonpath={range .items[*]}{.metadata.name}{" "}{range .status.conditions[?(@.status=="True")]}{.type}{" "}{end}{"\n"}{end}')
  if grep -Eq ' (Failed|FailureTarget)( |$)' <<< "$statuses"; then
    printf 'A Helm smoke job failed:\n%s\n' "$statuses" >&2
    exit 1
  fi
  completed=$(awk '$0 ~ / Complete( |$)/ {count++} END {print count+0}' <<< "$statuses")
  if (( completed == ${#jobs[@]} )); then
    break
  fi
  sleep 3
done
if (( completed != ${#jobs[@]} )); then
  printf 'Timed out waiting for Helm smoke jobs:\n%s\n' "$statuses" >&2
  exit 1
fi

"${kubectl[@]}" get pods -l app.kubernetes.io/instance=tokentimer -o json | python3 -c '
import json
import sys

errors = []
waiting_errors = {
    "CrashLoopBackOff", "CreateContainerConfigError", "CreateContainerError",
    "ErrImagePull", "Error", "ImagePullBackOff", "RunContainerError",
}
for pod in json.load(sys.stdin)["items"]:
    status = pod["status"]
    if pod["metadata"].get("deletionTimestamp") or status.get("phase") == "Succeeded":
        continue
    name = pod["metadata"]["name"]
    if status.get("phase") == "Failed":
        errors.append(f"{name}: Failed")
    for container in status.get("initContainerStatuses", []) + status.get("containerStatuses", []):
        container_name = container["name"]
        state = container.get("state", {})
        reason = state.get("waiting", {}).get("reason")
        if reason in waiting_errors:
            errors.append(f"{name}/{container_name}: {reason}")
        if state.get("terminated", {}).get("exitCode", 0) != 0:
            errors.append(f"{name}/{container_name}: terminated with a nonzero exit code")
if errors:
    sys.exit("\n".join(errors))
'
