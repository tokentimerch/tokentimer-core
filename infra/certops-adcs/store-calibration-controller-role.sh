#!/usr/bin/env bash
# Start and release the read-only issuance role on the existing lab controller.
set -euo pipefail

operation="${1#*=}"
identity="${2#*=}"
manifest="${3#*=}"
[[ "$identity" =~ ^/subscriptions/[a-f0-9-]+/resourceGroups/tt-certops-[0-9]+-[0-9]+/providers/Microsoft.Compute/virtualMachines/control-plane$ ]]
[[ "$manifest" =~ ^[a-f0-9]{64}$ ]]
actual="$(curl --noproxy '*' -fsS --max-time 5 -H Metadata:true 'http://169.254.169.254/metadata/instance/compute/resourceId?api-version=2021-02-01&format=text')"
[[ "${actual,,}" == "${identity,,}" ]]
owned_name=tt-store-calibration-issuance
role=/etc/ttqualification/store-calibration

if [[ "$operation" == acme-retention-start || "$operation" == acme-retention-stop ]]; then
  nonce="${4#*=}"
  [[ "$nonce" =~ ^[a-f0-9]{64}$ ]]

  stop_acme_worker() {
    local current existing worker campaign retention launch_label inspected=0 matches attempt empty_reads=0 expected_launch="${1:-}" expected_id="${2:-}"
    [[ "$expected_launch" =~ ^[a-f0-9]{32}$ ]] || return 1
    [[ -z "$expected_id" || "$expected_id" =~ ^[a-f0-9]{64}$ ]] || return 1
    for attempt in 1 2 3 4 5; do
      current="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")" || return 1
      matches="$(docker ps --all --quiet --no-trunc --filter "label=org.tokentimer.store-launch=$expected_launch")" || return 1
      [[ -z "$matches" ]] || break
      [[ "$expected_id" =~ ^[a-f0-9]{64}$ ]] || return 1
      [[ -z "$current" || "$current" == "$expected_id" ]] || return 1
      existing="$(docker ps --all --quiet --no-trunc --filter "id=$expected_id")" || return 1
      [[ -z "$existing" || "$existing" == "$expected_id" ]] || return 1
      if [[ -z "$current" && -z "$existing" ]]; then
        ((empty_reads+=1))
        ((empty_reads >= 2)) && return 0
      else
        empty_reads=0
      fi
      sleep 1
    done
    [[ "$matches" =~ ^[a-f0-9]{64}$ ]] || return 1
    worker="$matches"
    [[ -z "$expected_id" || "$worker" == "$expected_id" ]] || return 1
    [[ -z "$current" || "$current" == "$worker" ]] || return 1
    if campaign="$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-campaign"}}' "$worker")"; then
      [[ "$campaign" == "$manifest" ]] || return 1
      if retention="$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-acme-retention"}}' "$worker")"; then
        [[ "$retention" == "$nonce" ]] || return 1
        if launch_label="$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-launch"}}' "$worker")"; then
          [[ "$launch_label" == "$expected_launch" ]] || return 1
          inspected=1
        fi
      fi
    fi
    if [[ "$inspected" == 1 ]]; then
      docker stop --time 8 "$worker" >/dev/null 2>&1 || true
    fi
    empty_reads=0
    for attempt in 1 2 3 4 5; do
      existing="$(docker ps --all --quiet --no-trunc --filter "id=$worker")" || return 1
      current="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")" || return 1
      matches="$(docker ps --all --quiet --no-trunc --filter "label=org.tokentimer.store-launch=$expected_launch")" || return 1
      [[ -z "$current" || "$current" == "$worker" ]] || return 1
      [[ -z "$matches" || "$matches" == "$worker" ]] || return 1
      [[ -z "$existing" || "$existing" == "$worker" ]] || return 1
      if [[ -z "$existing" && -z "$current" && -z "$matches" ]]; then
        ((empty_reads+=1))
        ((empty_reads >= 2)) && return 0
      else
        empty_reads=0
      fi
      sleep 1
    done
    return 1
  }

  if [[ "$operation" == acme-retention-stop ]]; then
    [[ "$#" -eq 6 && "$5" =~ ^[a-f0-9]{32}$ ]]
    [[ "$6" == unknown || "$6" =~ ^[a-f0-9]{64}$ ]]
    stop_id="$6"
    [[ "$stop_id" != unknown ]] || stop_id=''
    stop_acme_worker "$5" "$stop_id"
    printf '%s\n' CERTOPS_ACME_RETENTION_SOURCE_RELEASED
    exit 0
  fi

  [[ "$#" -eq 11 ]]
  launch="$5"
  [[ "$launch" =~ ^[a-f0-9]{32}$ ]]
  source_sha="$6"
  archive_sha="$7"
  api_id="$8"
  api_image="$9"
  media_source="${10}"
  admission="${11}"
  [[ "$source_sha" =~ ^[a-f0-9]{40}$ && "$archive_sha" =~ ^[a-f0-9]{64}$ && "$api_id" =~ ^[a-f0-9]{64}$ &&
     "$api_image" =~ ^sha256:[a-f0-9]{64}$ && "$media_source" =~ ^[a-f0-9]{40}$ &&
     "$admission" =~ ^[A-Za-z0-9+/=]+$ && "${#admission}" -le 131072 ]]
  existing="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")"
  [[ -z "$existing" ]]
  existing="$(docker ps --all --quiet --no-trunc --filter "label=org.tokentimer.store-launch=$launch")"
  [[ -z "$existing" ]]
  [[ "$(git -C /opt/ttqualification rev-parse HEAD)" == "$media_source" ]]
  [[ "$(docker inspect -f '{{.Id}} {{.Image}} {{.State.Running}}' "$api_id")" == "$api_id $api_image true" ]]
  [[ -d "$role" && ! -L "$role" && "$(realpath -e -- "$role")" == "$role" && "$(stat -c '%a:%u' "$role")" == 700:0 ]]
  for file in "$role"/controller.json "$role"/custody-ed25519.pem "$role"/custody-relay-ca.pem /etc/ttqualification/api.key; do
    [[ -s "$file" && -f "$file" && ! -L "$file" && "$(stat -c '%a:%u:%h' "$file")" == 600:0:1 ]]
  done
  [[ -s /etc/ttqualification/api.pem && -f /etc/ttqualification/api.pem && ! -L /etc/ttqualification/api.pem ]]
  work="$(mktemp -d /var/tmp/tt-store-acme-retention.XXXXXXXX)"
  mount="$role/evidence/$manifest"
  mount_created=0
  start_invoked=0
  id=''
  armed=0
  finish_acme_worker() {
    local status=$?
    if [[ "$armed" == 0 && "$start_invoked" == 1 ]] && ! stop_acme_worker "$launch" "$id"; then
      printf '%s\n' CERTOPS_ACME_RETENTION_START_CLEANUP_UNVERIFIED >&2
      return 1
    fi
    if [[ "$armed" == 0 && "$mount_created" == 1 ]]; then
      rmdir -- "$mount" 2>/dev/null || true
    fi
    if [[ "$work" =~ ^/var/tmp/tt-store-acme-retention\.[A-Za-z0-9]{8}$ ]]; then rm -rf -- "$work"; fi
    return "$status"
  }
  trap finish_acme_worker EXIT
  trap 'exit 1' INT TERM
  umask 077
  printf '%s' "$admission" | base64 --decode >"$work/admission.json"
  vm="$(curl --noproxy '*' -fsS --max-time 5 -H Metadata:true 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01&format=text')"
  python3 - "$work/admission.json" "$role/controller.json" "$actual" "$vm" "$manifest" "$nonce" "$source_sha" "$api_id" "$api_image" "$media_source" <<'PY'
import json, pathlib, sys, time

admission_path, role_path, resource, vm, request, nonce, source, api_id, api_image, media = sys.argv[1:]
admission = json.loads(pathlib.Path(admission_path).read_bytes())
role = json.loads(pathlib.Path(role_path).read_bytes())
controller = admission["controller"]
preflight = admission["preflight"]
binding = role["binding"]
now = time.time_ns() // 1_000_000
if not (
    preflight["request"]["retention"]["scope"] == "certops-acme-native-retention-only-v1"
    and preflight["request"]["retention"]["controllerVmId"] == vm
    and preflight["workflowCommit"] == source
    and preflight["prepared"]["controller"]["sourceCommit"] == media
    and preflight["prepared"]["controller"]["apiContainerId"] == api_id
    and preflight["prepared"]["controller"]["apiImageId"] == api_image
    and preflight["prepared"]["controllerTlsCertificateSha256"] == controller["serverLeafSha256"]
    and preflight["approval"]["manifestSha256"] == request == binding["requestSha256"]
    and binding["scope"] == "certops-acme-retention-binding-v1"
    and binding["controllerVmId"] == vm == controller["vmId"]
    and controller["resourceId"].lower() == resource.lower()
    and binding["createdUnixMs"] <= now < binding["expiresUnixMs"]
    and controller["nonce"] == nonce == admission["nonce"]
):
    sys.exit("Original ACME controller custody launch is outside the approved lease")
PY
  curl -fsS --proto '=https' --max-time 90 "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$source_sha" -o "$work/source.zip"
  printf '%s  %s\n' "$archive_sha" "$work/source.zip" | sha256sum --check --status
  python3 - "$work" "$source_sha" <<'PY'
import pathlib, sys, zipfile

root, sha = pathlib.Path(sys.argv[1]), sys.argv[2]
infra = "infra/certops-adcs/"
files = [
    *(infra + name for name in (
        "run-store-acme-retention-controller.cjs", "store-acme-age-runtime.json", "store-acme-python-runtime.json",
        "store-acme-receiver-request.cjs", "store-acme-retention-admission.cjs", "store-calibration-retained-files.cjs",
        "store-cng-receipt-diagnostic.cjs", "store-noiis-controller-pins.json",
        "store-admitted-main-candidate.cjs", "store-admitted-main-candidate.json",
        "store-controller-source-review-pins.json",
        "store-calibration-retention.cjs", "store-collector-checkpoint-relay.cjs", "store-collector-cut-custody.cjs",
        "store-cut-custody-https.cjs", "store-native-proof-review.cjs")),
    "scripts/certops-acme-store-media-intake.cjs", "scripts/certops-acme-store-private-stage.cjs",
    "scripts/certops-adcs-store-media-preflight.js", "scripts/windows-signing-targets.cjs",
    "tests/e2e/helpers/certops-windows-installed-paths.js",
]
with zipfile.ZipFile(root / "source.zip") as archive:
    for name in files:
        entry = archive.getinfo(f"tokentimer-core-{sha}/{name}")
        if not 0 < entry.file_size < 131072:
            raise ValueError("Unbounded ACME controller role source")
        target = root / "source" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.read(entry))
PY
  if [[ ! -e "$role/evidence" && ! -L "$role/evidence" ]]; then mkdir -m 700 -- "$role/evidence"; fi
  [[ -d "$role/evidence" && ! -L "$role/evidence" && "$(stat -c '%a:%u' "$role/evidence")" == 700:0 ]]
  mkdir -m 700 -- "$mount"
  mount_created=1
  start_invoked=1
  id="$(docker run --rm -d --pull=never --network host --name "$owned_name" \
    --label "org.tokentimer.store-campaign=$manifest" --label "org.tokentimer.store-acme-retention=$nonce" \
    --label "org.tokentimer.store-launch=$launch" \
    --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 --no-healthcheck --entrypoint node \
    --env CERTOPS_ADCS_DISPOSABLE_LAB=1 \
    -v /etc/ttqualification/api.key:/etc/ttqualification/api.key:ro -v /etc/ttqualification/api.pem:/etc/ttqualification/api.pem:ro \
    -v "$role/controller.json:/run/store-role/controller.json:ro" -v "$role/custody-ed25519.pem:/run/store-role/custody-ed25519.pem:ro" \
    -v "$role/custody-relay-ca.pem:/run/store-role/custody-relay-ca.pem:ro" -v "$work/admission.json:/run/store-role/acme-admission.json:ro" \
    -v "$mount:/run/store-evidence:rw" -v "$work/source:/run/store-source:ro" \
    "$api_image" /run/store-source/infra/certops-adcs/run-store-acme-retention-controller.cjs)"
  [[ "$id" =~ ^[a-f0-9]{64}$ ]]
  for attempt in $(seq 1 20); do
    if docker logs "$id" 2>/dev/null | grep -Fxq CERTOPS_ACME_RETENTION_SOURCE_READY; then
      [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]]
      armed=1
      printf 'CERTOPS_ACME_RETENTION_SOURCE=%s\n' "$id"
      exit 0
    fi
    [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]]
    sleep 1
  done
  exit 1
fi

if [[ "$operation" == stop ]]; then
  id="${4#*=}"
  [[ "$id" =~ ^[a-f0-9]{64}$ ]]
  retained=0
  evidence_id="${5:-}"
  evidence_sha="${6:-}"
  evidence_id="${evidence_id#*=}"
  evidence_sha="${evidence_sha#*=}"
  if [[ "$evidence_id" =~ ^[a-f0-9]{64}$ && "$evidence_sha" =~ ^[a-f0-9]{64}$ ]]; then
    evidence="$role/evidence/$manifest/drainage-$evidence_id.bin"
    if [[ -f "$evidence" && ! -L "$evidence" && "$(stat -c '%a:%u:%h' "$evidence")" == 600:0:1 ]] &&
      printf '%s  %s\n' "$evidence_sha" "$evidence" | sha256sum --check --status; then
      retained=1
    fi
  fi
  existing="$(docker ps --all --quiet --no-trunc --filter "id=$id")"
  stop_succeeded=0
  if [[ -n "$existing" ]]; then
    [[ "$existing" == "$id" ]]
    [[ "$(docker inspect -f '{{.Name}}' "$id")" == "/$owned_name" ]]
    [[ "$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-campaign"}}' "$id")" == "$manifest" ]]
    stop_signal=SIGTERM
    if [[ "$retained" == 0 ]]; then stop_signal=SIGUSR2; fi
    # An auto-removed container can disappear before docker stop returns.
    # Always verify exact absence below, including after a stop error.
    if docker stop --signal "$stop_signal" --time 8 "$id" >/dev/null 2>&1; then
      stop_succeeded=1
    fi
  fi
  # Docker may finish automatic removal shortly after a successful stop.
  for attempt in 1 2 3 4 5; do
    remaining="$(docker ps --all --quiet --no-trunc --filter "id=$id")"
    if [[ -z "$remaining" ]]; then
      break
    fi
    [[ "$remaining" == "$id" && "$stop_succeeded" == 1 && "$attempt" != 5 ]]
    sleep 1
  done
  # Refuse a replacement even when the original ID is gone.
  remaining_name="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")"
  [[ -z "$remaining_name" ]]
  if [[ "$retained" == 1 ]]; then printf '%s\n' CERTOPS_STORE_TERMINAL_REOPENED; fi
  printf '%s\n' CERTOPS_STORE_ISSUANCE_SOURCE_RELEASED
  exit 0
fi
[[ "$operation" == start ]]
source_sha="${4#*=}"
archive_sha="${5#*=}"
api_id="${6#*=}"
api_image="${7#*=}"
media_source="${8#*=}"
[[ "$source_sha" =~ ^[a-f0-9]{40}$ && "$archive_sha" =~ ^[a-f0-9]{64}$ && "$api_id" =~ ^[a-f0-9]{64}$ &&
   "$api_image" =~ ^sha256:[a-f0-9]{64}$ && "$media_source" =~ ^[a-f0-9]{40}$ ]]
! docker inspect "$owned_name" >/dev/null 2>&1
[[ "$(git -C /opt/ttqualification rev-parse HEAD)" == "$media_source" ]]
[[ "$(docker inspect -f '{{.Id}} {{.Image}} {{.State.Running}}' "$api_id")" == "$api_id $api_image true" ]]
for file in "$role"/controller.json "$role"/issuance-ed25519.pem "$role"/issuance-db.env "$role"/native-role.json \
  "$role"/custody-ed25519.pem "$role"/custody-relay-ca.pem /etc/ttqualification/api.key; do
  [[ -s "$file" && -f "$file" && ! -L "$file" && "$(stat -c '%a:%u' "$file")" == 600:0 ]]
done
evidence="$role/evidence"
mount="$evidence/$manifest"
env_names="$(awk -F= 'NF<2 || $1 !~ /^DB_(HOST|PORT|NAME|USER|PASSWORD)$/ { exit 1 } { print $1 }' "$role/issuance-db.env" | sort)"
[[ "$env_names" == $'DB_HOST\nDB_NAME\nDB_PASSWORD\nDB_PORT\nDB_USER' ]]
if [[ ! -e "$evidence" && ! -L "$evidence" ]]; then
  [[ -d "$role" && ! -L "$role" && "$(realpath -e -- "$role")" == "$role" && "$(stat -c '%a:%u' "$role")" == 700:0 ]]
  mkdir -m 700 -- "$evidence"
fi
[[ -d "$evidence" && ! -L "$evidence" && "$(stat -c '%a:%u' "$evidence")" == 700:0 ]]
# The DB role file belongs to the existing controller. The endpoint verifies
# the original backend fingerprint and also requires transaction_read_only.
work="$(mktemp -d /var/tmp/tt-store-controller.XXXXXXXX)"
launch="${work##*.}"
id=''
armed=0
start_invoked=0
stop_failed_controller() {
  local current remaining
  current="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")" || return 1
  if [[ -z "$current" ]]; then
    [[ "$id" =~ ^[a-f0-9]{64}$ ]] || return 1
    remaining="$(docker ps --all --quiet --no-trunc --filter "id=$id")" || return 1
    [[ -z "$remaining" ]]
    return
  fi
  [[ "$current" =~ ^[a-f0-9]{64}$ ]] || return 1
  [[ -z "$id" || "$current" == "$id" ]] || return 1
  [[ "$(docker inspect -f '{{.Name}}' "$current")" == "/$owned_name" ]] || return 1
  [[ "$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-campaign"}}' "$current")" == "$manifest" ]] || return 1
  [[ "$(docker inspect -f '{{index .Config.Labels "org.tokentimer.store-launch"}}' "$current")" == "$launch" ]] || return 1
  docker stop --time 8 "$current" >/dev/null 2>&1 || true
  for attempt in 1 2 3 4 5; do
    remaining="$(docker ps --all --quiet --no-trunc --filter "id=$current")" || return 1
    if [[ -z "$remaining" ]]; then break; fi
    [[ "$remaining" == "$current" && "$attempt" != 5 ]] || return 1
    sleep 1
  done
  remaining="$(docker ps --all --quiet --no-trunc --filter "name=^/?${owned_name}$")" || return 1
  [[ -z "$remaining" ]]
}
teardown() {
  local status=$?
  if [[ "$armed" == 0 && "$start_invoked" == 1 ]] && ! stop_failed_controller; then
    printf '%s\n' CERTOPS_STORE_ISSUANCE_START_CLEANUP_UNVERIFIED >&2
    return 1
  fi
  if [[ "$work" =~ ^/var/tmp/tt-store-controller\.[A-Za-z0-9]{8}$ ]]; then rm -rf -- "$work" || status=1; fi
  return "$status"
}
trap teardown EXIT
trap 'exit 1' INT TERM
curl -fsS --proto '=https' --max-time 90 "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$source_sha" -o "$work/source.zip"
printf '%s  %s\n' "$archive_sha" "$work/source.zip" | sha256sum --check --status
python3 - "$work" "$source_sha" <<'PY'
import pathlib, sys, zipfile
root, sha = pathlib.Path(sys.argv[1]), sys.argv[2]
infra = 'infra/certops-adcs/'
files = [*(infra + name for name in ('run-store-calibration-controller.cjs', 'store-calibration-issuance-https.cjs', 'store-calibration-issuance-check.cjs',
         'store-collector-checkpoint-relay.cjs', 'store-native-proof-review.cjs', 'store-cut-custody-https.cjs',
         'store-collector-cut-custody.cjs', 'store-calibration-retained-files.cjs', 'store-calibration-retention.cjs',
         'store-cng-receipt-diagnostic.cjs', 'store-acme-retention-admission.cjs', 'store-acme-receiver-request.cjs',
         'store-acme-python-runtime.json', 'store-acme-age-runtime.json', 'store-noiis-controller-pins.json',
         'store-admitted-main-candidate.cjs', 'store-admitted-main-candidate.json',
         'store-controller-source-review-pins.json')),
         'scripts/certops-acme-store-private-stage.cjs', 'scripts/certops-acme-store-media-intake.cjs',
         'scripts/certops-adcs-store-media-preflight.js', 'scripts/windows-signing-targets.cjs',
         'tests/e2e/helpers/certops-windows-installed-paths.js']
with zipfile.ZipFile(root/'source.zip') as archive:
    for name in files:
        record = archive.getinfo(f'tokentimer-core-{sha}/{name}')
        if not 0 < record.file_size < 131072:
            raise ValueError('Unbounded controller role source')
        target = root/'source'/name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.read(record))
PY

# A protected dispatch never overwrites evidence from another attempt.
mkdir -m 700 -- "$mount"
start_invoked=1
id="$(docker run --rm -d --pull=never --network host --name "$owned_name" --label "org.tokentimer.store-campaign=$manifest" \
  --label "org.tokentimer.store-launch=$launch" \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 --no-healthcheck --entrypoint node \
  --env CERTOPS_ADCS_DISPOSABLE_LAB=1 --env-file "$role/issuance-db.env" \
  -v /etc/ttqualification/api.key:/etc/ttqualification/api.key:ro -v /etc/ttqualification/api.pem:/etc/ttqualification/api.pem:ro \
  -v "$role:/run/store-role:ro" -v "$mount:/run/store-evidence:rw" \
  -v "$work/source/infra/certops-adcs:/app/infra/certops-adcs:ro" \
  -v "$work/source/scripts:/app/scripts:ro" -v "$work/source/tests:/app/tests:ro" \
  "$api_image" /app/infra/certops-adcs/run-store-calibration-controller.cjs /run/store-role/controller.json)"
[[ "$id" =~ ^[a-f0-9]{64}$ ]]
for attempt in $(seq 1 20); do
  if docker logs "$id" 2>/dev/null | grep -Fxq CERTOPS_STORE_ISSUANCE_SOURCE_READY; then
    [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]]
    armed=1
    printf 'CERTOPS_STORE_ISSUANCE_SOURCE=%s\n' "$id"
    exit 0
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]]
  sleep 1
done
exit 1
