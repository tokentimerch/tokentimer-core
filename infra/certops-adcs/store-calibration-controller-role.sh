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
id=''
armed=0
teardown() {
  if [[ "$armed" == 0 && "$id" =~ ^[a-f0-9]{64}$ ]]; then docker stop --time 8 "$id" >/dev/null 2>&1 || true; fi
  for file in "$work"/*.cjs "$work"/source.zip; do if [[ -f "$file" ]]; then rm -- "$file"; fi; done
  rmdir -- "$work" || true
}
trap teardown EXIT
curl -fsS --proto '=https' --max-time 90 "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$source_sha" -o "$work/source.zip"
printf '%s  %s\n' "$archive_sha" "$work/source.zip" | sha256sum --check --status
python3 - "$work" "$source_sha" <<'PY'
import pathlib, sys, zipfile
root, sha = pathlib.Path(sys.argv[1]), sys.argv[2]
files = ('run-store-calibration-controller.cjs', 'store-calibration-issuance-https.cjs', 'store-calibration-issuance-check.cjs',
         'store-collector-checkpoint-relay.cjs', 'store-native-proof-review.cjs', 'store-cut-custody-https.cjs',
         'store-collector-cut-custody.cjs', 'store-calibration-retained-files.cjs', 'store-calibration-retention.cjs',
         'store-cng-receipt-diagnostic.cjs')
with zipfile.ZipFile(root/'source.zip') as archive:
    for name in files:
        prefix = f'tokentimer-core-{sha}/infra/certops-adcs/'
        record = archive.getinfo(prefix + name)
        if not 0 < record.file_size < 131072:
            raise ValueError('Unbounded controller role source')
        (root/name).write_bytes(archive.read(record))
PY

# A protected dispatch never overwrites evidence from another attempt.
mkdir -m 700 -- "$mount"
id="$(docker run --rm -d --pull=never --network host --name "$owned_name" --label "org.tokentimer.store-campaign=$manifest" \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 0:0 --no-healthcheck --entrypoint node \
  --env CERTOPS_ADCS_DISPOSABLE_LAB=1 --env-file "$role/issuance-db.env" \
  -v /etc/ttqualification/api.key:/etc/ttqualification/api.key:ro -v /etc/ttqualification/api.pem:/etc/ttqualification/api.pem:ro \
  -v "$role:/run/store-role:ro" -v "$mount:/run/store-evidence:rw" -v "$work:/app/infra/certops-adcs:ro" \
  "$api_image" /app/infra/certops-adcs/run-store-calibration-controller.cjs /run/store-role/controller.json)"
[[ "$id" =~ ^[a-f0-9]{64}$ ]]
for attempt in $(seq 1 20); do
  if docker logs "$id" 2>/dev/null | grep -Fxq CERTOPS_STORE_ISSUANCE_SOURCE_READY; then
    armed=1
    printf 'CERTOPS_STORE_ISSUANCE_SOURCE=%s\n' "$id"
    exit 0
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' "$id")" == true ]]
  sleep 1
done
exit 1
