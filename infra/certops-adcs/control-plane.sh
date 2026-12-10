#!/usr/bin/env bash
# Disposable Linux control-plane setup for the protected AD CS lab provisioner.
# Checks out the exact public candidate, starts actual isolated API/PostgreSQL
# and test TLS, and accepts only the explicit experimental lease selector.
# Private fixture credentials stay inside the lab; reports expose public facts.
set -euo pipefail
candidate="${1#*=}"
[[ "$candidate" =~ ^[a-f0-9]{40}$ ]] || { echo 'Invalid candidate SHA' >&2; exit 1; }
journal_phase_arg="${2:-journal_phase=none}"
journal_phase="${journal_phase_arg#*=}"
case "$journal_phase" in none|keygen_intent|prepared|submitting|issued|installing|accepted-before-bind|bound-before-complete) ;; *) echo 'Unsupported journal phase experiment' >&2; exit 1 ;; esac
measure_arg="${4:-0}"
case "$measure_arg" in
  0|1) measure="$measure_arg" ;;
  controller_measure=0|controller_measure=1) measure="${measure_arg#*=}" ;;
  *) echo 'CERTOPS_CONTROLLER_FAILURE=arguments:1' >&2; exit 1 ;;
esac
if [[ "$measure" == 1 ]]; then
  controller_phase=arguments
  trap 'status=$?; if (( status != 0 )); then printf "CERTOPS_CONTROLLER_FAILURE=%s:%d\n" "$controller_phase" "$status" >&2; fi' EXIT
  case "$candidate" in
    64cbed03a2b6186f40f5da4373e1b6e1920b8076) controller_schema=certops-adcs-store-controller-v1 ;;
    12f570fdc8fc617c821a422ae0e189f916ba46c2) controller_schema=certops-adcs-store-controller-v2 ;;
    __TT_PINNED_STORE_CALIBRATION_SOURCE__) controller_schema=certops-adcs-store-controller-v2 ;;
    *) echo 'Controller measurement requires the exact approved source' >&2; exit 1 ;;
  esac
  [[ "$journal_phase" == none ]] || { echo 'Controller measurement refuses journal experiments' >&2; exit 1; }
fi
ttl24h_arg="${3:-adcs_ttl24h=0}"
ttl24h="${ttl24h_arg#*=}"
case "$ttl24h" in 0|1) ;; *) echo 'Unsupported default TTL qualification selector' >&2; exit 1 ;; esac
[[ "$ttl24h" == 0 || "$journal_phase" == none ]] || { echo 'Default TTL qualification cannot combine timing experiments' >&2; exit 1; }
[[ "$measure" == 0 || "$ttl24h" == 0 ]] || { echo 'Controller measurement requires the ordinary lab lease' >&2; exit 1; }
api_certificate_days=1
if [[ "$ttl24h" == 1 ]]; then api_certificate_days=7; fi
workspace=/opt/ttqualification
test ! -e "$workspace" || { echo 'Refusing existing qualification workspace' >&2; exit 1; }
if [[ "$measure" == 1 ]]; then controller_phase=package-setup; fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q git openssl nginx ca-certificates curl
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
apt-get update -q
apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
if [[ "$measure" == 1 ]]; then controller_phase=checkout; fi
git clone --no-checkout https://github.com/tokentimerch/tokentimer-core.git "$workspace"
git -C "$workspace" checkout --detach "$candidate"
test "$(git -C "$workspace" rev-parse HEAD)" = "$candidate"
cd "$workspace"
compose_files=(-f deploy/compose/docker-compose.test.yml)
if [[ "$journal_phase" != none ]]; then
  cat > "$workspace/qualification-journal-timing.yml" <<'TIMING'
services:
  api:
    environment:
      CERTOPS_JOB_LEASE_SECONDS: '60'
      CERTOPS_LEASE_HARD_GRACE_MS: '60000'
TIMING
  compose_files+=(-f "$workspace/qualification-journal-timing.yml")
fi
if [[ "$measure" == 1 ]]; then controller_phase=compose; fi
docker compose "${compose_files[@]}" up -d --build postgres api mailhog
if [[ "$measure" == 1 ]]; then controller_phase=api-health; fi
for attempt in $(seq 1 120); do
  if curl -fsS http://127.0.0.1:4000/health >/dev/null; then break; fi
  sleep 2
done
curl -fsS http://127.0.0.1:4000/health >/dev/null
if [[ "$measure" == 1 ]]; then controller_phase=tls; fi
install -d -m 700 /etc/ttqualification
openssl req -x509 -newkey rsa:2048 -nodes -days "$api_certificate_days" -subj /CN=tt-control.lab.certops.test -addext subjectAltName=DNS:tt-control.lab.certops.test,IP:10.64.0.6 -keyout /etc/ttqualification/api.key -out /etc/ttqualification/api.pem >/dev/null 2>&1
chmod 600 /etc/ttqualification/api.key
cat > /etc/nginx/conf.d/ttqualification.conf <<'NGINX'
server {
  listen 10.64.0.6:443 ssl;
  ssl_certificate /etc/ttqualification/api.pem;
  ssl_certificate_key /etc/ttqualification/api.key;
  location / {
    proxy_pass http://127.0.0.1:4000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_http_version 1.1;
    proxy_buffering off;
  }
}
NGINX
nginx -t
systemctl restart nginx
curl --cacert /etc/ttqualification/api.pem -fsS https://10.64.0.6/ >/dev/null
if [[ "$measure" == 1 ]]; then
  controller_phase=controller-measurement
  # The API uses bind-mounted sources. Inspect both the checkout and the
  # actual running container, rather than treating the image ID as source proof.
  [[ "$(git -C "$workspace" rev-parse HEAD)" == "$candidate" ]]
  git_status="$(git -C "$workspace" status --porcelain --untracked-files=all -- apps/api packages)"
  git_untracked="$(git -C "$workspace" ls-files --others -- apps/api packages)"
  [[ -z "$git_status" && -z "$git_untracked" ]]
  api_tree="$(git -C "$workspace" rev-parse HEAD:apps/api)"
  packages_tree="$(git -C "$workspace" rev-parse HEAD:packages)"
  [[ "$api_tree" =~ ^[a-f0-9]{40}$ && "$packages_tree" =~ ^[a-f0-9]{40}$ ]]
  ids="$(docker compose "${compose_files[@]}" ps --quiet --no-trunc api)"
  [[ "$ids" =~ ^[a-f0-9]{64}$ ]]
  receipt="$(docker inspect "$ids" | python3 -c "$(cat <<'PY'
import base64, json, os, re, sys
workspace, source, api, packages, container_id, schema = sys.argv[1:]
containers = json.load(sys.stdin)
if len(containers) != 1:
    raise SystemExit('Expected one API container')
container = containers[0]
image = container.get('Image', '')
if (container.get('Id') != container_id or container.get('State', {}).get('Running') is not True
        or not re.fullmatch(r'sha256:[a-f0-9]{64}', image)):
    raise SystemExit('API container is not running with an identified image')
mounts = container.get('Mounts')
if not isinstance(mounts, list):
    raise SystemExit('Missing API container mounts')
# Anonymous dependency volumes are expected. No other nested mount may
# shadow files in the source checkout.
dependency_volumes = {
    '/app/apps/api/node_modules',
    '/app/packages/webhook-safety/node_modules',
    '/app/packages/config/node_modules',
    '/app/packages/contracts/node_modules',
    '/app/packages/mcp/node_modules',
}
for source_dir, destination in [('apps/api', '/app/apps/api'), ('packages', '/app/packages')]:
    expected = os.path.join(workspace, source_dir)
    found = [m for m in mounts if m.get('Destination') == destination]
    if (len(found) != 1 or found[0].get('Type') != 'bind'
            or found[0].get('Source') != expected or os.path.realpath(expected) != expected):
        raise SystemExit('API source mount mismatch')
    for mount in mounts:
        target = mount.get('Destination', '')
        if target.startswith(destination + '/') and (target not in dependency_volumes or mount.get('Type') != 'volume'):
            raise SystemExit('Unexpected nested API source mount')
report = dict(schema=schema, sourceCommit=source, apiTree=api, packagesTree=packages, apiImageId=image)
if schema == 'certops-adcs-store-controller-v2':
    report['apiContainerId'] = container_id
print(base64.b64encode(json.dumps(report, separators=(',', ':')).encode()).decode())
PY
)" "$workspace" "$candidate" "$api_tree" "$packages_tree" "$ids" "$controller_schema")"
  [[ "$(git -C "$workspace" rev-parse HEAD)" == "$candidate" ]]
  git_status="$(git -C "$workspace" status --porcelain --untracked-files=all -- apps/api packages)"
  git_untracked="$(git -C "$workspace" ls-files --others -- apps/api packages)"
  [[ -z "$git_status" && -z "$git_untracked" ]]
  echo "CERTOPS_CONTROLLER=$receipt"
fi
echo 'CERTOPS_STAGE=private-https-control-plane-running'
# Public TLS trust material only. No API/domain credentials or private key.
cat /etc/ttqualification/api.pem
