# TokenTimer Core - Local Development

## Quick Start

Run these commands from the repository root. They work in Windows PowerShell,
Git Bash, WSL, Linux, and macOS.

```bash
pnpm install
pnpm run dev
```

Optional: copy `.env.example` to `.env` when you need custom values (without it, local dev defaults apply).

`pnpm run dev` starts PostgreSQL in Docker (when Docker is available), then runs database migrations when the API starts, then:

- API on http://localhost:4000
- Dashboard on http://localhost:5173
- Worker runner for discovery, delivery, auto-sync, endpoint checks, and weekly digest scheduling

The dashboard dev server listens locally by default. The Docker dev profile publishes port 5173 on loopback. Dashboard builds expose only the public `VITE_*` settings listed in `apps/dashboard/vite.config.js`.

Use `pnpm run dev:noDB` to skip the Docker PostgreSQL step when you already run the database yourself. Run migrations yourself first:

```bash
pnpm run migrate
pnpm run dev:noDB
```

The worker runner uses **cron mode by default**. `WORKER_*_INTERVAL_MS`
variables are ignored unless the matching `WORKER_*_CRON` is set to `interval`
(or `0`, `false`, `off`).

The worker runner uses the same cron schedules as the Kubernetes CronJobs by
default. Jobs wait for their next scheduled run; they do not run immediately on
startup unless a `*_RUN_ON_START=true` variable is set. For local development,
`pnpm run dev` also uses `--safe-local-defaults`, so auto-sync and endpoint
checks do not inherit a global `WORKER_RUN_ON_START=true` unless their
worker-specific variable is set.

Stop the full local stack with `Ctrl+C`.

If the dashboard shows enterprise demo data or a mock API profile switcher, another
process is still bound to port 4000. The core API only listens after PostgreSQL is
ready, so another development stack can keep serving mock data on `:4000`
while Core dev is starting.

Check and free the ports:

```bash
pnpm run dev:ports:check
# Stop the owning process identified by the port check before continuing.
pnpm run dev
```

## Environment

Copy the root example when you need custom values:

```bash
cp .env.example .env
```

`pnpm run dev` works without a root `.env`: it applies the same local defaults as
`.env.example` and starts PostgreSQL in Docker with matching credentials.

Minimum local development variables (also the defaults when `.env` is absent):

```bash
NODE_ENV=development
SESSION_SECRET=dev_session_secret_change_in_production

DB_HOST=localhost
DB_PORT=5432
DB_NAME=tokentimer
DB_USER=tokentimer
DB_PASSWORD=password

ADMIN_EMAIL=admin@localhost.local
ADMIN_PASSWORD=AdminPassword123!
ADMIN_NAME=Administrator

APP_URL=http://localhost:5173
API_URL=http://localhost:4000

# Optional: override worker cron schedules. Defaults match Kubernetes Helm.
# WORKER_DISCOVERY_CRON="*/5 * * * *"
# WORKER_DELIVERY_CRON="1/5 * * * *"
# WORKER_AUTO_SYNC_CRON="*/1 * * * *"
# WORKER_ENDPOINT_CHECK_CRON="*/1 * * * *"
# WORKER_WEEKLY_DIGEST_CRON="0 * * * *"
# WORKER_CERTOPS_CRON="*/1 * * * *"
```

The root `migrate` and `dev:*` scripts load this file before starting package
scripts.

## PostgreSQL

`pnpm run dev` starts PostgreSQL automatically via Docker Compose
(`deploy/compose/docker-compose.postgres.yml`) using the `DB_*` values from
your root `.env`. The container is left running when you stop the dev stack.

Start PostgreSQL on its own:

```bash
pnpm run dev:postgres
```

Skip auto-start when the API should connect to an existing database:

```bash
pnpm run dev:noDB
```

Manual Docker (alternative to `dev:postgres`):

```bash
docker run -d --name tokentimer-pg -p 5432:5432 -e POSTGRES_USER=tokentimer -e POSTGRES_PASSWORD=password -e POSTGRES_DB=tokentimer postgres:17
```

If PostgreSQL was previously created with different credentials, reset the dev volume:

```bash
docker compose -f deploy/compose/docker-compose.postgres.yml down -v
```

If the container already exists:

```bash
docker start tokentimer-pg
```

## Useful Commands

```bash
pnpm run dev
pnpm run dev:noDB          # external DB: run `pnpm run migrate` first
pnpm run dev:postgres
pnpm run dev:ports:check
pnpm run migrate           # manual migrations (dev:noDB, CI, or one-off)
pnpm run dev:api
pnpm run dev:dashboard
pnpm run dev:worker
```

Worker-only commands:

```bash
pnpm --filter @tokentimer/worker dev
pnpm --filter @tokentimer/worker dev:discovery
pnpm --filter @tokentimer/worker dev:delivery
pnpm --filter @tokentimer/worker dev:auto-sync
pnpm --filter @tokentimer/worker dev:endpoint-check
pnpm --filter @tokentimer/worker dev:weekly-digest
pnpm --filter @tokentimer/worker dev:certops
```

One-shot worker commands remain available for tests, CI, and Kubernetes CronJobs:

```bash
pnpm --filter @tokentimer/worker start:discovery
pnpm --filter @tokentimer/worker start:delivery
pnpm --filter @tokentimer/worker start:auto-sync
pnpm --filter @tokentimer/worker start:endpoint-check
pnpm --filter @tokentimer/worker start:weekly-digest
pnpm --filter @tokentimer/worker start:certops
```

## Helm smoke test

The Helm smoke test verifies API health, dashboard, CertOps controller and auto-sync request listener readiness, and completion of one Job from each of the six worker CronJobs in a disposable cluster.

### Prerequisites

- Docker
- `kubectl`
- Helm
- Python 3
- [kind](https://kind.sigs.k8s.io/)
- A working internet connection to pull the required container images and Helm charts

### Run locally

Create a Kubernetes cluster using a version compatible with the chart requirements:

```bash
kind create cluster \
  --name ephemeral-smoke-test-cluster \
  --image kindest/node:v1.35.0@sha256:452d707d4862f52530247495d180205e029056831160e22870e37e3f6c1ac31f

kubectl cluster-info \
  --context kind-ephemeral-smoke-test-cluster
```

Install the chart prerequisites (ServiceMonitor CRD, CloudNativePG and cert-manager), using the same versions and commands as the CI workflow:

```bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo update

kubectl apply -f https://raw.githubusercontent.com/prometheus-community/helm-charts/main/charts/kube-prometheus-stack/charts/crds/crds/crd-servicemonitors.yaml

kubectl wait \
  --for=condition=Established \
  crd/servicemonitors.monitoring.coreos.com \
  --timeout=30s

helm install cnpg-operator cnpg/cloudnative-pg \
  --namespace cnpg-system \
  --create-namespace \
  --version 0.23.0 \
  --wait

helm install cert-manager oci://quay.io/jetstack/charts/cert-manager \
  --version v1.20.4 --namespace cert-manager --create-namespace \
  --set crds.enabled=true --wait --timeout 5m
kubectl create namespace tokentimer
kubectl create secret generic certops-api-token --namespace tokentimer \
  --from-literal=token="$(printf 'ttx_%016x_%064x' 0 0)"
```

For unreleased changes, build and load the API, dashboard, worker and controller images and pass their tags as shown in the [CI Helm smoke job](.github/workflows/ci.yml).

Install TokenTimer using the smoke-test values. `config.adminEmail` is required by the chart even when the smoke-test values leave it empty:

```bash
helm install tokentimer ./deploy/helm \
  --namespace tokentimer \
  --create-namespace \
  -f deploy/helm/ci/ci-values-smoke-test.yaml \
  --set config.adminEmail=admin@example.com \
  --set api.env.NODE_ENV=development
```

Run the CI check with the disposable cluster context. It waits for the Deployments and launches each unsuspended CronJob once. The run uses an empty queue to check startup and database access.

```bash
bash scripts/helm-smoke-verify.sh kind-ephemeral-smoke-test-cluster
```

Run the health check from inside the cluster. Use `--attach` so the command waits for the curl response. The test pod must use labels permitted by the API NetworkPolicy:

```bash
response=$(kubectl run smoke-test \
  --image=curlimages/curl:8.12.1 \
  --restart=Never \
  --namespace=tokentimer \
  --labels='app.kubernetes.io/component=auto-sync,app.kubernetes.io/instance=tokentimer,app.kubernetes.io/name=tokentimer' \
  --attach \
  --quiet \
  --command -- \
  curl -sS --connect-timeout 5 --max-time 10 \
  -w '\n%{http_code}\n' \
  http://tokentimer-api:4000/health)

http_code=$(printf '%s\n' "$response" | tail -n 1)
body=$(printf '%s\n' "$response" | sed '$d')

echo "HTTP status: $http_code"

if [ "$http_code" != "200" ]; then
  echo "API returned HTTP $http_code"
  exit 1
fi

if ! echo "$body" | grep -q '"status":"healthy"'; then
  echo "API is not healthy"
  exit 1
fi

echo "API health check passed"
```

The check fails unless the response is HTTP `200` with a JSON body containing `"status":"healthy"`.

### Troubleshooting

Inspect the Deployments, Jobs, recent events and pod logs:

```bash
kubectl get deployment,cronjob,job,pod -n tokentimer
kubectl get events -n tokentimer --sort-by=.metadata.creationTimestamp
kubectl logs -n tokentimer deployment/tokentimer-api
helm status tokentimer -n tokentimer
```

### Cleanup

```bash
helm uninstall tokentimer -n tokentimer
kind delete cluster --name ephemeral-smoke-test-cluster
```

## Worker Runner

`apps/worker/src/runner.js` is the long-running worker scheduler used by local
development and Docker Compose. It reuses the existing one-shot job functions and
does not duplicate business logic.

Examples:

```bash
node apps/worker/src/runner.js discovery
node apps/worker/src/runner.js delivery
node apps/worker/src/runner.js auto-sync
node apps/worker/src/runner.js endpoint-check
node apps/worker/src/runner.js weekly-digest
node apps/worker/src/runner.js certops
node apps/worker/src/runner.js all
node apps/worker/src/runner.js discovery --once
```

Schedules are explicit and configurable. Cron defaults match
`deploy/helm/values.yaml`:

| Worker | Cron variable | Default schedule | Runs on start |
|--------|---------------|------------------|---------------|
| Alert Discovery | `WORKER_DISCOVERY_CRON` | `*/5 * * * *` | No |
| Alert Delivery | `WORKER_DELIVERY_CRON` | `1/5 * * * *` | No |
| Auto Sync | `WORKER_AUTO_SYNC_CRON` | `*/1 * * * *` | No |
| Endpoint Check | `WORKER_ENDPOINT_CHECK_CRON` | `*/1 * * * *` | No |
| Weekly Digest | `WORKER_WEEKLY_DIGEST_CRON` | `0 * * * *` | No |
| CertOps Maintenance | `WORKER_CERTOPS_CRON` | `*/1 * * * *` | No |

```bash
WORKER_DISCOVERY_CRON="*/5 * * * *"
WORKER_DELIVERY_CRON="1/5 * * * *"
WORKER_AUTO_SYNC_CRON="*/1 * * * *"
WORKER_ENDPOINT_CHECK_CRON="*/1 * * * *"
WORKER_WEEKLY_DIGEST_CRON="0 * * * *"
WORKER_CERTOPS_CRON="*/1 * * * *"
WORKER_RUN_ON_START=false
WORKER_EXIT_ON_ERROR=false
```

Cron schedules use the process/container timezone. Set `TZ` in
`deploy/compose/.env` to change the scheduler timezone. The worker evaluates the
chosen digest weekday in that timezone. The delivery window uses the workspace
timezone. For 15-minute checks, set `WORKER_WEEKLY_DIGEST_CRON` to `*/15 * * * *`.

### Supported cron syntax

The runner accepts standard five-field cron expressions
(`minute hour day-of-month month day-of-week`):

- `*` any value
- `*/n` or `n/m` step values
- exact integers, ranges (`n-m`), and comma-separated lists
- day-of-week `0-7` where `0` and `7` are Sunday

When both day of month and day of week are restricted, a run matches either
field, while the month must still match. For example, `0 9 31 2 1` runs at 09:00
on Mondays in February.

Not supported: named months or weekdays, `L`, `W`, or `#` modifiers.

Set a worker cron variable to `interval`, `0`, `false`, or `off` to use legacy
millisecond interval mode instead:

```bash
WORKER_DISCOVERY_CRON=interval
WORKER_DISCOVERY_INTERVAL_MS=60000
```

### Worker failure observability

`WORKER_EXIT_ON_ERROR=false` (default) logs job failures and keeps the runner
process alive so Docker does not restart-loop on transient errors. Monitor worker
health with:

- structured logs: `worker-runner-job-failure`
- Prometheus when `ENABLE_METRICS=true` and `PUSHGATEWAY_URL` is set:
  `runner_up`, `auto_sync_last_run_timestamp`, `weekly_digest_last_run_success`,
  `alerts_delivery_last_success_unix`, and related counters
- set `WORKER_EXIT_ON_ERROR=true` to exit the container on the first unhandled
  job error (Compose `restart: unless-stopped` will recover the process)

Weekly digest does not inherit the global `WORKER_RUN_ON_START` setting. Set
`WORKER_WEEKLY_DIGEST_RUN_ON_START=true` if you need to run it immediately.

The worker `dev` script passes `--safe-local-defaults`, so auto-sync and
endpoint checks do not run on start during local development even if
`WORKER_RUN_ON_START=true` is present. Use the worker-specific
`WORKER_AUTO_SYNC_RUN_ON_START=true` or
`WORKER_ENDPOINT_CHECK_RUN_ON_START=true` variables when immediate local runs
are intentional.

## Docker Compose

Docker Compose uses the long-running worker runner with the same explicit cron
schedules as Kubernetes. Each worker runs in its own container
(`worker-discovery`, `worker-delivery`, and so on). The worker image default
`CMD` runs `runner.js all` in a single process when the image is started without
an override.

`restart: unless-stopped` is kept only for crash recovery, not as the scheduler.
Worker containers default to `TZ=UTC` so cron schedules match Helm.

```bash
cd deploy/compose
docker compose up -d
```

For backend in Docker with local dashboard hot reload:

```bash
cd deploy/compose
docker compose up -d postgres api worker-discovery worker-delivery worker-auto-sync worker-endpoint-check worker-weekly-digest worker-certops

cd ../..
pnpm run dev:dashboard
```

## Production Scheduling Model

- Docker Compose: use the long-running worker runner with Kubernetes-matching
  cron schedules.
- Kubernetes: keep using CronJobs for periodic one-shot tasks, or deploy the
  runner as a Deployment when an in-process scheduler is preferred.

The existing one-shot worker scripts are intentionally preserved for Kubernetes
CronJobs, CI, tests, and manual operations.

## Checks

```bash
curl http://localhost:4000/health
curl http://localhost:5173
```

## Auto-sync implementation and regression checks

Maintainers can use [Auto-sync internals](.github/maintainers/AUTO_SYNC_INTERNALS.md) for transaction fencing, ownership, cleanup and disposable-database regression procedures. The operator setup path is [Import assets and keep them current](docs/AUTO_SYNC.md).

## Test, CI, and local orchestration

| Variable                    | Description                               | Default value           | Scope              |
| --------------------------- | ----------------------------------------- | ----------------------- | ------------------ |
| `CI`                        | Standard CI marker                        | `unset`                 | CI pipelines       |
| `CONTRACT_API_REQUIRED`     | Fail contract tests if API is unavailable | `unset`                 | Contract tests     |
| `TEST_API_URL`              | Integration test API endpoint             | `http://localhost:4000` | Integration tests  |
| `TEST_MODE`                 | Test behavior switch                      | `unset`                 | Tests              |
| `NODE_V8_COVERAGE`          | V8 coverage output path                   | `unset`                 | Coverage           |
| `TT_ALLOW_FORCE_INSTALL`    | Permit force install in test bootstrap    | `unset`                 | Tests              |
| `TT_AUTO_INSTALL_TEST_DEPS` | Auto install missing test deps            | `unset`                 | Tests              |
| `TT_FORCE_INSTALL`          | Force dependency install in tests         | `unset`                 | Tests              |
| `TT_IMAGE_TAG`              | Docker image tag for tests                | `unset`                 | Test orchestration |
| `TT_SKIP_COMPOSE_BUILD`     | Skip docker compose build step            | `unset`                 | Test orchestration |
| `TT_TEST_API_PORT`          | API port used by test compose             | `4000`                  | Test compose       |
| `TT_TEST_DB_PORT`           | DB port used by test compose              | `5432`                  | Test compose       |
| `TT_TEST_MAILHOG_SMTP_PORT` | MailHog SMTP port in tests                | `1025`                  | Test compose       |
| `TT_TEST_MAILHOG_UI_PORT`   | MailHog UI port in tests                  | `8025`                  | Test compose       |
| `TT_TEST_SUITE`             | Select subset of test suites              | `unset`                 | Test selection     |
