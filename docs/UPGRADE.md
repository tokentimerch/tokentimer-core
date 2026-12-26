# Upgrade Core

Use the target release notes to choose a supported transition. Keep the API, dashboard, workers, configuration, and chart from the same release. Source-development updates are covered in [DEVELOPMENT.md](https://github.com/tokentimerch/tokentimer-core/blob/main/DEVELOPMENT.md).

## Before upgrading

1. Record the running version, image tags or digests, and Compose files or Helm values.
2. Back up the database **and matching secrets and configuration** using [Backup and restore](BACKUP_RESTORE.md). Preserve `SESSION_SECRET`, the SSO keyring, CertOps wrapping keys, and agent state where configured.
3. Read migration and compatibility notes for the target release. For agents, follow [upgrade ordering](https://github.com/tokentimerch/tokentimer-core/blob/main/docs/certops/agent/operations.md).
4. Plan downtime if the release requires it. Keep the recovery set available before starting.

### Upgrading to 0.24.0 system admin removal

System admins automatically become Manager of every workspace. From 0.24.0, when you remove the role, that person loses this automatic access. They keep access they were given another way, and people they invited keep theirs.

Automatic access from before the upgrade stays, even if you remove the role later, because TokenTimer cannot tell whether someone else also gave it. The exception is access managed by SSO: once the person has signed in on 0.24.0, removing the role lowers it to Viewer if their groups give only Viewer, and removes it if strict sync is on and no group gives it.

**Operator action:** Do not remove the role until every API replica runs 0.24.0. Then [list former system administrators](authentication/administration.md#former-system-administrators) and remove the access they no longer need. An older replica can leave automatic access in place or lose the record of its origin. The list includes both cases.

If no workspace is left, the person joins the [Default workspace](authentication/roles.md#default-workspace-on-join) as Manager at their next sign-in. To prevent this, first set their role to **Viewer** in one workspace.

### Upgrading to 0.17.0 fingerprint inventory

Follow [fingerprint inventory upgrade guidance](CONFIGURATION.md#upgrading-to-fingerprint-inventory) before enabling the new CertOps actions. Back up the database and matching secrets, drain old automation, prevent lifecycle writes, and deploy matching API, workers and ingestion with migrations 62–66. Review ambiguous historical retirement evidence and verify grouping, rotation, endpoint removal/re-add, quota and decommission eligibility before resuming automation. Legacy retirement clients must supply the expected certificate identity. Reverting images does not reverse these migrations.

## Docker Compose

From the installed Compose directory, update the deployment files to the target release and review `.env.example` changes without overwriting your `.env`. Set `TT_IMAGE_TAG` to the selected published release in `.env`. If `TT_IMAGE_TAG` was exported in the current shell, run `unset TT_IMAGE_TAG` so Compose reads the value from `.env`.

Keep the original Compose project name, environment-file options and additional `-f` files in their original order for every command below.

Then run:

```bash
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --no-build
docker compose -f docker-compose.yml -f docker-compose.images.yml ps -a
docker compose -f docker-compose.yml -f docker-compose.images.yml logs --tail 100 migrations api
curl http://localhost:4000/health
```

Confirm migrations exited successfully and every long-running service is healthy. Use the public API URL too if the deployment sits behind a proxy.

## Kubernetes

Review the target chart's values and release notes. Keep your deployment settings and secrets in the values file. Update or remove custom image tags and digests for the API, dashboard, and workers so they match the target release. Helm can report a successful upgrade with old images when you use `--reuse-values`. This option also leaves out settings that are new in the target chart. For example, an upgrade from 0.23.0 has no `auto-sync-requests` Deployment, so **Sync now** requests wait for the next auto-sync CronJob run. Use `--reset-then-reuse-values` instead to load the new defaults and keep your own settings.

```bash
read -r -p 'Target Core chart version: ' CORE_CHART_VERSION
helm upgrade tokentimer oci://ghcr.io/tokentimerch/charts/tokentimer \
  --version "$CORE_CHART_VERSION" -f my-values.yaml -n tokentimer --wait
kubectl rollout status deployment/tokentimer-api -n tokentimer
kubectl rollout status deployment/tokentimer-dashboard -n tokentimer
kubectl get jobs,cronjobs -n tokentimer
```

Check that the API, dashboard, `auto-sync-requests` Deployment, and six worker CronJobs reference the target images. The API runs migrations at startup. Check its logs if the rollout fails. CronJob changes apply to subsequent Jobs.

## Verify the result

Sign in, check the inventory and workspace recipients, run the SMTP test, and inspect discovery/delivery worker results. Follow [First asset and alert check](FIRST_ASSET.md) when verifying the full notification path. If you use CertOps, confirm agent compatibility and renewal state before scheduling real work.

If you adopt a database with SSO, verify local administrator access and select a single enabled provider in **SSO Providers** if more than one is enabled. Verify sign-in through the selected provider before directing users to the new installation. See [changing providers](AUTHENTICATION.md#single-sign-on).

### Weekly digest schedules

**Operator action:** Existing workspaces default to Monday after upgrading. If a custom cron previously sent your digest on another day, select the previous **Weekly digest day** in **Alert Preferences**. The worker checks hourly by default. For narrower windows, set `WORKER_WEEKLY_DIGEST_CRON` in Compose or `worker.cronjobs.weeklyDigest.schedule` in Helm to `*/15 * * * *` and make sure a check falls inside the window. [Worker schedules](../apps/worker/queue-architecture.md#default-schedules)

## Recover a failed upgrade

Stop and inspect migration and application logs. Reverting an image or running `helm rollback` does not undo database migrations. Use the release's recovery instructions and a matching database/configuration backup; do not start an older binary against a changed schema unless that transition is explicitly supported.

## Dashboard errors after deployment

An open browser tab can still reference lazy page chunks from an older Vite
build after a deployment replaces those assets. The dashboard recognizes known
dynamic import and CSS preload failures and offers a refresh with an unsaved
changes warning. It never refreshes automatically, because a failed navigation
can occur while an operator is editing a form. Optional import failures show a non-destructive notice that keeps the current page and unsaved form state mounted until the operator chooses to refresh.

A tab-scoped session marker remembers a refresh attempt for one minute. If a
loader failure recurs during that interval, the error screen explains that the
refresh did not resolve the problem. Refresh remains an explicit user action,
including when session storage is unavailable, so recovery cannot loop.
Unrelated application errors retain the normal error boundary message.

If refreshing does not help, check connectivity and ensure the deployment serves
the current HTML and its referenced assets consistently. Retaining previous
hashed assets during a rollout can keep older tabs working. Loader failures can
also indicate network problems; they do not prove that a deployment occurred.
