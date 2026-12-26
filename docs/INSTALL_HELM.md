# Install Core with Helm

Deploy the API and dashboard with in-cluster PostgreSQL and six scheduled workers. You’ll sign in through one HTTPS hostname and check that a sample reminder reaches your inbox.

You need Kubernetes 1.29+, Helm 3.14+, `kubectl`, Bash, an Ingress controller and access to the published Core chart. For an existing database or Secrets, [prepare those settings](install/helm-options.md) before installing.

Use a cluster where you can install the operator or ask a cluster administrator to do it. You need permission to deploy in `tokentimer` and read the bootstrap Secret. The default database needs persistent storage for three instances, 10 GiB each.

**Tested on Core 0.21.1** with CloudNativePG and Traefik on a local Kubernetes cluster. Fresh installs with generated and pre-existing Secrets both passed HTTPS sign-in and a page refresh in Chromium. A separate upgrade from 0.21.0 preserved the sample asset and Secrets. A scheduled reminder reached a local Mailpit inbox after the upgrade.

<a id="step-1---install-the-cloudnativepg-operator-if-using-in-cluster-postgresql"></a>

## Prepare PostgreSQL

Skip this step for external PostgreSQL. If CloudNativePG is already installed, skip to the `kubectl` check below. Otherwise install the operator.

```bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo update
helm install cnpg-operator cnpg/cloudnative-pg \
  --namespace cnpg-system --create-namespace \
  --version 0.23.0 \
  --wait
```

Check that Kubernetes recognizes the cluster resource. If the resource is missing, check the operator installation before continuing.

```bash
kubectl get crd clusters.postgresql.cnpg.io
```

<a id="step-2---install-the-chart"></a>

## Install the chart

Point DNS at your Ingress controller. Create the `tokentimer` namespace and a TLS Secret named `tokentimer-tls` there for your hostname. The chart does not issue that certificate.

Choose a [published chart version](https://github.com/tokentimerch/tokentimer-core/releases) without `v`. Run these commands in an empty directory: the last command overwrites `my-values.yaml`. Keep the version with your settings for upgrades.

```bash
read -r -p 'Core chart version: ' CORE_CHART_VERSION
chart=oci://ghcr.io/tokentimerch/charts/tokentimer
helm show values "$chart" --version "$CORE_CHART_VERSION" > my-values.yaml
```

Compare `ingress.hosts` in the downloaded defaults with the example. Helm replaces the entire list when you override a host. Setting only the hostname drops the routes. If your chart has different paths, preserve that version’s full `paths` list.

For the default database, replace the file contents with this complete override. Change the email and every occurrence of `tokentimer.example.com`. Set `className` if your cluster has no default Ingress class. The example trusts one proxy. Set `trustProxyHops` to the actual number of trusted proxies, restrict direct API access and make sure the proxy removes untrusted forwarding headers.

```yaml
config:
  adminEmail: admin@example.com
  baseUrl: https://tokentimer.example.com
  apiUrl: https://tokentimer.example.com
  trustProxyHops: 1

ingress:
  enabled: true
  className: ""
  hosts:
    - host: tokentimer.example.com
      paths:
        - path: /api
          pathType: Prefix
          service: api
        - path: /.well-known/oauth-protected-resource
          pathType: Prefix
          service: api
        - path: /.well-known/oauth-authorization-server
          pathType: Prefix
          service: api
        - path: /auth
          pathType: Prefix
          service: api
        - path: /metrics
          pathType: Prefix
          service: api
        - path: /verify/recipient
          pathType: Prefix
          service: api
        - path: /webhooks/twilio/whatsapp/inbound
          pathType: Exact
          service: api
        - path: /
          pathType: Prefix
          service: dashboard
  tls:
    - secretName: tokentimer-tls
      hosts:
        - tokentimer.example.com
```

Helm generates the admin password, session secret, bundled database password and both CertOps keys. [Back up the database and keys together](BACKUP_RESTORE.md). Keep credentials out of command arguments and source control.

**Bundled database with generated Secrets.** Skip the two Secret examples and continue with `helm install`.

**Existing Secrets.** Merge only the entries for your setup into the existing sections. For bundled PostgreSQL, use the `custom-app` and `custom-db` example below instead of the external database example. For [external PostgreSQL](install/helm-options.md#external-postgresql), use the full database block there. Each Secret replaces a whole group of generated keys. Omit `smtp.existingSecret` unless you have already created that Secret. Check the [required keys and server-side validation](install/helm-options.md#existing-secrets) before installing.

```yaml
config:
  existingSecret: "my-tokentimer-secrets"  # see the note below for the required keys

postgresql:
  external:
    existingSecret: "my-db-secret"         # DB_HOST, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD, DB_SSL

smtp:
  existingSecret: "my-smtp-secret"         # all SMTP_* + FROM_* keys
```

For `config.existingSecret`, include both `ADMIN_EMAIL` and `ADMIN_PASSWORD` for first login and [both encryption keys](install/helm-options.md#certops-keys) when CertOps is enabled (the default).

**Bundled PostgreSQL:** If you supply the application Secret, pair it with a CloudNativePG bootstrap Secret instead of the `postgresql.external` block above. In the release namespace, create `custom-db` of type `kubernetes.io/basic-auth` with `username` set to the database owner (default `tokentimer`) and `password` identical to `DB_PASSWORD` in `custom-app`. Merge these settings into your values:

```yaml
config:
  existingSecret: custom-app
postgresql:
  auth:
    existingSecret: custom-db
```

Install from the same shell.

```bash
helm install tokentimer "$chart" -n tokentimer --version "$CORE_CHART_VERSION" -f my-values.yaml
```

<a id="step-3---wait-for-pods-and-access-the-dashboard"></a>

## Verify

```bash
kubectl get pods -n tokentimer -w
```

Wait for the bundled PostgreSQL, API, dashboard and `auto-sync-requests` pods to show `Running` with all containers ready, then press Ctrl+C to stop watching. The API connects to PostgreSQL and runs migrations during startup. If it stays unready, check database availability, the API logs and the configured Secret keys before continuing. If migrations fail, preserve the volumes and keys. Record the chart version and redacted error before seeking help.

```bash
kubectl get cronjobs -n tokentimer
```

Check that [all six worker CronJobs](install/helm-options.md#check-worker-schedules) exist and are not suspended. Run `kubectl get jobs -n tokentimer` after a scheduled run and check that the corresponding Job completed. The weekly digest runs on a different schedule from the discovery and delivery workers. Without `tokentimer-certops`, automatic renewals and offline-agent detection stop.

## First login

If Helm generated your password, use `config.adminEmail` and read the password in a private terminal. If you supplied `config.existingSecret`, skip this command and use the email and password from that Secret.

```bash
kubectl get secret -n tokentimer tokentimer-secrets \
  -o go-template='{{index .data "ADMIN_PASSWORD" | base64decode}}{{println}}'
```

Sign in at your HTTPS URL with the administrator email and password. Open the default workspace and refresh the page. You should stay signed in. If login loops, check TLS, the public URLs and the Ingress paths. Production session cookies require HTTPS.

If you supplied `config.adminPassword`, remove it from your values after login. Keep the shared Secret intact. [Send your first reminder](FIRST_ASSET.md) and confirm delivery in both **Activity** and your inbox.

[Database and Secret options](install/helm-options.md) · [Kubernetes operations](KUBERNETES_OPERATIONS.md) · [Backup and recovery](BACKUP_RESTORE.md)
