# Helm database and Secret options

Edit the values file from the [Helm installation guide](../INSTALL_HELM.md#install-the-chart). Prefer existing Secrets for production. Keep credentials out of shell arguments and source control.

Open the [Core Helm examples](../../deploy/helm/examples) at the Git tag that matches your chart version. For local sign-in, keep `config.adminEmail` from the installation guide. Both lab examples use HTTP. Keep HTTPS for production.

- **Minimal lab** (`values-minimal.yaml`) runs one CloudNativePG instance without Ingress.
- **Full lab** (`values-full-test.yaml`) uses Minikube with the Ingress add-on, CloudNativePG and `kube-prometheus-stack`.
- **External PostgreSQL** (`values-external-db.yaml`) uses your own database. Follow the existing Secret example below.
- **Optional settings** for SSO (`values-sso.yaml`) and Prometheus alerts (`values-auto-sync-alerts.yaml`) go after your base values.

## External PostgreSQL

Skip CloudNativePG. Keep `config` and `ingress` from the installation example. Add **one** of the following `postgresql` blocks. Use a database reachable from the API and workers, with a user allowed to run migrations. Check that the server certificate matches the database hostname and its CA is trusted.

**Existing database Secret (preferred).** Create `my-db-secret` in the release namespace before installation. Supply all six keys: `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` and `DB_SSL`. The application reads these from the Secret, so changing the connection values below alone will not update it.

```yaml
postgresql:
  cloudnative:
    enabled: false
  external:
    enabled: true
    host: "db.example.com"
    port: 5432
    database: tokentimer
    username: tokentimer
    existingSecret: "my-db-secret"
    sslMode: require
```

**Password in protected values.** If you use the generated application Secret instead of a pre-existing database Secret, replace `"secret"` with the actual database password. Protect the values file and Helm release data. See [Secrets management](../../deploy/helm/README.md#secrets-management).

```yaml
postgresql:
  cloudnative:
    enabled: false
  external:
    enabled: true
    host: "db.example.com"
    port: 5432
    database: tokentimer
    username: tokentimer
    password: "secret"       # or use existingSecret
    sslMode: require
```

## Existing Secrets

If you set `existingSecret`, Helm stops generating the keys for that group. Supply every required key.

- `postgresql.auth.existingSecret` supplies CloudNativePG bootstrap credentials. Use a `kubernetes.io/basic-auth` Secret with `username` and `password`, and provide the same `DB_PASSWORD` to the application through `config.existingSecret`.
- `smtp.existingSecret` supplies the `SMTP_*` and `FROM_*` keys. `twilio.existingSecret` supplies credentials and template SIDs.
- `config.existingSecret` replaces the entire application Secret. See [SSO keyring setup](../../deploy/helm/README.md#sso-keyring) for GitOps or upgrades with existing SSO data.

| Key | When required |
|---|---|
| `SESSION_SECRET` | Always |
| `CERTOPS_SIGNING_ENCRYPTION_KEY` | While CertOps is enabled (`config.certopsEnabled` defaults to `true`) |
| `CERTOPS_REGISTRATION_ENCRYPTION_KEY` | While CertOps is enabled |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | When creating the first administrator. With `config.existingSecret`, the chart omits the admin email from the ConfigMap. |
| `DB_PASSWORD` | Unless supplied through `postgresql.external.existingSecret`; a CNPG `postgresql.auth.existingSecret` does not provide the application environment |
| `SMTP_PASS` | When `smtp.password` is set and `smtp.existingSecret` is absent |
| `TWILIO_AUTH_TOKEN` | When `twilio.authToken` is set and `twilio.existingSecret` is absent |
| `WEEKLY_DIGEST_RECIPIENT_KEY` | When `config.weeklyDigestRecipientKey` is set |

Create the Secret before installation or upgrade. This check needs Helm 3.15 or later for `--hide-secret`. Run `helm upgrade --install` with your normal release, chart, version, namespace and values plus `--dry-run=server --hide-secret`. Protect the output. If your Helm version does not support `--hide-secret`, upgrade Helm before running the check. The chart checks both CertOps keys for 64 hexadecimal characters when it can read the Secret. Offline `helm template` cannot validate cluster Secrets.

Worker CronJobs and the `auto-sync-requests` Deployment inherit the application Secret through `envFrom`, including wrapping keys. Use a reviewed chart override if workers need separate permissions. After you change the data in an existing Secret, [restart the API and the listener](../../deploy/helm/README.md#rotate-an-existing-secret).

## CertOps keys

The chart generates and preserves the session secret, bootstrap admin password, bundled database password and both CertOps keys when you use the defaults. If you set `config.certopsEnabled=false`, the two CertOps keys are optional.

When enabled, missing keys block registration or job signing with `CERTOPS_REGISTRATION_ENCRYPTION_KEY_MISSING` or `CERTOPS_SIGNING_ENCRYPTION_KEY_MISSING`. To supply your own keys, generate each separately with `openssl rand -hex 32`.

```yaml
config:
  certopsSigningEncryptionKey: "<64 hex chars>"      # openssl rand -hex 32
  certopsRegistrationEncryptionKey: "<64 hex chars>"
```

`CERTOPS_SIGNING_ENCRYPTION_KEY` wraps the stored job-signing private keys. Preserve it with backups. Replacing it alone makes those keys unreadable. Operational signing-key rotation does not change this wrapping key. Replacing it requires a separate encrypted-record migration.

`CERTOPS_REGISTRATION_ENCRYPTION_KEY` wraps only short-lived registration-replay credentials used to recover a lost registration response. Changing it can invalidate outstanding replay recovery, but enrolled-agent credentials are stored as hashes: existing agents do not inherently need to re-register. Preserve the matching key during backup/recovery.

## Check worker schedules

Expect `tokentimer-alert-discovery`, `tokentimer-alert-delivery`, `tokentimer-weekly-digest`, `tokentimer-endpoint-check`, `tokentimer-auto-sync` and `tokentimer-certops`. If the last is missing, check `worker.cronjobs.certops.enabled` (default `true`). Without it, automatic certificate renewal and offline-agent detection stop.

The `tokentimer-auto-sync-requests` Deployment starts [**Sync now** requests](../AUTO_SYNC.md#run-a-sync-now) at once. It runs one pod from the worker image with the same `worker.env` settings as the auto-sync CronJob. Set its resources in `worker.autoSyncRequests.resources`. With `worker.autoSyncRequests.enabled: false`, requests wait for the next `tokentimer-auto-sync` Job.

For local diagnostics, run `kubectl port-forward svc/tokentimer-dashboard 8080:80 -n tokentimer` and open `http://localhost:8080`. The browser also needs a reachable API URL. Use HTTPS to sign in with [secure production cookies](../CONFIGURATION.md#authentication-and-security).

[Return to installation](../INSTALL_HELM.md#install-the-chart)
