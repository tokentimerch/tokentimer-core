# Install Core with Helm

Use Kubernetes 1.29+, Helm 3.14+, `kubectl` and Bash. This guide uses in-cluster PostgreSQL, an Ingress controller and one HTTPS hostname. For an existing database or Secrets, [prepare those settings](install/helm-options.md) before installing.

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

Check that Kubernetes recognizes the cluster resource.

```bash
kubectl get crd clusters.postgresql.cnpg.io
```

<a id="step-2---install-the-chart"></a>

## Install the chart

Point DNS at your Ingress controller. Create the `tokentimer` namespace and a TLS Secret named `tokentimer-tls` there for your hostname. The chart does not issue that certificate.

Choose a published chart version. Run these commands in an empty directory. Save the chart version with your settings for future upgrades.

```bash
read -r -p 'Core chart version: ' CORE_CHART_VERSION
chart=oci://ghcr.io/tokentimerch/charts/tokentimer
helm show values "$chart" --version "$CORE_CHART_VERSION" > my-values.yaml
```

Edit `my-values.yaml` before continuing.

- Set `config.adminEmail`. With the default database, leave passwords and keys empty so Helm generates them. [Back up the generated keys](BACKUP_RESTORE.md).
- Set `config.baseUrl` and `config.apiUrl` to the same public URL, such as `https://tokentimer.example.com`. Set `config.trustProxyHops` to the number of trusted proxies.
- Set `ingress.enabled` to `true`. Change the first `host` under `ingress.hosts` to your DNS name and keep its `paths` list. Set `ingress.className` if required by your cluster.
- Replace `tls: []` under `ingress` with the following, using the same hostname.

```yaml
  tls:
    - secretName: tokentimer-tls
      hosts:
        - tokentimer.example.com
```

Run in the same shell.

```bash
helm install tokentimer "$chart" -n tokentimer --version "$CORE_CHART_VERSION" -f my-values.yaml
```

<a id="step-3---wait-for-pods-and-access-the-dashboard"></a>

## Verify

```bash
kubectl get pods,cronjobs -n tokentimer
```

Wait for the API and dashboard pods to be ready and PostgreSQL to be healthy. Check for [all six worker CronJobs](install/helm-options.md#check-worker-schedules), including `tokentimer-certops` for automatic renewals.

## First login

If Helm generated your password, read it in a private terminal. If you supplied your own Secret, use the email and password from that Secret.

```bash
kubectl get secret -n tokentimer tokentimer-secrets \
  -o go-template='{{index .data "ADMIN_PASSWORD" | base64decode}}{{println}}'
```

Sign in at your HTTPS URL with the administrator email and password. Check that the default workspace opens. If you supplied `config.adminPassword`, remove it from your values after login. Keep the shared Secret intact.

[Send your first reminder](FIRST_ASSET.md) · [Database and Secret options](install/helm-options.md) · [Kubernetes operations](KUBERNETES_OPERATIONS.md)
