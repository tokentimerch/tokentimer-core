# TokenTimer Helm Chart

Token, certificate, and secret expiration management for teams.

## What This Chart Deploys

| Component | Kind | Purpose |
|---|---|---|
| API | Deployment + Service | REST API server (Node.js, port 4000) |
| Dashboard | Deployment + Service | React frontend (nginx, port 80) |
| Alert Discovery | CronJob | Scans tokens and queues expiry alerts |
| Alert Delivery | CronJob | Processes alert queue, sends notifications |
| Weekly Digest | CronJob | Sends weekly token-expiry summaries |
| Endpoint Check | CronJob | SSL certificate and health monitoring |
| Auto Sync | CronJob | Scheduled integration scans |
| Auto Sync Requests (`auto-sync-requests`) | Deployment | Starts **Sync now** requests at once |
| CertOps Maintenance | CronJob | Lease reaper, stale-agent sweep, nonce/registration-replay sweeps, renewal scheduler |
| PostgreSQL | CloudNativePG Cluster | Database (optional, can use external) |
| CertOps Controller | Deployment | Optional cert-manager observation and safe `Certificate` provisioning |

Optional resources include Ingress or HTTPRoute, HPA, PDB, ServiceMonitor, PrometheusRule and NetworkPolicy. All are disabled by default.

## Prerequisites

- Kubernetes >= 1.29
- Helm >= 3.14
- [CloudNativePG operator](https://cloudnative-pg.io/) if using the default in-cluster PostgreSQL (see below), or an existing PostgreSQL instance
- Prometheus Operator if enabling ServiceMonitor or PrometheusRule
- cert-manager CRDs (`certificates.cert-manager.io` and
  `certificaterequests.cert-manager.io`) before enabling the CertOps controller

### Installing the CloudNativePG operator (optional)

By default, the chart creates a [CloudNativePG](https://cloudnative-pg.io/) `Cluster` to provision PostgreSQL. This requires the CNPG operator to be installed on the cluster beforehand:

```bash
helm repo add cnpg https://cloudnative-pg.github.io/charts
helm repo update
helm install cnpg-operator cnpg/cloudnative-pg \
  --namespace cnpg-system --create-namespace \
  --version 0.23.0 \
  --wait
```

Verify the CRDs are registered:

```bash
kubectl get crd clusters.postgresql.cnpg.io
```

When `postgresql.cloudnative.enabled` is true (the default), the chart connects to the in-cluster database with `DB_SSL=verify` and automatically mounts the CA CloudNativePG generates (`<release>-pg-ca` secret) into the API and worker/cronjob pods at `/etc/pg-ssl/ca.crt`. No manual TLS setup is required for the default in-cluster database.

If you already have a PostgreSQL instance, skip the operator entirely and point the chart at your database instead:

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

## Quick Start

```bash
helm install tokentimer oci://ghcr.io/tokentimerch/charts/tokentimer \
  --namespace tokentimer --create-namespace \
  --set config.adminEmail=admin@example.com

# Port-forward to access locally
kubectl port-forward -n tokentimer svc/tokentimer-api 4000:4000 &
kubectl port-forward -n tokentimer svc/tokentimer-dashboard 8080:80 &
```

If the admin password was auto-generated, retrieve it with:

```bash
kubectl get secret -n tokentimer tokentimer-secrets \
  -o go-template='{{index .data "ADMIN_PASSWORD" | base64decode}}{{println}}'
```

Open http://localhost:8080 and log in with your admin credentials.

> When installing from a local checkout, use `./deploy/helm` instead of the
> OCI URL. The chart declares no subchart dependencies, so there is no
> `helm dependency update` step.

> **TLS Warning:** CSRF is always on (`CSRF_ENABLED` is unused). With `NODE_ENV=production` (the default), the API also sets the `Secure` flag on session cookies. Browsers will not persist or send those cookies over plain HTTP, and mutating requests (including login) over `http://localhost` port-forwards fail with 403 (missing Secure cookie and/or `X-CSRF-Token`). For local testing, set `config.nodeEnv=development` (drops the Secure flag), or inject `SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE=true` on the API via `api.envFrom`. For anything beyond local port-forwarding, place HTTPS in front of the API and dashboard (via Ingress with TLS or a reverse proxy).

## Configuration Precedence

Several settings can be configured at multiple levels. The app resolves them with a clear precedence (highest wins):

| Setting | DB (System Settings UI) | DB (per-workspace) | Env var (Helm values) | Code default |
|---|---|---|---|---|
| SMTP config (including TLS) | Fallback | -- | **Wins per supplied field; locks UI** | Configured defaults |
| Twilio credentials + SIDs | Fallback | -- | **Wins per supplied field; locks UI** | Disabled |
| Alert thresholds | -- | **Wins** | Global fallback | `30,14,7,1,0` |
| Delivery window | -- | **Wins** | Global fallback | `00:00-23:59 UTC` |
| Admin bootstrap | -- | -- | **Only source** | Skip if admin exists |

Environment-supplied SMTP and Twilio fields override database values and appear locked in System Settings. Workspace alert preferences can override global defaults. See [Configuration basics](../../docs/CONFIGURATION_BASICS.md) before the exhaustive reference.

## Configuration

The chart exposes first-class values for the most common settings (database, SMTP, Twilio, monitoring, ingress). For the full list of environment variables the app supports (rate limits, delivery windows, webhook security, auth tuning, etc.), see the [configuration reference](../../docs/CONFIGURATION.md).

The weekly digest checks hourly in `Etc/UTC` by default. **Alert Preferences** sets the delivery day for each workspace (Monday by default). Set `worker.cronjobs.weeklyDigest.schedule` to `*/15 * * * *` for a shorter delivery window that contains a quarter-hour check. Use `worker.cronjobs.weeklyDigest.timeZone` to change the scheduler timezone. [Worker schedules](../../apps/worker/queue-architecture.md#default-schedules)

Operational incident tuning uses positive integers (minimum `1`):

```yaml
worker:
  operationalNotifications:
    emailDailyCap: 10              # delivery and auto-sync workers
    degradedAttemptsThreshold: 5  # delivery worker
    autoSyncCriticalThreshold: 3  # auto-sync worker
```

These values render the matching worker environment variables. A matching
`worker.env` key is ignored in the delivery and auto-sync workers in favor of
the first-class value; `worker.env` remains available for other worker settings.

`worker.autoSyncRequests` controls the Deployment that starts **Sync now** requests
at once. It is enabled by default, uses the worker image and needs
`worker.cronjobs.autoSync.enabled`. When disabled, requests wait for the next
auto-sync CronJob run.

Any env var not exposed as a dedicated values key can be passed through:
- `api.env` / `api.envFrom` for the API deployment (`envFrom` ref names support Helm `tpl`)
- `worker.env` / `worker.envFrom` for all workers, that is the CronJobs and the `auto-sync-requests` Deployment (same `tpl` behavior)
- `api.extraVolumes` / `api.extraVolumeMounts` for the API
- `worker.extraVolumes` / `worker.extraVolumeMounts` for all workers

The domain checker settings (`DOMAIN_CHECKER_*`, `SUBFINDER_BIN`; see `docs/CONFIGURATION.md`) have no dedicated values keys. Set them on the API only, for example:

```yaml
api:
  env:
    DOMAIN_CHECKER_TOOL_TIMEOUT_MS: "600000"
    DOMAIN_CHECKER_OVERALL_TIMEOUT_MS: "600000"
```

Example -- setting delivery window and DB SSL cert for an **external** PostgreSQL instance on workers (not needed for the default in-cluster CloudNativePG database, whose CA is mounted automatically):

```yaml
worker:
  env:
    DELIVERY_WINDOW_DEFAULT_START: "08:00"
    DELIVERY_WINDOW_DEFAULT_END: "18:00"
    DELIVERY_WINDOW_DEFAULT_TZ: "Europe/Zurich"
    PGSSLROOTCERT: /etc/pg-ssl/ca.crt
  extraVolumes:
    - name: pg-ca
      secret:
        secretName: my-pg-ca-cert
  extraVolumeMounts:
    - name: pg-ca
      mountPath: /etc/pg-ssl
      readOnly: true
```

### Secrets Management

The chart generates a Kubernetes Secret with auto-generated values for `SESSION_SECRET`, `DB_PASSWORD` (bundled CloudNativePG only), `ADMIN_PASSWORD` (when `adminEmail` is set), and, when CertOps is enabled, `CERTOPS_SIGNING_ENCRYPTION_KEY` and `CERTOPS_REGISTRATION_ENCRYPTION_KEY`.

For external PostgreSQL, supply `postgresql.external.password` or `postgresql.external.existingSecret`. Upgrades can reuse `DB_PASSWORD` from the release Secret. If you replace the release Secret with `config.existingSecret`, supply `DB_PASSWORD` there or in the dedicated PostgreSQL Secret.

Generated values are **not** regenerated on upgrade: each is read back from the existing release Secret via `lookup`, so `helm upgrade` preserves them. Set them explicitly if you manage secrets externally, or if you render manifests with `helm template` (which runs without cluster access and therefore cannot read the existing Secret back, producing a fresh value on every render).

#### SSO keyring

On standalone installs, Helm creates an API-only SSO keyring unless you already supply one. Upgrades reuse it. Back up the keyring with PostgreSQL and restore the matching keyring before starting the API against restored data. Keep the original keyring when upgrading an SSO installation.

For GitOps, set `sso.existingSecret` to a namespace Secret containing `SSO_SECRETS_KEYRING`, or securely supply the complete JSON via `sso.secretsKeyring`. When switching from a generated keyring to an existing Secret, copy the original keyring to a different Secret first. Offline renders generate fresh keys unless you supply one or set `sso.autoGenerateKeyring: false`. Unset SSO policy values preserve saved settings, and `api.env` has precedence. See [SSO configuration and rotation](../../docs/CONFIGURATION.md#single-sign-on).

#### CertOps encryption keys

`config.certopsEnabled` defaults to `true`, and the API fails closed without these two keys: agent registration and signed job dispatch reject with `CERTOPS_REGISTRATION_ENCRYPTION_KEY_MISSING` / `CERTOPS_SIGNING_ENCRYPTION_KEY_MISSING`. Each must be **64 hex characters** (32 bytes):

```bash
openssl rand -hex 32
```

```yaml
config:
  certopsSigningEncryptionKey: "<64 hex chars>"
  certopsRegistrationEncryptionKey: "<64 hex chars>"
```

- `CERTOPS_SIGNING_ENCRYPTION_KEY` wraps the stored job-signing private keys. Preserve the matching key; replacing it alone makes those records unreadable. Operational signing-key rotation does not rotate this wrapping key; replacing it requires a separate encrypted-record migration.
- `CERTOPS_REGISTRATION_ENCRYPTION_KEY` wraps only short-lived registration-replay credentials for lost-response recovery. Changing it can invalidate outstanding replay recovery. Existing enrolled-agent credentials are stored as hashes, so this does not inherently require the fleet to re-register.

Back up both matching values and set them explicitly in GitOps or `helm template` workflows.

For production, use pre-existing secrets instead of setting plaintext values:

```yaml
config:
  existingSecret: "my-tokentimer-secrets"  # must contain SESSION_SECRET; also
                                           # CERTOPS_SIGNING_ENCRYPTION_KEY and
                                           # CERTOPS_REGISTRATION_ENCRYPTION_KEY
                                           # when CertOps is enabled; optionally
                                           # WEEKLY_DIGEST_RECIPIENT_KEY

postgresql:
  external:
    existingSecret: "my-db-secret"         # all DB_* keys

smtp:
  existingSecret: "my-smtp-secret"         # all SMTP_* + FROM_* keys

twilio:
  existingSecret: "my-twilio-secret"       # credential/SID TWILIO_* keys
                                           # (limiter knobs are ConfigMap
                                           # first-class keys, not required
                                           # in this secret)
```

When `existingSecret` is set for a group, the chart renders **no credential keys** for that group in the ConfigMap or generated Secret, so the existing secret becomes the single source of truth with no empty-value conflicts. Twilio inbound limiter knobs (`twilio.webhookRateLimitWindowMs` / `twilio.webhookRateLimitMax`) still render into the ConfigMap when set, even if `twilio.existingSecret` is set.

#### Rotate an existing Secret

Changing the data inside an existing Secret does not restart any pod. The API and the `auto-sync-requests` listener read these Secrets only when they start, so restart both Deployments after you update one. These names assume the `tokentimer` release and namespace:

```bash
kubectl rollout restart deployment/tokentimer-api -n tokentimer
kubectl rollout restart deployment/tokentimer-auto-sync-requests -n tokentimer
```

- **Other release names.** A release called `acme` uses `acme-tokentimer-api` and `acme-tokentimer-auto-sync-requests`.
- **No listener.** Skip the second command if `worker.autoSyncRequests.enabled` or `worker.cronjobs.autoSync.enabled` is `false`. The chart then does not create this Deployment.
- **Worker CronJobs** need no restart. Each scheduled run starts a new pod, which reads the current data.

A `helm upgrade` also restarts both Deployments, even if no value changed. So does a Secret reloader, such as Stakater Reloader, if it watches the Secret for both.

### Corporate Proxy

Self-hosted deployments behind a corporate proxy can make the API's
`fetch`/undici calls (e.g. the webhook Test button, OAuth/SAML callbacks) and
the worker's `axios` calls honor `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`.
`config.useEnvProxy` sets `NODE_USE_ENV_PROXY=1` on the API and worker, and
also sets `NODE_OPTIONS=--disable-warning=UNDICI-EHPA`, silencing Node's own
experimental-feature warning for `EnvHttpProxyAgent`.

Proxy URLs commonly embed credentials (`http://user:pass@proxy:3128`), so this
chart intentionally has no plaintext proxy URL value. Point `config.useEnvProxy`
at an existing Secret instead:

```yaml
config:
  useEnvProxy: true
  proxyExistingSecret: "my-proxy-credentials"  # must contain HTTP_PROXY, HTTPS_PROXY
  noProxy: "internal.example.com"              # extra NO_PROXY entries (optional)
```

`config.proxyExistingSecret` is **required** when `config.useEnvProxy=true`
(the chart fails the render otherwise, naming `proxyExistingSecret`) since the
flag alone does nothing without proxy URLs. `config.noProxy` is always
combined with `localhost`, `127.0.0.1`, `::1`, the in-cluster API service
hostname, and `.svc`/`.cluster.local`, so intra-cluster API calls never
accidentally route through the proxy.

Changing which Secret is referenced by `proxyExistingSecret` (or first
enabling `useEnvProxy`) triggers a rolling restart via `checksum/secret`,
like any other Helm value change, since that's a change to the rendered
manifest. Updating the data inside an existing, externally-managed Secret
(e.g. rotating the proxy password) does not: `checksum/secret` only hashes
the Secret's name, not its contents. To pick up rotated credentials,
[restart the API and the `auto-sync-requests` listener](#rotate-an-existing-secret).

Proxy env vars are injected into the API Deployment, all worker CronJobs and
the `auto-sync-requests` Deployment. The optional CertOps controller and the dashboard are deliberately
excluded: the dashboard serves static assets with no outbound calls, and the
controller talks only to the Kubernetes API and the TokenTimer API
(`certops.controller.api.url`), which are normally in-cluster. If you point
`certops.controller.api.url` at an external TokenTimer API that is only
reachable through the proxy, route that traffic at the network layer instead;
the controller does not read `HTTP_PROXY`/`HTTPS_PROXY`.

When `networkPolicy.enabled` is also true, egress to the proxy is closed by
default like every other destination. Open it with:

```yaml
networkPolicy:
  egress:
    proxyCidrs:
      - 10.0.0.0/8      # the proxy's destination CIDR(s)
    proxyPorts:
      - 3128
```

This rule only renders when `config.useEnvProxy=true`. When it is,
`networkPolicy.egress.proxyCidrs` and `networkPolicy.egress.proxyPorts` are
both **required** and validated (`proxyPorts` entries must be integers
`1`-`65535`) as soon as `networkPolicy.enabled=true` -- the chart fails the
render naming whichever is missing, rather than silently rendering a
NetworkPolicy that blocks the proxy it was just told to use. The default
`proxyPorts` (`3128`, `8080`) opens **both** ports to every listed CIDR;
narrow the list if your proxy only listens on one of them.

The friendly webhook-destination allowlist (Slack, Discord, Teams, PagerDuty,
Power Automate/Logic Apps by default) has its own, unrelated values:

```yaml
config:
  webhookExtraProviderHosts: "custom.webhook.host"  # unioned with the built-in list
  webhookAllowAllHosts: false                       # true bypasses the allowlist entirely
```

`config.webhookProviderHosts` is a legacy alias, parsed and unioned together
with `webhookExtraProviderHosts` (not a fallback -- if both are set, hosts
from either are allowed). This allowlist guards against
webhook-destination typos; it is separate from `config.webhookAllowPrivateIps`,
which is the SSRF private-IP guard.

### CertOps Controller

The in-cluster CertOps controller is a separate image and is disabled by
default. When enabled, its default `observe` mode watches cert-manager public
status and reports outbound to the TokenTimer API. TokenTimer never connects
inbound to Kubernetes and no kubeconfig is uploaded. Explicit `provision` mode
keeps observation enabled and additionally creates or Merge Patches only an
owned cert-manager `Certificate`. cert-manager—not TokenTimer—generates the
private key and manages the TLS Secret.

Create a machine token in the target workspace, bind it immutably to the same
lowercase cluster ID used below, and mount it from an existing Kubernetes
Secret. Scopes do not imply one another:

| Mode | Required machine-token scopes |
|---|---|
| `observe` | `certops:observations:write` |
| `provision` | `certops:observations:write`, `certops:provision:execute`, `certops:events:write`, `certops:evidence:write` |

The raw token is returned only when it is created. Store it under the configured
Secret key; do not put a raw token in Helm values.

```yaml
certops:
  controller:
    enabled: true
    mode: observe
    api:
      url: "https://api.tokentimer.example"
      workspaceId: "00000000-0000-4000-8000-000000000001"
      clusterId: "cluster-123"
    apiToken:
      existingSecret: "tokentimer-controller-api-token"
      key: token
    # clusterWide: true is the chart default (below) and takes the entire
    # cluster; watchNamespaces is ignored while it is true. Set clusterWide:
    # false to scope down: watchNamespaces: [] then means the Helm release
    # namespace, and a non-empty list renders one Role/RoleBinding per
    # namespace (never combine a non-empty list with clusterWide: true).
    watchNamespaces: []
    clusterWide: true
    # Adds `get` on Secrets only; leave false unless public-certificate Secret
    # fallback is required.
    secretFallbackEnabled: false
```

The controller image reads the mounted token file on every request, so normal
Kubernetes Secret-volume rotation is picked up without retaining the token.
`api.url` must be reachable from the controller Pod; use HTTPS for external
control planes. `workspaceId` and `clusterId` must match the immutable token
binding. `clusterWide: true` is the default and grants cluster-wide read (and,
in `provision` mode, write) access via ClusterRole/ClusterRoleBinding; set
`clusterWide: false` to scope down instead, where `watchNamespaces: []`
resolves to the Helm release namespace and a non-empty list renders one
Role/RoleBinding per namespace. Invalid names, overlapping namespace and
cluster-wide settings, modes other than `observe`/`provision`, and replica
counts other than one fail rendering.

#### Zero-custody and RBAC model

Observation is status-first. The optional fallback performs one Secret `get`
and a bounded streaming reader captures only `Secret.data["tls.crt"]`; other
data values are never object-deserialized, decoded, logged, or reported.
Kubernetes RBAC cannot authorize one data key inside a Secret, so enabling
fallback necessarily permits the complete Secret HTTP response even though the
controller code consumes only `tls.crt`.
Leave fallback disabled unless public certificate parsing requires it. All
outbound observation envelopes are scanned for private material and fail
closed.

| Capability | cert-manager `Certificate` | `CertificateRequest` | Secret |
|---|---|---|---|
| `observe` | `get`, `list`, `watch` | `get`, `list`, `watch` | none; optional `get` for fallback |
| `provision` | `get`, `list`, `watch`, `create`, `patch` | `get`, `list`, `watch` | none; optional `get` for fallback |

Both modes forbid wildcard permissions, Secret writes, CertificateRequest
writes, and delete operations. Namespace-scoped mode (`clusterWide: false`)
uses Role/RoleBinding resources; cluster-wide mode (the default) uses a
ClusterRole/ClusterRoleBinding. Provision
mode uses a `Recreate` deployment strategy to prevent overlapping write-capable
Pods until leader election exists.

Provisioning success means the desired `Certificate` resource was accepted or
reconciled by the Kubernetes API. Issuance is not complete at that point;
cert-manager updates status and the controller reports the eventual public
certificate asynchronously. Existing resources without the exact TokenTimer
workspace/cluster/managed-certificate ownership identity are rejected and are
never adopted. TokenTimer does not automatically delete or roll back a
Certificate.

The fingerprint in a controller observation is optional. Ready condition,
issuer, revision, validity, DNS names, and CertificateRequest identity are
sufficient for a valid status-only observation without Secret access; the
dashboard shows its fingerprint as `Not reported (status-only observation)`.
Such an observation has no fingerprint-keyed instance row until a real public
fingerprint is observed. Enable `secretFallback.enabled` only when that
additional public metadata is required and the Secret-read tradeoff is
accepted. TokenTimer never fabricates a fingerprint, and this status-only
controller behavior does not weaken the agent's strict post-deployment
fingerprint comparison.

#### Pause, topology, and operations

The workspace pause switch blocks new human provision intents and provisioning
command delivery. It does not delete queued/running records, and passive
observations plus the existing executor event/evidence surfaces remain
available. The deployment-wide rollout flag (`config.certopsEnabled` in this
chart, rendered as the `CERTOPS_ENABLED` env var) is a separate outer gate.

| From | To | Direction and purpose |
|---|---|---|
| CertOps controller | TokenTimer API | Outbound HTTP(S): observations, command polling, events, evidence |
| CertOps controller | Kubernetes API | Outbound: list/watch Certificate and CertificateRequest; optional Secret `get`; owned Certificate create/patch in provision mode |
| cert-manager | Kubernetes API | In-cluster reconciliation of Certificate/CertificateRequest and TLS Secret resources |
| TokenTimer API | Your Kubernetes API | No connection |

When `networkPolicy.enabled` is also true,
`networkPolicy.egress.kubeApiServerCidrs` must list the Kubernetes API server
CIDRs, and `kubeApiServerPort` must match its effective destination port.
The controller policy permits DNS, that Kubernetes API destination, and either
the in-chart API Service or the explicit
`networkPolicy.egress.controllerApiCidrs`/`controllerApiPort` allow-list. It has
no ingress rule and grants no database, SMTP, or Pushgateway egress.

Do not assume that the `kubernetes` Service ClusterIP and port `443` are the
addresses a NetworkPolicy engine matches. kube-proxy or an eBPF datapath may
translate the Service before egress policy is evaluated, so the policy may
need the backing control-plane address and port instead. The ordering is
CNI/platform-specific. A Service address that works on one cluster can time
out on another even though both clusters expose the same in-Pod
`KUBERNETES_SERVICE_HOST`.

Discover candidates from the cluster being installed rather than copying an
example:

```bash
# Service-facing address seen by normal in-cluster clients.
kubectl -n default get service kubernetes \
  -o jsonpath='{.spec.clusterIP}{":"}{.spec.ports[0].port}{"\n"}'

# Backing addresses/ports commonly matched after Service DNAT. Include every
# stable address for an HA control plane, as /32 CIDRs.
kubectl -n default get endpointslice \
  -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{range .items[*]}{range .endpoints[*].addresses[*]}{.}{"\n"}{end}{range .ports[*]}{"port="}{.port}{"\n"}{end}{end}'
```

Confirm the selected CIDRs and port with the cluster's CNI documentation and a
real controller readiness/observation test while policy enforcement is active.
The chart deliberately has no universal API-server CIDR:

- Kind commonly needs the dynamically discovered control-plane container
  address and port `6443`; both values change between clusters and must not be
  hardcoded.
- Self-managed and HA clusters must include every stable control-plane or load
  balancer destination actually matched by their CNI.
- Managed Kubernetes and OpenShift control-plane endpoints, translation order,
  and address stability are provider/network-plugin concerns. Use the
  provider-supported stable CIDRs or egress mechanism and qualify it on the
  actual production platform; a DNS name cannot be placed in an `ipBlock`.

Set `networkPolicy.enabled=false` when the platform cannot provide stable
effective API-server CIDRs, the CNI uses a different policy mechanism, or the
cluster operator owns policy centrally. This disables all NetworkPolicy
objects from this chart, not only the controller policy, so the operator must
supply the complete replacement policy set. Keep controller egress limited to
DNS, the real TokenTimer API destination, and the discovered Kubernetes API
destinations; do not replace the list with `0.0.0.0/0`.

Use the Pod's `/healthz` endpoint for liveness and `/readyz` for readiness.
Readiness requires both Certificate watches, the CertificateRequest watches,
the observation reporter, and—in provision mode—the provisioning transport and
write adapter. Common failures are:

- invalid/expired token or missing scopes: rotate the mounted token and verify
  the exact mode scope set above;
- workspace/cluster mismatch: recreate the token with the intended immutable
  cluster binding and align Helm values;
- namespace-policy denial: add the namespace to `watchNamespaces` or explicitly
  choose cluster-wide mode, then verify rendered RBAC;
- missing cert-manager CRDs: install the pinned cert-manager version selected by
  the cluster operator before enabling the controller;
- public certificate unavailable: inspect cert-manager status first, then
  enable Secret fallback only if its security tradeoff is accepted;
- unmanaged-resource conflict: rename the desired Certificate or resolve the
  foreign owner manually; the controller will not adopt it;
- paused workspace: resume the workspace before creating/delivering new
  provisioning work;
- transient API failure: the bounded retry policy handles network errors,
  `408`, `429`, and `5xx`; permanent `4xx` responses require configuration
  correction.

Safe rollback is to disable the controller or switch from `provision` to
`observe`. Shutdown stops new work before waiting for bounded in-flight work.
Neither rollback path deletes Kubernetes resources.

### Ingress

```yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: tokentimer.example.com
      paths:
        - path: /
          pathType: Prefix
          service: dashboard
        - path: /auth
          pathType: Prefix
          service: api
        - path: /api
          pathType: Prefix
          service: api
  tls:
    - secretName: tokentimer-tls
      hosts:
        - tokentimer.example.com
```

### Gateway API HTTPRoute

Keep `ingress.enabled` false. Helm rejects enabling both routes. Install the
[Gateway API v1 CRDs](https://gateway-api.sigs.k8s.io/reference/api-types/httproute/)
and use an existing Gateway whose HTTPS listener accepts routes from the
release namespace. The Gateway handles TLS. Set a hostname on shared listeners
because an empty list matches every hostname the listener allows. The example
assumes one trusted proxy. Match `config.trustProxyHops` to your proxy chain and
restrict direct access to the API.

Copy [values-httproute.yaml](examples/values-httproute.yaml), replace the example
host and listener details, then pass it after your deployment values with
`-f values-httproute.yaml`.

To switch an existing release, run `helm upgrade` with
`--reset-then-reuse-values -f values-httproute.yaml` and remove
any `--reuse-values` or `--reset-values` flag. This keeps saved overrides and
loads new defaults such as `httpRoute.paths`.

If NetworkPolicy is enabled, set `networkPolicy.ingressNamespace` to the
Gateway proxy's namespace. `httpRoute.paths` starts with the default Ingress
paths. Custom Ingress paths must be copied separately. Check for
`Accepted=True` and `ResolvedRefs=True` on the HTTPRoute, then sign in over HTTPS.

### Private Registry

```yaml
global:
  imageRegistry: "registry.example.com"
  imagePullSecrets:
    - name: my-registry-secret
```

### Monitoring

```yaml
monitoring:
  metrics:
    enabled: true
    pushgatewayUrl: "http://pushgateway.monitoring.svc:9091"
  serviceMonitor:
    enabled: true
    labels:
      release: kube-prometheus-stack
  prometheusRules:
    enabled: true
    labels:
      release: kube-prometheus-stack
    groups:
      - name: tokentimer.rules
        rules:
          - alert: AppErrorsRecent
            expr: sum(increase(app_log_errors_total[5m])) > 0
            for: 0m
            labels:
              severity: warning
            annotations:
              summary: Application errors detected
```

### Autoscaling

```yaml
api:
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
    targetCPUUtilizationPercentage: 80
  podDisruptionBudget:
    enabled: true
    minAvailable: 1
```

## Security

The chart defaults to a hardened security posture:

- `runAsNonRoot: true`, `runAsUser: 1000`
- `readOnlyRootFilesystem: true` (writable `/tmp` via emptyDir)
- `allowPrivilegeEscalation: false`
- All capabilities dropped
- `seccompProfile: RuntimeDefault`
- `automountServiceAccountToken: false`
- NetworkPolicy available (opt-in)

When the optional CertOps controller is enabled, it is the only workload that
opts into a mounted Kubernetes ServiceAccount token. Its distinct identity has
the mode-specific least-privilege RBAC described above, with Secret `get` added
only when fallback is explicitly enabled.

### Verifying Core image signatures

Core release images are signed with Cosign using GitHub Actions OIDC
(keyless signing). Signatures are attached to the immutable image digest.

To verify a released Core image, first resolve the exact digest you want
to verify, then run:

```bash
IMAGE="ghcr.io/tokentimerch/tokentimer-core-api@sha256:<DIGEST>"

cosign verify \
  --certificate-identity-regexp="^https://github\.com/tokentimerch/tokentimer-core/\.github/workflows/release\.yml@refs/tags/v.+$" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  "${IMAGE}"
```

Replace `<DIGEST>` with the exact SHA-256 digest published for the release.

The verification succeeds only when the image has a valid Cosign signature
issued through GitHub Actions OIDC by the TokenTimer Core `release.yml`
workflow on a version tag.

Verification fails with a non-zero exit code if the image is unsigned, the
signature is invalid, the OIDC issuer is unexpected, or the signing workflow
identity does not match the expected release workflow.

## Upgrading

```bash
helm upgrade tokentimer oci://ghcr.io/tokentimerch/charts/tokentimer -f my-values.yaml -n tokentimer
```

CronJob spec changes apply on the next scheduled run (job pod template carries the same checksum annotations).

The API, dashboard and `auto-sync-requests` Deployments roll automatically when you `helm upgrade`:
- `checksum/config` and `checksum/secret` change when `tokentimer.config`, SMTP, Twilio, or DB-related values change
- `checksum/helm-release-revision` changes on every upgrade (picks up parent-chart-only ConfigMaps in umbrella charts such as enterprise SSO env)

Pods read ConfigMap/Secret env vars only at start; a rollout is required after changing `config.baseUrl`, `config.apiUrl`, or SSO env.

## Uninstalling

Do not rely on uninstall preserving the database: deleting the release's
CloudNativePG Cluster can delete its PVCs and underlying storage. Take and verify
a separate backup and preserve the matching encryption keys before uninstalling.
See [Backup and restore](../../docs/BACKUP_RESTORE.md#kubernetes) for recovery and
explicit storage-preservation procedures for your operator version.

```bash
helm uninstall tokentimer -n tokentimer
```

## Example Values

See the `examples/` directory:
- `values-minimal.yaml` -- single-node CNPG, no ingress (smallest viable install)
- `values-external-db.yaml` -- external PostgreSQL with ingress and monitoring
- `values-httproute.yaml` -- [overlay for an existing Gateway](#gateway-api-httproute)
- `values-full-test.yaml` -- lab/Minikube with HPA, metrics, all workers enabled

## Environment Variables Reference

For the complete list of supported environment variables (auth, rate limiting, delivery windows, webhook security, integration allowlists, etc.), see the [configuration reference](../../docs/CONFIGURATION.md).
