{{/*
Expand the name of the chart.
*/}}
{{- define "tokentimer.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name (truncated to 63 chars for K8s label limits).
*/}}
{{- define "tokentimer.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Chart name and version for the chart label.
*/}}
{{- define "tokentimer.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource.
*/}}
{{- define "tokentimer.labels" -}}
helm.sh/chart: {{ include "tokentimer.chart" . }}
{{ include "tokentimer.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels (immutable after creation).
*/}}
{{- define "tokentimer.selectorLabels" -}}
app.kubernetes.io/name: {{ include "tokentimer.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "tokentimer.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "tokentimer.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Build a container image reference.
Usage: {{ include "tokentimer.image" (dict "image" .Values.api.image "global" .Values.global "defaultTag" .Chart.AppVersion) }}
Supports: per-component registry override, global registry, digest pinning.
*/}}
{{- define "tokentimer.image" -}}
{{- $registry := .image.registry | default .global.imageRegistry -}}
{{- if .image.digest -}}
  {{- if $registry -}}{{ $registry }}/{{- end -}}{{ .image.repository }}@{{ .image.digest }}
{{- else -}}
  {{- if $registry -}}{{ $registry }}/{{- end -}}{{ .image.repository }}:{{ .image.tag | default .defaultTag }}
{{- end -}}
{{- end -}}

{{/*
Name of the main application secret (chart-generated or user-provided).
*/}}
{{- define "tokentimer.secretName" -}}
{{- .Values.config.existingSecret | default (printf "%s-secrets" (include "tokentimer.fullname" .)) }}
{{- end }}

{{/*
Safely read a key from an existing secret's base64-encoded data map.
Returns the decoded value if the key exists, otherwise the provided fallback.
Usage: include "tokentimer.secretLookup" (dict "data" $existingData "key" "MY_KEY" "fallback" "defaultval")
*/}}
{{- define "tokentimer.secretLookup" -}}
{{- if and .data (hasKey .data .key) -}}
  {{- index .data .key | b64dec -}}
{{- else -}}
  {{- .fallback -}}
{{- end -}}
{{- end -}}

{{/*
Generate (or reuse) the CloudNativePG bootstrap password.
The value is cached on .Values so both the CNPG Cluster secret and the app
secret receive the same password within a single render pass.
On upgrades, the existing secret is read via `lookup` to avoid regenerating.
*/}}
{{- define "tokentimer.pgSecretName" -}}
{{- if .Values.postgresql.auth.existingSecret -}}
{{- .Values.postgresql.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-pg-secret" (include "tokentimer.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "tokentimer.cnpgPassword" -}}
{{- $secretName := include "tokentimer.pgSecretName" . -}}
{{- $existingSecret := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if and $existingSecret $existingSecret.data (index $existingSecret.data "password") -}}
  {{- index $existingSecret.data "password" | b64dec -}}
{{- else if .Values.postgresql.auth.password -}}
  {{- .Values.postgresql.auth.password -}}
{{- else -}}
  {{- $cacheKey := "_cnpgGeneratedPassword" -}}
  {{- if not (hasKey .Values $cacheKey) -}}
    {{- $_ := set .Values $cacheKey (randAlphaNum 32) -}}
  {{- end -}}
  {{- index .Values $cacheKey -}}
{{- end -}}
{{- end -}}

{{/* ---- Database helpers ---- */}}

{{/*
Database host. CloudNativePG exposes <cluster>-rw as the read-write service.
*/}}
{{- define "tokentimer.databaseHost" -}}
{{- if .Values.postgresql.cloudnative.enabled }}
{{- printf "%s-pg-rw" (include "tokentimer.fullname" .) }}
{{- else }}
{{- required "postgresql.external.host is required when cloudnative is disabled" .Values.postgresql.external.host }}
{{- end }}
{{- end }}

{{- define "tokentimer.databasePort" -}}
{{- if .Values.postgresql.cloudnative.enabled }}5432{{- else }}{{ .Values.postgresql.external.port | default 5432 }}{{- end }}
{{- end }}

{{- define "tokentimer.databaseName" -}}
{{- if .Values.postgresql.cloudnative.enabled }}{{ .Values.postgresql.auth.database }}{{- else }}{{ .Values.postgresql.external.database }}{{- end }}
{{- end }}

{{- define "tokentimer.databaseUser" -}}
{{- if .Values.postgresql.cloudnative.enabled }}{{ .Values.postgresql.auth.username }}{{- else }}{{ .Values.postgresql.external.username }}{{- end }}
{{- end }}

{{/*
Name of the CloudNativePG-generated CA secret (contains ca.crt) for the
in-cluster Postgres cluster. Only meaningful when cloudnative is enabled.
*/}}
{{- define "tokentimer.pgCaSecretName" -}}
{{- printf "%s-pg-ca" (include "tokentimer.fullname" .) }}
{{- end }}

{{- define "tokentimer.pgCaMountPath" -}}
/etc/pg-ssl
{{- end }}

{{/*
Pod volume for the CNPG CA cert. Include only when postgresql.cloudnative.enabled.
*/}}
{{- define "tokentimer.pgCaVolume" -}}
- name: pg-ca
  secret:
    secretName: {{ include "tokentimer.pgCaSecretName" . | quote }}
{{- end }}

{{/*
Container volume mount for the CNPG CA cert. Include only when postgresql.cloudnative.enabled.
*/}}
{{- define "tokentimer.pgCaVolumeMount" -}}
- name: pg-ca
  mountPath: {{ include "tokentimer.pgCaMountPath" . }}
  readOnly: true
{{- end }}

{{/* ---- ConfigMap / Secret checksums (rollout on helm upgrade) ---- */}}

{{/*
Rendered ConfigMap data keys only (stable input for checksum/config).
*/}}
{{- define "tokentimer.configmapData" -}}
NODE_ENV: {{ .Values.config.nodeEnv | default "production" | quote }}
APP_URL: {{ .Values.config.baseUrl | quote }}
API_URL: {{ .Values.config.apiUrl | default .Values.config.baseUrl | quote }}
AUTO_SYNC_MAX_ITEMS: {{ .Values.worker.env.AUTO_SYNC_MAX_ITEMS | default "" | quote }}
AUTO_SYNC_CRITICAL_THRESHOLD: {{ .Values.worker.operationalNotifications.autoSyncCriticalThreshold | quote }}
OP_NOTIFICATION_EMAIL_DAILY_CAP: {{ .Values.worker.operationalNotifications.emailDailyCap | quote }}
{{- if ne .Values.config.trustProxyHops nil }}
TRUST_PROXY_HOPS: {{ .Values.config.trustProxyHops | quote }}
{{- else }}
TRUST_PROXY_HOPS: "0"
{{- end }}
{{- if or .Values.postgresql.cloudnative.enabled (not .Values.postgresql.external.existingSecret) }}
DB_HOST: {{ include "tokentimer.databaseHost" . | quote }}
DB_PORT: {{ include "tokentimer.databasePort" . | quote }}
DB_NAME: {{ include "tokentimer.databaseName" . | quote }}
DB_USER: {{ include "tokentimer.databaseUser" . | quote }}
{{- if .Values.postgresql.cloudnative.enabled }}
DB_SSL: "verify"
PGSSLROOTCERT: {{ printf "%s/ca.crt" (include "tokentimer.pgCaMountPath" .) | quote }}
{{- else if and .Values.postgresql.external.enabled .Values.postgresql.external.sslMode }}
DB_SSL: {{ .Values.postgresql.external.sslMode | quote }}
{{- end }}
{{- end }}
{{- if .Values.config.alertThresholds }}
ALERT_THRESHOLDS: {{ .Values.config.alertThresholds | quote }}
{{- end }}
CERTOPS_ENABLED: {{ ternary "true" "false" (not (eq .Values.config.certopsEnabled false)) | quote }}
CERTOPS_DISABLE_JOB_APPROVALS: {{ .Values.config.certopsDisableJobApprovals | default false | quote }}
CERTOPS_MATERIAL_CLEANUP_ENABLED: {{ .Values.config.certopsMaterialCleanupEnabled | default false | quote }}
CERTOPS_SWEEP_DISTRIBUTION_SCHEDULER_ENABLED: {{ ternary "true" "false" (not (eq .Values.config.certopsDistributionSchedulerEnabled false)) | quote }}
CERTOPS_SWEEP_DISTRIBUTION_SCHEDULER_TIMEOUT_MS: {{ .Values.config.certopsDistributionSchedulerTimeoutMs | default 120000 | quote }}
CERTOPS_SWEEP_DISTRIBUTION_MONITORING_ENABLED: {{ ternary "true" "false" (not (eq .Values.config.certopsDistributionMonitoringEnabled false)) | quote }}
CERTOPS_SWEEP_DISTRIBUTION_MONITORING_TIMEOUT_MS: {{ .Values.config.certopsDistributionMonitoringTimeoutMs | default 120000 | quote }}
{{- /* Both assistant flags fail closed: only an explicit true turns them on. */}}
{{- if eq .Values.config.mcpOperatorInterfaceEnabled true }}
MCP_OPERATOR_INTERFACE_ENABLED: "true"
{{- end }}
{{- if and (eq .Values.config.mcpOperatorInterfaceEnabled true) (eq .Values.config.mcpOperatorRemoteEnabled true) }}
MCP_OPERATOR_REMOTE_ENABLED: "true"
MCP_PUBLIC_URL: {{ required "config.mcpPublicUrl is required for remote MCP" .Values.config.mcpPublicUrl | quote }}
MCP_ALLOWED_ORIGINS: {{ .Values.config.mcpAllowedOrigins | default "" | quote }}
{{- end }}
{{- if and (eq .Values.config.mcpOperatorInterfaceEnabled true) (eq .Values.config.mcpOperatorWritesEnabled true) }}
MCP_OPERATOR_WRITES_ENABLED: "true"
{{- end }}
{{- /* Explicit checks, not truthiness: retention 0 means "store nothing".
       Reject values the API would silently replace (retention > 3650, or a
       daily-byte quota above Number.MAX_SAFE_INTEGER which becomes unlimited).
       Prefer float64 range checks for numeric YAML; regex only for strings so
       toString scientific notation cannot false-reject valid integers. */}}
{{- $retention := .Values.config.certopsAgentLogRetentionDays }}
{{- if and (not (kindIs "invalid" $retention)) (ne (toString $retention) "") }}
{{- /* Digit syntax first (string or numeric), then the 0–3650 bound for both.
       A previous string-only regex falsely accepted 3651–9999 via [1-9][0-9]{0,3}. */}}
{{- if kindIs "string" $retention }}
{{- if not (regexMatch "^(0|[1-9][0-9]*)$" $retention) }}
{{- fail "config.certopsAgentLogRetentionDays must be an integer from 0 to 3650" }}
{{- end }}
{{- end }}
{{- if or (lt ($retention | float64) 0.0) (gt ($retention | float64) 3650.0) (ne (floor ($retention | float64)) ($retention | float64)) }}
{{- fail "config.certopsAgentLogRetentionDays must be an integer from 0 to 3650" }}
{{- end }}
CERTOPS_AGENT_LOG_RETENTION_DAYS: {{ $retention | int64 | quote }}
{{- end }}
{{- $dailyBytes := .Values.config.certopsAgentLogDailyBytes }}
{{- if and (not (kindIs "invalid" $dailyBytes)) (ne (toString $dailyBytes) "") }}
{{- if kindIs "string" $dailyBytes }}
{{- if not (regexMatch "^(0|[1-9][0-9]{0,15})$" $dailyBytes) }}
{{- fail "config.certopsAgentLogDailyBytes must be a non-negative integer within JavaScript safe-integer range" }}
{{- end }}
{{- if gt ($dailyBytes | float64) 9007199254740991.0 }}
{{- fail "config.certopsAgentLogDailyBytes must be <= 9007199254740991 (Number.MAX_SAFE_INTEGER); larger values disable the quota" }}
{{- end }}
{{- else if or (lt ($dailyBytes | float64) 0.0) (gt ($dailyBytes | float64) 9007199254740991.0) (ne (floor ($dailyBytes | float64)) ($dailyBytes | float64)) }}
{{- fail "config.certopsAgentLogDailyBytes must be a non-negative integer within JavaScript safe-integer range" }}
{{- end }}
CERTOPS_AGENT_LOG_DAILY_BYTES: {{ $dailyBytes | int64 | quote }}
{{- end }}
{{- if not .Values.config.existingSecret }}
{{- if not .Values.config.disableAdminBootstrap }}
ADMIN_EMAIL: {{ .Values.config.adminEmail | required "config.adminEmail is required for initial admin setup (or set config.disableAdminBootstrap=true / config.existingSecret)" | quote }}
{{- end }}
ADMIN_NAME: {{ .Values.config.adminName | default "Administrator" | quote }}
{{- end }}
{{- if .Values.config.disableAdminBootstrap }}
DISABLE_ADMIN_BOOTSTRAP: "true"
{{- end }}
{{- if .Values.config.disableManualInvites }}
DISABLE_MANUAL_INVITES: "true"
{{- end }}
{{- if not (eq (.Values.config.contactGroupPluralWrites | toString) "") }}
CONTACT_GROUP_PLURAL_WRITES: {{ .Values.config.contactGroupPluralWrites | quote }}
{{- end }}
{{- /* Numeric knobs go through int64: large YAML numbers otherwise render as
       1.8e+06, which the API parses as 1. */}}
{{- if .Values.config.csrfTokenRateLimitWindowMs }}
CSRF_TOKEN_RATE_LIMIT_WINDOW_MS: {{ .Values.config.csrfTokenRateLimitWindowMs | int64 | quote }}
{{- end }}
{{- if .Values.config.csrfTokenRateLimitMax }}
CSRF_TOKEN_RATE_LIMIT_MAX: {{ .Values.config.csrfTokenRateLimitMax | int64 | quote }}
{{- end }}
OFFLINE_MODE: {{ .Values.config.offlineMode | toString | quote }}
OUTBOUND_ALLOWLIST: {{ .Values.config.outboundAllowlist | quote }}
{{- if .Values.config.webhookAllowPrivateIps }}
WEBHOOK_ALLOW_PRIVATE_IPS: "true"
{{- end }}
{{- if .Values.config.integrationAllowPrivateIps }}
INTEGRATION_ALLOW_PRIVATE_IPS: "true"
{{- end }}
{{- if .Values.config.webhookProviderHosts }}
WEBHOOK_PROVIDER_HOSTS: {{ .Values.config.webhookProviderHosts | quote }}
{{- end }}
{{- if .Values.config.webhookExtraProviderHosts }}
WEBHOOK_EXTRA_PROVIDER_HOSTS: {{ .Values.config.webhookExtraProviderHosts | quote }}
{{- end }}
{{- if .Values.config.webhookAllowAllHosts }}
WEBHOOK_ALLOW_ALL_HOSTS: "true"
{{- end }}
{{- if .Values.config.useEnvProxy }}
NODE_USE_ENV_PROXY: "1"
NO_PROXY: {{ list "localhost" "127.0.0.1" "::1" (printf "%s-api" (include "tokentimer.fullname" .)) ".svc" ".cluster.local" .Values.config.noProxy | compact | join "," | quote }}
# Silences Node's "[UNDICI-EHPA] EnvHttpProxyAgent is experimental" startup warning.
NODE_OPTIONS: "--disable-warning=UNDICI-EHPA"
{{- end }}
{{- if .Values.monitoring.metrics.enabled }}
ENABLE_METRICS: "true"
{{- end }}
AUTO_SYNC_METRICS_ENABLED: {{ .Values.monitoring.metrics.autoSyncEnabled | toString | quote }}
AUTO_SYNC_METRICS_LABELS: {{ .Values.monitoring.metrics.autoSyncLabels | default (list) | join "," | quote }}
AUTO_SYNC_METRICS_MONITORING_GROUP: {{ .Values.monitoring.metrics.autoSyncMonitoringGroup | quote }}
AUTO_SYNC_METRICS_EXTRA_LABELS: {{ .Values.monitoring.metrics.extraLabels | default (list) | join "," | quote }}
{{- if .Values.monitoring.metrics.pushgatewayUrl }}
PUSHGATEWAY_URL: {{ .Values.monitoring.metrics.pushgatewayUrl | quote }}
{{- end }}
{{- if not .Values.smtp.existingSecret }}
{{- if .Values.smtp.host }}
SMTP_HOST: {{ .Values.smtp.host | quote }}
{{- end }}
{{- if .Values.smtp.port }}
SMTP_PORT: {{ .Values.smtp.port | quote }}
{{- end }}
{{- if .Values.smtp.user }}
SMTP_USER: {{ .Values.smtp.user | quote }}
{{- end }}
{{- if .Values.smtp.fromEmail }}
FROM_EMAIL: {{ .Values.smtp.fromEmail | quote }}
{{- end }}
{{- if .Values.smtp.fromName }}
FROM_EMAIL_NAME: {{ .Values.smtp.fromName | quote }}
{{- end }}
{{- if .Values.smtp.secure }}
SMTP_SECURE: {{ .Values.smtp.secure | quote }}
{{- end }}
{{- if .Values.smtp.requireTls }}
SMTP_REQUIRE_TLS: {{ .Values.smtp.requireTls | quote }}
{{- end }}
{{- end }}
{{- if not .Values.twilio.existingSecret }}
{{- if .Values.twilio.accountSid }}
TWILIO_ACCOUNT_SID: {{ .Values.twilio.accountSid | quote }}
{{- end }}
{{- if .Values.twilio.whatsappFrom }}
TWILIO_WHATSAPP_FROM: {{ .Values.twilio.whatsappFrom | quote }}
{{- end }}
{{- if .Values.twilio.testContentSid }}
TWILIO_WHATSAPP_TEST_CONTENT_SID: {{ .Values.twilio.testContentSid | quote }}
{{- end }}
{{- if .Values.twilio.alertContentSidExpires }}
TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRES: {{ .Values.twilio.alertContentSidExpires | quote }}
{{- end }}
{{- if .Values.twilio.alertContentSidExpired }}
TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED: {{ .Values.twilio.alertContentSidExpired | quote }}
{{- end }}
{{- if .Values.twilio.alertContentSidEndpointDown }}
TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN: {{ .Values.twilio.alertContentSidEndpointDown | quote }}
{{- end }}
{{- if .Values.twilio.alertContentSidEndpointRecovered }}
TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED: {{ .Values.twilio.alertContentSidEndpointRecovered | quote }}
{{- end }}
{{- if .Values.twilio.alertContentSidDistribution }}
TWILIO_WHATSAPP_ALERT_CONTENT_SID_DISTRIBUTION: {{ .Values.twilio.alertContentSidDistribution | quote }}
{{- end }}
{{- if .Values.twilio.weeklyDigestContentSid }}
TWILIO_WHATSAPP_WEEKLY_DIGEST_CONTENT_SID: {{ .Values.twilio.weeklyDigestContentSid | quote }}
{{- end }}
{{- end }}
{{- if .Values.twilio.webhookRateLimitWindowMs }}
TWILIO_WEBHOOK_RATE_LIMIT_WINDOW_MS: {{ .Values.twilio.webhookRateLimitWindowMs | int64 | quote }}
{{- end }}
{{- if .Values.twilio.webhookRateLimitMax }}
TWILIO_WEBHOOK_RATE_LIMIT_MAX: {{ .Values.twilio.webhookRateLimitMax | int64 | quote }}
{{- end }}
{{- end -}}

{{- define "tokentimer.configmapChecksum" -}}
{{- include "tokentimer.configmapData" . | sha256sum }}
{{- end -}}

{{/*
Stable secret inputs (avoids randAlphaNum in checksum/secret during helm template).
*/}}
{{- define "tokentimer.secretChecksum" -}}
{{- dict
  "sessionSecret" (.Values.config.sessionSecret | default "")
  "adminPassword" (.Values.config.adminPassword | default "")
  "pgPassword" (.Values.postgresql.auth.password | default "")
  "externalPgPassword" (.Values.postgresql.external.password | default "")
  "smtpPassword" (.Values.smtp.password | default "")
  "twilioAuthToken" (.Values.twilio.authToken | default "")
  "weeklyDigestRecipientKey" (.Values.config.weeklyDigestRecipientKey | default "")
  "existingSecret" (.Values.config.existingSecret | default "")
  "pgExistingSecret" (.Values.postgresql.auth.existingSecret | default "")
  "externalPgExistingSecret" (.Values.postgresql.external.existingSecret | default "")
  "smtpExistingSecret" (.Values.smtp.existingSecret | default "")
  "twilioExistingSecret" (.Values.twilio.existingSecret | default "")
  "adminEmail" (.Values.config.adminEmail | default "")
  "disableAdminBootstrap" .Values.config.disableAdminBootstrap
  "proxyExistingSecret" (.Values.config.proxyExistingSecret | default "")
  | toYaml | sha256sum }}
{{- end -}}

{{/*
Pod annotations that trigger a rolling restart when Helm values or release revision change.
checksum/helm-release-revision covers parent-chart-only resources (e.g. enterprise SSO ConfigMap).
*/}}
{{- define "tokentimer.apiRolloutPodAnnotations" -}}
checksum/config: {{ include "tokentimer.configmapChecksum" . }}
checksum/secret: {{ include "tokentimer.secretChecksum" . }}
checksum/helm-release-revision: {{ .Release.Revision | quote }}
{{- with .Values.api.envFrom }}
checksum/api-envfrom: {{ . | toYaml | sha256sum }}
{{- end }}
{{- end -}}

{{- define "tokentimer.dashboardRolloutPodAnnotations" -}}
checksum/config: {{ include "tokentimer.configmapChecksum" . }}
checksum/dashboard-env: {{ .Values.dashboard.env | toYaml | sha256sum }}
checksum/helm-release-revision: {{ .Release.Revision | quote }}
{{- end -}}

{{- define "tokentimer.workerRolloutPodAnnotations" -}}
checksum/config: {{ include "tokentimer.configmapChecksum" . }}
checksum/secret: {{ include "tokentimer.secretChecksum" . }}
checksum/helm-release-revision: {{ .Release.Revision | quote }}
{{- with .Values.worker.envFrom }}
checksum/worker-envfrom: {{ . | toYaml | sha256sum }}
{{- end }}
{{- end -}}

{{/* ---- Shared pod snippets ---- */}}

{{/*
envFrom block shared by all workloads. Mounts the configmap, the main secret,
and any existing secrets for DB / SMTP / Twilio.
*/}}
{{- define "tokentimer.envFrom" -}}
- configMapRef:
    name: {{ include "tokentimer.fullname" . }}-config
- secretRef:
    name: {{ include "tokentimer.secretName" . }}
{{- if .Values.postgresql.external.existingSecret }}
- secretRef:
    name: {{ .Values.postgresql.external.existingSecret }}
{{- end }}
{{- if .Values.smtp.existingSecret }}
- secretRef:
    name: {{ .Values.smtp.existingSecret }}
{{- end }}
{{- if .Values.twilio.existingSecret }}
- secretRef:
    name: {{ .Values.twilio.existingSecret }}
{{- end }}
{{- if and .Values.config.useEnvProxy .Values.config.proxyExistingSecret }}
- secretRef:
    name: {{ .Values.config.proxyExistingSecret }}
{{- end }}
{{- end }}

{{/*
Additional envFrom entries from values (api.envFrom / worker.envFrom).
configMapRef.name and secretRef.name may use Helm tpl, e.g. '{{ .Release.Name }}-overlay-env'.
*/}}
{{- define "tokentimer.renderEnvFromExtras" -}}
{{- $root := .root }}
{{- range .entries }}
{{- if .configMapRef }}
- configMapRef:
    name: {{ tpl (.configMapRef.name | toString) $root | quote }}
{{- end }}
{{- if .secretRef }}
- secretRef:
    name: {{ tpl (.secretRef.name | toString) $root | quote }}
    {{- if hasKey .secretRef "optional" }}
    optional: {{ .secretRef.optional }}
    {{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Extra pod volumes from values (api.extraVolumes / worker.extraVolumes).
secret.secretName and configMap.name may use Helm tpl.
*/}}
{{- define "tokentimer.renderExtraVolumes" -}}
{{- $root := .root }}
{{- range .volumes }}
- name: {{ .name }}
  {{- if .emptyDir }}
  emptyDir: {}
  {{- else if .secret }}
  secret:
    secretName: {{ tpl (.secret.secretName | toString) $root | quote }}
    {{- if hasKey .secret "optional" }}
    optional: {{ .secret.optional }}
    {{- end }}
    {{- if hasKey .secret "defaultMode" }}
    defaultMode: {{ .secret.defaultMode }}
    {{- end }}
    {{- if .secret.items }}
    items:
      {{- toYaml .secret.items | nindent 6 }}
    {{- end }}
  {{- else if .configMap }}
  configMap:
    name: {{ tpl (.configMap.name | toString) $root | quote }}
    {{- if hasKey .configMap "optional" }}
    optional: {{ .configMap.optional }}
    {{- end }}
    {{- if hasKey .configMap "defaultMode" }}
    defaultMode: {{ .configMap.defaultMode }}
    {{- end }}
    {{- if .configMap.items }}
    items:
      {{- toYaml .configMap.items | nindent 6 }}
    {{- end }}
  {{- else }}
  {{- omit . "name" | toYaml | nindent 2 }}
  {{- end }}
{{- end }}
{{- end }}

{{/* ---- CertOps controller helpers ---- */}}

{{- define "tokentimer.certopsControllerName" -}}
{{- printf "%s-certops-controller" (include "tokentimer.fullname" . | trunc 44 | trimSuffix "-") -}}
{{- end -}}

{{- define "tokentimer.certopsControllerServiceAccountName" -}}
{{- include "tokentimer.certopsControllerName" . -}}
{{- end -}}

{{/* Keep these safety checks in templates when values.schema.json is unavailable. */}}
{{- define "tokentimer.certopsControllerValidate" -}}
{{- $controller := .Values.certops.controller -}}
{{- if $controller.enabled -}}
  {{- if not (or (eq ($controller.mode | toString) "observe") (eq ($controller.mode | toString) "provision")) -}}
    {{- fail "certops.controller.mode must be observe or provision" -}}
  {{- end -}}
  {{- if ne (int $controller.replicaCount) 1 -}}
    {{- fail "certops.controller.replicaCount must be 1 until leader election exists" -}}
  {{- end -}}
  {{- $apiUrl := required "certops.controller.api.url is required when certops.controller.enabled=true" $controller.api.url | toString -}}
  {{- $parsedApiUrl := urlParse $apiUrl -}}
  {{- $apiScheme := get $parsedApiUrl "scheme" | toString | lower -}}
  {{- $apiHost := get $parsedApiUrl "host" | toString -}}
  {{- $apiUserInfo := get $parsedApiUrl "userinfo" | toString -}}
  {{- $apiPort := regexFind ":[0-9]+$" $apiHost | trimPrefix ":" -}}
  {{- if or (not (or (eq $apiScheme "http") (eq $apiScheme "https"))) (eq $apiHost "") (ne $apiUserInfo "") (and $apiPort (gt (int $apiPort) 65535)) -}}
    {{- fail "certops.controller.api.url must be an absolute http or https URL" -}}
  {{- end -}}
  {{- $workspaceId := required "certops.controller.api.workspaceId is required when certops.controller.enabled=true" $controller.api.workspaceId | toString -}}
  {{- if not (regexMatch "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$" $workspaceId) -}}
    {{- fail "certops.controller.api.workspaceId must be a UUID" -}}
  {{- end -}}
  {{- $clusterId := required "certops.controller.api.clusterId is required when certops.controller.enabled=true" $controller.api.clusterId | toString -}}
  {{- if or (gt (len $clusterId) 63) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $clusterId)) -}}
    {{- fail "certops.controller.api.clusterId must be an RFC1123 label" -}}
  {{- end -}}
  {{- $_ := required "certops.controller.apiToken.existingSecret is required when certops.controller.enabled=true" $controller.apiToken.existingSecret -}}
  {{- $_ := required "certops.controller.apiToken.key is required when certops.controller.enabled=true" $controller.apiToken.key -}}
  {{- if and $controller.clusterWide (gt (len $controller.watchNamespaces) 0) -}}
    {{- fail "certops.controller.watchNamespaces must be empty when certops.controller.clusterWide=true" -}}
  {{- end -}}
  {{- $seenNamespaces := dict -}}
  {{- range $namespace := $controller.watchNamespaces -}}
    {{- if or (eq ($namespace | toString) "") (gt (len ($namespace | toString)) 63) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" ($namespace | toString))) -}}
      {{- fail "certops.controller.watchNamespaces entries must be RFC1123 labels" -}}
    {{- end -}}
    {{- if hasKey $seenNamespaces ($namespace | toString) -}}
      {{- fail "certops.controller.watchNamespaces must not contain duplicates" -}}
    {{- end -}}
    {{- $_ := set $seenNamespaces ($namespace | toString) true -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "tokentimer.certopsControllerWatchNamespaces" -}}
{{- if .Values.certops.controller.clusterWide -}}
[]
{{- else if gt (len .Values.certops.controller.watchNamespaces) 0 -}}
{{- toYaml .Values.certops.controller.watchNamespaces -}}
{{- else -}}
{{- toYaml (list .Release.Namespace) -}}
{{- end -}}
{{- end -}}

{{- define "tokentimer.certopsControllerNetworkPolicyValidate" -}}
{{- if and .Values.certops.controller.enabled .Values.networkPolicy.enabled -}}
  {{- if eq (len .Values.networkPolicy.egress.kubeApiServerCidrs) 0 -}}
    {{- fail "networkPolicy.egress.kubeApiServerCidrs is required when certops.controller and networkPolicy are enabled" -}}
  {{- end -}}
  {{- if and (eq (len .Values.networkPolicy.egress.controllerApiCidrs) 0) (not .Values.api.enabled) -}}
    {{- fail "networkPolicy.egress.controllerApiCidrs is required when networkPolicy is enabled and api.enabled=false" -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* ---- Corporate proxy helpers ---- */}}

{{/*
Validates the corporate-proxy configuration surface. config.useEnvProxy gates
the ConfigMap vars, the Secret mount, and the NetworkPolicy egress rule
together so axios (worker) and fetch (API) can never end up half-proxied.
*/}}
{{- define "tokentimer.proxyValidate" -}}
{{- if .Values.config.useEnvProxy -}}
  {{- $_ := required "config.proxyExistingSecret is required when config.useEnvProxy=true" .Values.config.proxyExistingSecret -}}
  {{- if .Values.networkPolicy.enabled -}}
    {{- if eq (len .Values.networkPolicy.egress.proxyCidrs) 0 -}}
      {{- fail "networkPolicy.egress.proxyCidrs is required when config.useEnvProxy=true and networkPolicy.enabled=true" -}}
    {{- end -}}
    {{- if eq (len .Values.networkPolicy.egress.proxyPorts) 0 -}}
      {{- fail "networkPolicy.egress.proxyPorts is required when config.useEnvProxy=true and networkPolicy.enabled=true" -}}
    {{- end -}}
    {{- range $port := .Values.networkPolicy.egress.proxyPorts -}}
      {{- if or (ne ($port | toString) ($port | int | toString)) (lt (int $port) 1) (gt (int $port) 65535) -}}
        {{- fail (printf "networkPolicy.egress.proxyPorts entries must be integers in 1-65535, got %v" $port) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
