{{/*
Honor legacy keyrings from live envFrom sources, including a path to a mounted
file. Read in pod order so a later source can override an earlier value.
*/}}
{{- define "tokentimer.hasSsoKeyringEnvFrom" -}}
{{- $values := dict -}}
{{- $namespace := .Release.Namespace -}}
{{- $sources := list -}}
{{- with .Values.config.existingSecret -}}
  {{- $sources = append $sources (dict "secretRef" (dict "name" .)) -}}
{{- end -}}
{{- $sources = concat $sources (.Values.api.envFrom | default list) -}}
{{- range $source := $sources -}}
  {{- range $ref, $kind := dict "configMapRef" "ConfigMap" "secretRef" "Secret" -}}
    {{- with index $source $ref -}}
      {{- $resource := lookup "v1" $kind $namespace (tpl (.name | toString) $) -}}
      {{- range $key := list "SSO_SECRETS_KEYRING" "SSO_SECRETS_KEYRING_FILE" -}}
        {{- $data := $resource.data | default dict -}}
        {{- if hasKey $data $key -}}
          {{- $value := get $data $key -}}
          {{- if eq $kind "Secret" -}}{{- $value = b64dec $value -}}{{- end -}}
          {{- $_ := set $values $key (trim $value) -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if or $values.SSO_SECRETS_KEYRING $values.SSO_SECRETS_KEYRING_FILE -}}true{{- end -}}
{{- end -}}

{{/*
SSO keyring mode. The default is an API-only Secret, loaded before legacy
envFrom sources so an installation that already provides a keyring keeps it.
Explicit chart-managed sources use a required secretKeyRef instead.
*/}}
{{- define "tokentimer.ssoKeyringMode" -}}
{{- $sso := .Values.sso | default dict -}}
{{- $env := .Values.api.env | default dict -}}
{{- $legacy := or (hasKey $env "SSO_SECRETS_KEYRING") (hasKey $env "SSO_SECRETS_KEYRING_FILE") -}}
{{- $autoGenerate := .Chart.IsRoot -}}
{{- if kindIs "bool" $sso.autoGenerateKeyring -}}
  {{- $autoGenerate = $sso.autoGenerateKeyring -}}
{{- end -}}
{{- if and $sso.existingSecret $sso.secretsKeyring -}}
  {{- fail "sso.existingSecret and sso.secretsKeyring are mutually exclusive" -}}
{{- end -}}
{{- if and $legacy (or $sso.existingSecret $sso.secretsKeyring) -}}
  {{- fail "Choose either sso.existingSecret/sso.secretsKeyring or api.env SSO keyring settings" -}}
{{- end -}}
{{- if and (not (empty (get $env "SSO_SECRETS_KEYRING"))) (not (empty (get $env "SSO_SECRETS_KEYRING_FILE"))) -}}
  {{- fail "SSO_SECRETS_KEYRING and SSO_SECRETS_KEYRING_FILE are mutually exclusive" -}}
{{- end -}}
{{- if .Values.api.enabled -}}
  {{- if $sso.existingSecret -}}external
  {{- else if $sso.secretsKeyring -}}explicit
  {{- else if and $autoGenerate (not $legacy) (not (include "tokentimer.hasSsoKeyringEnvFrom" .)) -}}generated
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "tokentimer.ssoSecretName" -}}
{{- printf "%s-sso-keyring" (include "tokentimer.fullname" .) -}}
{{- end -}}

{{/*
Validate without leaking key material. The API expects JSON containing a
primary key ID and a map of base64-encoded 32-byte AES keys.
*/}}
{{- define "tokentimer.validateSsoKeyring" -}}
{{- $ring := fromJson . -}}
{{- if not (kindIs "map" $ring) -}}
  {{- fail "SSO keyring must be JSON with primary and keys" -}}
{{- end -}}
{{- $primary := get $ring "primary" -}}
{{- $keys := get $ring "keys" -}}
{{- if or (not (kindIs "string" $primary)) (empty $primary) (not (kindIs "map" $keys)) -}}
  {{- fail "SSO keyring must have a primary key ID and a keys map" -}}
{{- end -}}
{{- if not (hasKey $keys (trim $primary)) -}}
  {{- fail "SSO keyring primary key ID must exist in keys" -}}
{{- end -}}
{{- range $id, $key := $keys -}}
  {{- if or (empty $id) (not (kindIs "string" $key)) -}}
    {{- fail "SSO keyring must contain nonempty key IDs and base64 strings" -}}
  {{- end -}}
  {{- $encoded := trim $key | replace "-" "+" | replace "_" "/" -}}
  {{- if eq (len $encoded) 43 -}}{{- $encoded = printf "%s=" $encoded -}}{{- end -}}
  {{- if or (not (regexMatch "^[A-Za-z0-9+/]{43}=$" $encoded)) (ne (len (b64dec $encoded)) 32) -}}
    {{- fail "Every SSO keyring key must decode to exactly 32 bytes" -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/*
Preserve the complete keyring, including previous keys used for decryption.
randBytes already returns base64: do not encode its result again.
*/}}
{{- define "tokentimer.ssoKeyring" -}}
{{- $sso := .Values.sso | default dict -}}
{{- $ring := $sso.secretsKeyring -}}
{{- if not $ring -}}
  {{- $old := lookup "v1" "Secret" .Release.Namespace (include "tokentimer.ssoSecretName" .) -}}
  {{- if $old -}}
    {{- $ring = get ($old.data | default dict) "SSO_SECRETS_KEYRING" | b64dec -}}
  {{- else -}}
    {{- $ring = dict "primary" "k1" "keys" (dict "k1" (randBytes 32)) | toJson -}}
  {{- end -}}
{{- end -}}
{{- include "tokentimer.validateSsoKeyring" $ring -}}
{{- $ring -}}
{{- end -}}

{{/*
First-class SSO policy settings are API-only and unset by default. Explicit
api.env values retain precedence over these convenience settings.
*/}}
{{- define "tokentimer.ssoApiEnv" -}}
{{- $sso := .Values.sso | default dict -}}
{{- $env := omit (deepCopy (.Values.api.env | default dict)) "CERTOPS_DISABLE_JOB_APPROVALS" -}}
{{- $mapping := dict
  "allowAutoLinkLocalAccounts" "SSO_ALLOW_AUTO_LINK_LOCAL_ACCOUNTS"
  "strictMembershipSync" "SSO_STRICT_MEMBERSHIP_SYNC"
  "configSyncIntervalMs" "SSO_CONFIG_SYNC_INTERVAL_MS"
  "idpHttpTimeoutMs" "SSO_IDP_HTTP_TIMEOUT_MS"
  "allowPrivateIdpUrls" "SSO_ALLOW_PRIVATE_IDP_URLS"
  "allowedIdpCidrs" "SSO_ALLOWED_IDP_CIDRS"
  "disableSingleLogout" "SSO_DISABLE_SINGLE_LOGOUT"
  "postLogoutRedirect" "SSO_POST_LOGOUT_REDIRECT"
-}}
{{- range $valueName, $envName := $mapping -}}
  {{- $value := index $sso $valueName -}}
  {{- if and (not (kindIs "invalid" $value)) (ne (toString $value) "") (not (hasKey $env $envName)) -}}
    {{- if or (eq $valueName "configSyncIntervalMs") (eq $valueName "idpHttpTimeoutMs") -}}
      {{- $value = int64 $value -}}
    {{- end -}}
    {{- $_ := set $env $envName $value -}}
  {{- end -}}
{{- end -}}
{{- $entries := list -}}
{{- range $name, $value := $env -}}
  {{- $entries = append $entries (dict "name" $name "value" $value) -}}
{{- end -}}
{{- $mode := include "tokentimer.ssoKeyringMode" . -}}
{{- if or (eq $mode "external") (eq $mode "explicit") -}}
  {{- $name := include "tokentimer.ssoSecretName" . -}}
  {{- if eq $mode "external" -}}{{- $name = $sso.existingSecret -}}{{- end -}}
  {{- $entries = append $entries (dict "name" "SSO_SECRETS_KEYRING" "valueFrom" (dict "secretKeyRef" (dict "name" $name "key" "SSO_SECRETS_KEYRING"))) -}}
{{- end -}}
{{- if $entries -}}
{{- range $entry := $entries }}
- name: {{ $entry.name }}
  {{- if hasKey $entry "value" }}
  value: {{ $entry.value | quote }}
  {{- else }}
  valueFrom:
    secretKeyRef:
      name: {{ $entry.valueFrom.secretKeyRef.name | quote }}
      key: {{ $entry.valueFrom.secretKeyRef.key }}
  {{- end }}
{{- end -}}
{{- end -}}
{{- end -}}
