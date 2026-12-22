# Configuration Reference

Environment variables for TokenTimer Core, plus one CertOps workspace
setting that is not an env var (`certOpsRequireApprovalAlways`; see
[Job approval](#certops-job-approval)).

Start with [Configuration basics](CONFIGURATION_BASICS.md) for precedence, SMTP, restarts, and recovery keys. This page remains the exhaustive variable reference.

Defaults come from code fallbacks in `apps/*` and `packages/config/*`, then from compose/examples where applicable.

`unset` means optional and disabled unless you set it. `required` means you must provide a value for production.

## Core runtime and bootstrap

Dashboard API errors show a **Reference** when the response includes a valid
`X-Request-Id`. A production dashboard failure can also show a reference after
the API accepts a report from a signed-in session. Reports contain only the
error category and dashboard area. Share the reference when contacting your
administrator. Search for `correlationId` in API logs and, for certificate
distribution rollout requests and approvals, in the CertOps worker logs.

| Variable                  | Description                              | Default value                  | Scope                  |
| ------------------------- | ---------------------------------------- | ------------------------------ | ---------------------- |
| `TT_MODE`                 | Core variant mode                        | `oss`                          | App mode               |
| `NODE_ENV`                | Runtime environment                      | `development`                  | API, worker, dashboard |
| `SESSION_SECRET`          | Session signing and stored-settings encryption secret; preserve on restore | `required`                     | API, worker            |
| `ADMIN_EMAIL`             | First admin bootstrap email              | `admin@your-company.com`       | API bootstrap          |
| `ADMIN_PASSWORD`          | First admin bootstrap password           | `ChangeThisSecurePassword123!` | API bootstrap          |
| `ADMIN_NAME`              | First admin bootstrap display name       | `Administrator`                | API bootstrap          |
| `DISABLE_ADMIN_BOOTSTRAP` | Skip first admin auto-create when `true` | `false`                        | API bootstrap          |
| `DISABLE_MANUAL_INVITES`  | Block new manual workspace invites/direct-adds when `true` | `false`      | API                    |
| `PORT`                    | API listen port                          | `4000`                         | API                    |
| `HOST`                    | API bind host                            | `0.0.0.0`                      | API                    |
| `API_PORT`                | Compose API port mapping                 | `4000`                         | Local compose          |
| `DASHBOARD_PORT`          | Compose dashboard port mapping           | `5173`                         | Local compose          |

## Canonical URLs and API docs

| Variable            | Description                                      | Default value                   | Scope                  |
| ------------------- | ------------------------------------------------ | ------------------------------- | ---------------------- |
| `APP_URL`           | Frontend public URL (canonical)                  | `http://localhost:5173`         | API, worker, dashboard |
| `API_URL`           | Backend public URL (canonical)                   | `http://localhost:4000`         | API, worker, dashboard |
| `ENABLE_API_DOCS`   | Enable Swagger UI (`/api-docs`) in production    | `false`                         | API docs serving       |
| `VITE_API_URL`      | Frontend build-time API override                 | `http://localhost:4000`         | Dashboard build        |
| `OPENAPI_SPEC_PATH` | Optional absolute path to OpenAPI YAML           | `unset (auto-discovery)`        | API docs serving       |
| `PUBLIC_BASE_URL`   | Public URL used for webhook signature validation | `unset (falls back to API_URL)` | API webhook auth       |

**Helm vs Compose vs runtime**

| Layer | `APP_URL` | `API_URL` when unset in your config |
| ----- | --------- | ------------------------------------- |
| Helm (`config.baseUrl` / `apiUrl`) | `baseUrl` | `apiUrl` if set, else **`baseUrl`** (same host) |
| Helm stock `values.yaml` | `http://localhost:8080` | `http://localhost:4000` (both set explicitly) |
| Docker Compose (`.env`) | `${APP_URL:-http://localhost:5173}` | `${API_URL:-http://localhost:4000}` (no cross-fallback in compose files) |
| API process (env missing) | `http://localhost:5173` | `API_URL`, else **`APP_URL`**, else `http://localhost:4000` |

> [!WARNING]
> In local `http://localhost` with `NODE_ENV=production`, browser does not persist/send the secure session cookie for auth flow.
> Use HTTPS in front of API and dashboard (reverse proxy with TLS), otherwise secure cookies are expected to fail in local HTTP.

### Split-host deployments (dashboard and API on different origins)

When `APP_URL` and `API_URL` differ on **HTTPS** (for example dashboard at
`https://app.example.com` and API at `https://api.example.com`), the API:

- Allows both origins in CORS (configured `APP_URL` and `API_URL` only in production;
  localhost dev origins are omitted unless `ALLOW_LOCAL_DEV_CORS=true`).
- Sets session and CSRF cookies to `SameSite=None; Secure` on the API host.
  Host-only cookies (no `SESSION_COOKIE_DOMAIN`) are enough for credentialed
  `withCredentials` calls from the dashboard to `api.example.com`. Set
  `SESSION_COOKIE_DOMAIN` only when you intentionally need a parent-domain cookie
  shared across multiple subdomains (broader scope; weaker isolation).

**HTTP split-host** (including LAN IPs or internal DNS without TLS) does **not** use
`SameSite=None`; cookies stay `Lax` because `None` requires `Secure` and is often blocked.
Use HTTPS for split-host production, or put UI and API behind one origin (ingress).

**Docker Compose** (`http://localhost:5173` + `http://localhost:4000`) and **Helm
port-forward** (`http://localhost:8080` + `http://localhost:4000`) keep `SameSite=Lax`
(same-site across ports on local HTTP). For plain HTTP + `NODE_ENV=production`, set
`SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE=true` only when **both** `APP_URL` and
`API_URL` are local HTTP (`localhost` / `127.0.0.1`); the flag is ignored on
internet-facing HTTPS URLs.

Same-host installs (single ingress hostname for UI and API) can leave
`SESSION_COOKIE_DOMAIN` unset. Helm defaults often use `baseUrl: http://localhost:8080`
and `apiUrl: http://localhost:4000`; Compose maps the dashboard to host port `5173`
by default (`APP_URL=http://localhost:5173`). Always set `APP_URL` and `API_URL` to
the origins users and integrations actually use in the browser.

## Database and pooling

| Variable                | Description                             | Default value                                | Scope       |
| ----------------------- | --------------------------------------- | -------------------------------------------- | ----------- |
| `DB_HOST`               | PostgreSQL host                         | `localhost` (code), `postgres` (compose)     | API, worker |
| `DB_PORT`               | PostgreSQL port                         | `5432`                                       | API, worker |
| `DB_NAME`               | PostgreSQL database name                | `tokentimer`                                 | API, worker |
| `DB_USER`               | PostgreSQL user                         | `tokentimer`                                 | API, worker |
| `DB_PASSWORD`           | PostgreSQL password                     | `password` (dev fallback), `required` (prod) | API, worker |
| `DB_SSL`                | DB SSL mode (`require` or `verify`)     | `unset (disabled)`                           | API, worker |
| `PGSSLROOTCERT`         | Path to CA cert for DB SSL verify mode  | `unset`                                      | API, worker |
| `DB_POOL_MAX`           | Max DB pool connections                 | `10`                                         | API, worker |
| `DB_POOL_MIN`           | Min DB pool connections                 | `2`                                          | API, worker |
| `DB_POOL_IDLE_TIMEOUT`  | Idle connection timeout (ms)            | `30000`                                      | API, worker |
| `DB_CONNECTION_TIMEOUT` | DB connection timeout (ms)              | `5000`                                       | API, worker |

## Authentication and security

> **Auth tuning is not configurable.** `LOCAL_AUTH_ENABLED`,
> `REQUIRE_EMAIL_VERIFICATION`, `TWO_FACTOR_ENABLED`, `SESSION_MAX_AGE`,
> `CSRF_ENABLED`, `MIN_PASSWORD_LENGTH`, `REQUIRE_UPPERCASE` and
> `REQUIRE_NUMBERS` were previously listed here as supported variables. They are
> parsed by `packages/config` but never read, so setting them has no effect. The
> real behavior is fixed in code: a 2-hour rolling session cookie, CSRF always on
> in development and production (`NODE_ENV=test` still skips it; worker bearer
> and CertOps machine tokens are CSRF-exempt), local auth and TOTP always
> available, and a fixed 12-character 5-class password policy. See
> [AUTHENTICATION.md](AUTHENTICATION.md).
>
> The cookie, CORS, and proxy variables below _are_ live.

| Variable                                   | Description                                                                     | Default value                          | Scope        |
| ------------------------------------------ | ------------------------------------------------------------------------------- | -------------------------------------- | ------------ |
| `SESSION_COOKIE_SECURE_LOCALHOST_OVERRIDE` | Allow insecure session cookies in production only when `APP_URL` and `API_URL` are both local HTTP (`localhost` / `127.0.0.1`); ignored otherwise | `false`                                | API auth     |
| `SESSION_COOKIE_DOMAIN`                    | Optional parent domain for session/CSRF cookies (e.g. `.example.com`) when you need cookies shared across subdomains; not required for typical split-host API calls | `unset`                                | API auth     |
| `ALLOW_LOCAL_DEV_CORS`                     | In production, also allow `http://localhost:*` and `http://127.0.0.1:*` in CORS (local troubleshooting only) | `false`                                | API security |
| `PHONE_HASH_SALT`                          | Optional salt for phone hashing                                                 | `unset`                                | API privacy  |
| `WEEKLY_DIGEST_RECIPIENT_KEY`              | HMAC secret for weekly-digest skip keys. Falls back to `SESSION_SECRET`. Rotating it re-sends already claimed recipients for the current week. | `unset` | Worker privacy |
| `WEEKLY_DIGEST_UNCERTAIN_RETRY_SECONDS`    | How long a weekly digest waits after an in-flight or ambiguous provider call before another worker may send | `900` | Worker |
| `TRUST_PROXY_HOPS`                         | Number of trusted proxy hops. Default `0` is for direct access. **Operator action:** deployments previously relying on implicit proxy trust must set the actual hop count before upgrading, restrict direct API access, and ensure proxies sanitize forwarding headers. This also controls the forwarded protocol used for callback URLs. | `0`                                    | API security |
| `WORKER_API_KEY`                           | Worker-to-API auth key. Bearer requests authenticated with this key are CSRF-exempt, as are CertOps machine-token paths. CSRF is enforced in development as well as production. | `unset (falls back to SESSION_SECRET)` | Worker, API  |

## Email and delivery

| Variable                   | Description                        | Default value                                             | Scope             |
| -------------------------- | ---------------------------------- | --------------------------------------------------------- | ----------------- |
| `SMTP_HOST`                | SMTP host(s) (comma-separated)     | `localhost` in config helper, `unset` in compose examples | API, worker email |
| `SMTP_PORT`                | SMTP port(s) (comma-separated)     | `587` in config helper                                    | API, worker email |
| `SMTP_USER`                | SMTP username(s) (comma-separated) | `unset`                                                   | API, worker email |
| `SMTP_PASS`                | SMTP password(s) (comma-separated) | `unset`                                                   | API, worker email |
| `FROM_EMAIL`               | Sender email override              | `unset`                                                   | API, worker email |
| `FROM_EMAIL_NAME`          | Sender display name                | `TokenTimer`                                              | API, worker email |
| `SMTP_SECURE`              | Force SMTPS/SSL                    | `false`                                                   | API, worker email |
| `SMTP_REQUIRE_TLS`         | Require STARTTLS upgrade           | `true`                                                    | API, worker email |
| `SMTP_REJECT_UNAUTHORIZED` | Reject invalid TLS certs           | `unset`                                                   | API, worker email |

`SMTP_USER`/`SMTP_PASS` are optional: leave both unset to send through an
anonymous (no-auth) relay, e.g. an internal relay that authorizes by source
IP/network instead of credentials. Setting only one of the two is treated as
an incomplete configuration and SMTP is reported as not configured. With no
`SMTP_USER`, set `FROM_EMAIL` so there is still an address to send from.

## Recipient verification

Self-hosted delivery leaves verification `off` by default. In `enforce`, current workspace members' exact verified mailboxes need no second email confirmation; external addresses and WhatsApp numbers require confirmation, and explicit refusals still win. Use `shadow` to observe eligibility without blocking delivery. Keep the API and every notification worker on the same mode, and run standard migrations before matching processes. Verification does not gate account, password-reset or workspace-invitation messages.

| Variable | Description | Default value | Scope |
| --- | --- | --- | --- |
| `RECIPIENT_VERIFICATION_MODE` | `off`, `shadow`, or `enforce`. Cloud ignores `off` | `off` self-hosted, `enforce` on Cloud | API, worker |
| `TT_DEPLOYMENT` | `self-hosted` or `cloud`. Any other value enforces verification | unset means `self-hosted` | API, worker |
| `RECIPIENT_VERIFICATION_CLOUD_SHADOW` | Set to `1` with mode `shadow` to temporarily shadow Cloud | unset | API, worker |
| `RECIPIENT_VERIFICATION_DISPATCH_LEASE_SECONDS` | How long an in-flight verification email blocks a replacement after a crash | `120` | API |
| `RECIPIENT_RESUBSCRIBE_IP_PER_DAY` | Public re-subscribe requests per client address | `10` | API |
| `RECIPIENT_FINGERPRINT_SECRET` | HMAC key for destination fingerprints and token hashes | falls back to `PHONE_HASH_SALT`, then `SESSION_SECRET` | API, worker |
| `PUBLIC_BASE_URL` | External origin for invitation links and signature validation at `POST /webhooks/twilio/whatsapp/inbound` | falls back to `API_URL` | API |
| `RECIPIENT_VERIFY_EMAIL_DEST_PER_DAY` | Email invitations per destination | `1` | API |
| `RECIPIENT_VERIFY_EMAIL_DEST_PER_WEEK` | Email invitations per destination | `3` | API |
| `RECIPIENT_VERIFY_WHATSAPP_DEST_PER_DAY` | WhatsApp challenges per destination | `1` | API |
| `RECIPIENT_VERIFY_WHATSAPP_DEST_PER_WEEK` | WhatsApp challenges per destination | `3` | API |
| `RECIPIENT_VERIFY_WORKSPACE_PER_DAY` | Invitations per workspace | `50` | API |
| `RECIPIENT_VERIFY_USER_PER_DAY` | Invitations per user | `20` | API |
| `RECIPIENT_TEST_PER_CONTACT_PER_DAY` | Workspace notification tests per contact | `3` | API |
| `RECIPIENT_TEST_COOLDOWN_SECONDS` | Minimum gap between tests of one contact | `120` | API |
| `RECIPIENT_VERIFY_PUBLIC_PER_WINDOW` | Public confirmation page requests per client address, shared across API replicas | `60` | API |
| `RECIPIENT_VERIFY_PUBLIC_WINDOW_SECONDS` | Window for the public confirmation page limit | `600` | API |
| `RECIPIENT_VERIFY_PAGE_MAX` | In-process shield for public confirmation pages | `60` in production, `10000` in development and test | API |
| `RECIPIENT_VERIFY_PAGE_WINDOW_MS` | Window for the in-process confirmation page shield | `600000` | API |
| `RECIPIENT_VERIFICATION_ADMIN_PROVIDER_TEST` | Set to `1` to allow an enforce-mode operator WhatsApp provider probe to an arbitrary number | unset | API |

## Alerts, limits, and webhooks

For Microsoft Teams, create a Teams Workflows incoming webhook with the trigger authentication set to Anyone and enter its URL in Alert Preferences using the Microsoft Teams type. TokenTimer does not send a bearer token. TokenTimer sends Adaptive Cards for alerts, weekly digests, and test messages. Replace any Office 365 Connector URL with the new Workflow URL, then send a test from Alert Preferences. For Teams and Power Automate setup, see [Microsoft Teams webhook setup](https://tokentimer.ch/docs/self-hosted/alerts/contact-groups#webhook-teams).

| Variable                                  | Description                                                                 | Default value                         | Scope                |
| ----------------------------------------- | --------------------------------------------------------------------------- | ------------------------------------- | -------------------- |
| `ALERT_THRESHOLDS`                        | Default workspace alert thresholds as whole-number days relative to expiry (overridden by workspace preferences). Range **-365 to 730**: positive = days before, `0` = day of expiry, negative = days after (for example `-1`). | `30,14,7,1,0`                         | Alerts               |
| `ALERT_MAX_ATTEMPTS`                      | Max delivery retries per alert                                              | `20`                                  | Alerts               |
| `ALERT_DEGRADED_ATTEMPTS_THRESHOLD`       | Consecutive per-channel failures before a degraded operational warning; positive integer only (invalid, zero, or negative values use the default) | `5` | Delivery worker |
| `ALERT_RETRY_DELAY_MS`                    | Retry delay in ms                                                           | `300000`                              | Alerts               |
| `OP_NOTIFICATION_EMAIL_DAILY_CAP`        | Critical incidents marked emailed per workspace in a rolling 24-hour window; positive integer only (invalid, zero, or negative values use the default) | `10` | Delivery and auto-sync workers |
| `AUTO_SYNC_CRITICAL_THRESHOLD`           | Consecutive failed auto-sync runs before its incident becomes critical; positive integer only (invalid, zero, or negative values use the default) | `3` | Auto-sync worker |
| `ALERT_TEST_UTC_DAY`                      | Test-only scheduler day override                                            | `unset`                               | Alerts testing       |
| `GLOBAL_RATE_LIMIT_WINDOW_MS`             | Global limiter window in ms                                                 | `60000`                               | API rate limiting    |
| `GLOBAL_RATE_LIMIT_MAX`                   | Global limiter max requests per window                                      | `300` (prod) / `1000` (dev,test)      | API rate limiting    |
| `GLOBAL_SLOWDOWN_WINDOW_MS`               | Global slowdown window in ms                                                | `900000`                              | API rate limiting    |
| `GLOBAL_SLOWDOWN_DELAY_AFTER`             | Requests before delay is applied                                            | `50`                                  | API rate limiting    |
| `GLOBAL_SLOWDOWN_DELAY_MS`                | Added delay per request after threshold                                     | `500`                                 | API rate limiting    |
| `CERTOPS_MACHINE_IP_RATE_LIMIT_MAX` | Aggregate machine POST requests per source IP and window | `3000` | API rate limiting |
| `CERTOPS_MACHINE_IP_RATE_LIMIT_WINDOW_MS` | Aggregate machine IP window in milliseconds | `60000` | API rate limiting |
| `CERTOPS_MACHINE_IP_SLOWDOWN_DELAY_AFTER` | Aggregate machine requests before slowdown | `30000` | API rate limiting |
| `CERTOPS_MACHINE_IP_SLOWDOWN_WINDOW_MS` | Aggregate machine slowdown window in milliseconds | `900000` | API rate limiting |
| `CERTOPS_MACHINE_IP_SLOWDOWN_DELAY_MS` | Delay after the machine slowdown threshold | `500` | API rate limiting |
| `CSRF_TOKEN_RATE_LIMIT_WINDOW_MS`         | Per-IP limiter window for `GET /api/csrf-token`. Helm: `config.csrfTokenRateLimitWindowMs`. | `900000`                              | API rate limiting    |
| `CSRF_TOKEN_RATE_LIMIT_MAX`               | Per-IP max `GET /api/csrf-token` requests per window. If clients return 429 `CSRF_TOKEN_RATE_LIMITED`, raise this value. Counters are per API replica. Helm: `config.csrfTokenRateLimitMax`. | `60` (prod) / `1000` (dev,test) | API rate limiting    |
| `LOGIN_RATE_LIMIT_WINDOW_MS`              | Login limiter window in ms                                                  | `900000`                              | Auth rate limiting   |
| `LOGIN_RATE_LIMIT_MAX`                    | Login attempts per window                                                   | `10` (prod) / `500` (dev,test)        | Auth rate limiting   |
| `LOGIN_EMAIL_RATE_LIMIT_MAX`              | Login attempts per email per window                                         | `5` (prod) / `500` (dev,test)         | Auth rate limiting   |
| `PASSWORD_RESET_RATE_LIMIT_WINDOW_MS`     | Password reset limiter window in ms                                         | `900000`                              | Auth rate limiting   |
| `PASSWORD_RESET_RATE_LIMIT_MAX`           | Password reset attempts per window                                          | `5` (prod) / `100` (dev,test)         | Auth rate limiting   |
| `PASSWORD_RESET_EMAIL_RATE_LIMIT_MAX`     | Password reset attempts per email per window                                | `3` (prod) / `200` (dev,test)         | Auth rate limiting   |
| `EMAIL_VERIFICATION_RATE_LIMIT_WINDOW_MS` | Email verification limiter window in ms                                     | `3600000`                             | Auth rate limiting   |
| `EMAIL_VERIFICATION_RATE_LIMIT_MAX`       | Email verification attempts per window                                      | `20` (prod) / `500` (dev,test)        | Auth rate limiting   |
| `AUTH_SLOWDOWN_WINDOW_MS`                 | Auth slowdown window in ms                                                  | `900000`                              | Auth rate limiting   |
| `AUTH_SLOWDOWN_DELAY_AFTER`               | Auth requests before slowdown                                               | `5` (prod) / `1000` (dev,test)        | Auth rate limiting   |
| `AUTH_SLOWDOWN_DELAY_MS`                  | Auth slowdown delay per request in ms                                       | `500`                                 | Auth rate limiting   |
| `AUTH_SLOWDOWN_MAX_DELAY_MS`              | Auth slowdown max delay in ms                                               | `10000`                               | Auth rate limiting   |
| `API_RATE_LIMIT_WINDOW_MS`                | Plan-aware API limiter window in ms                                         | `900000`                              | API rate limiting    |
| `TEST_API_RATE_LIMIT_WINDOW_MS`           | Test/dev API limiter window in ms                                           | `900000`                              | API rate limiting    |
| `TEST_API_RATE_LIMIT_MAX`                 | Test/dev API limiter max requests                                           | `1000` (prod) / `10000` (dev,test)    | API rate limiting    |
| `DELIVERY_WINDOW_DEFAULT_START`           | Default delivery window start (UTC, overridden by workspace preferences)    | `00:00`                               | Alerts               |
| `DELIVERY_WINDOW_DEFAULT_END`             | Default delivery window end (UTC, overridden by workspace preferences)      | `23:59`                               | Alerts               |
| `DELIVERY_WINDOW_DEFAULT_TZ`              | Default delivery timezone (overridden by workspace preferences)             | `UTC`                                 | Alerts               |
| `DELIVERY_WINDOW_DEFERRAL_MS`             | Defer delay when outside window                                             | `unset`                               | Alerts               |
| `MAX_WEBHOOKS`                            | Max webhooks per workspace                                                  | `unset`                               | Alerts/webhooks      |
| `TEST_WEBHOOK_RATE_LIMIT_1M_WINDOW_MS`    | Test webhook short limiter window in ms                                     | `60000`                               | Alerts/webhooks      |
| `TEST_WEBHOOK_RATE_LIMIT_1M_MAX`          | Test webhook max requests in short window                                   | `5`                                   | Alerts/webhooks      |
| `TEST_WEBHOOK_RATE_LIMIT_5M_WINDOW_MS`    | Test webhook long limiter window in ms                                      | `300000`                              | Alerts/webhooks      |
| `TEST_WEBHOOK_RATE_LIMIT_5M_MAX`          | Test webhook max requests in long window                                    | `10`                                  | Alerts/webhooks      |
| `TEST_WEBHOOK_COOLDOWN_MS`                | Per-user test webhook cooldown after each attempt                           | `5000`                                | Alerts/webhooks      |
| `WEBHOOK_ALLOW_ALL_HOSTS`                 | Allow all webhook destinations when `true`                                  | `false`                               | Webhook security     |
| `WEBHOOK_ALLOW_PRIVATE_IPS`               | Allow webhook delivery to private/reserved IPs when `true` (self-hosted)    | `false`                               | Webhook security     |
| `WEBHOOK_ENFORCE_PRIVATE_IP_CHECK`        | Force the private-IP check even when `NODE_ENV=test` (test infrastructure)  | `false`                               | Webhook security     |
| `WEBHOOK_PROVIDER_HOSTS`                  | Legacy alias for `WEBHOOK_EXTRA_PROVIDER_HOSTS`. Both variables are parsed and unioned together (not a fallback -- if both are set, hosts from either are allowed). Neither variable replaces the built-in provider allowlist (Slack, Discord, Teams incl. legacy `office.com`/`office365.com`, PagerDuty, and Power Automate/Logic Apps `*.logic.azure.com` / `*.environment.api.powerplatform.com`), which is always allowed in addition to whatever these add. Prefer `WEBHOOK_EXTRA_PROVIDER_HOSTS` for new entries. | `empty (built-in list still allowed)` | Webhook security     |
| `WEBHOOK_EXTRA_PROVIDER_HOSTS`            | Additional allowed hosts, unioned with the built-in provider allowlist above and with `WEBHOOK_PROVIDER_HOSTS` if both are set (comma-separated) | `empty`                               | Webhook security     |
| `INTEGRATION_ALLOW_PRIVATE_IPS`           | Allow integration scans and ACME directory checks to connect to private or loopback base URLs when `true` (self-hosted). Helm: `config.integrationAllowPrivateIps` | `false`                               | Integration security |
| `VAULT_ADDRESS_ALLOWLIST`                 | Vault integration host allowlist                                            | `empty (no host restriction)`         | Integration security |
| `AZURE_VAULT_ADDRESS_ALLOWLIST`           | Azure Key Vault host allowlist                                              | `empty (no host restriction)`         | Integration security |
| `GITHUB_ADDRESS_ALLOWLIST`                | GitHub host allowlist                                                       | `empty (no host restriction)`         | Integration security |
| `GITLAB_ADDRESS_ALLOWLIST`                | GitLab host allowlist                                                       | `empty (no host restriction)`         | Integration security |
| `INTEGRATION_SCAN_LIMITS`                 | JSON plan-to-limit map (core defaults unlimited)                            | `{"oss":Infinity}`                    | Integration quotas   |
| `DOMAIN_CHECKER_DISCOVERY_LIMITS`         | Domain checker discovery result cap map (`plan:value`)                      | `oss:10000000`                        | Domain checker       |
| `DOMAIN_CHECKER_IMPORT_LIMITS`            | Domain checker import request cap map (`plan:value`)                        | `oss:50000`                           | Domain checker       |
| `DOMAIN_CHECKER_MAX_RESULTS`              | Direct override for discovery results, capped internally at 25,000,000      | `unset`                               | Domain checker       |
| `DOMAIN_CHECKER_IMPORT_MAX_CERTIFICATES`  | Direct override for import certificates per request, capped at 200,000      | `unset`                               | Domain checker       |
| `SUBFINDER_BIN` | Path to the `subfinder` binary. The API image bundles it; an API run directly on a host needs it on `PATH` or here, otherwise lookups fail with `503 DOMAIN_CHECKER_TOOL_MISSING` | `subfinder` (from `PATH`) | Domain checker |
| `DOMAIN_CHECKER_TOOL_TIMEOUT_MS` | Time limit for one discovery tool run | `300000` | Domain checker |
| `DOMAIN_CHECKER_OVERALL_TIMEOUT_MS` | Time limit for a whole lookup; on expiry `504 DOMAIN_CHECKER_TIMEOUT` | `300000` | Domain checker |
| `DOMAIN_CHECKER_LOOKUP_RATE_LIMIT_MAX` | Lookups allowed per user and workspace in each window; over it `429 DOMAIN_CHECKER_RATE_LIMITED` | `1` | Domain checker |
| `DOMAIN_CHECKER_LOOKUP_RATE_LIMIT_WINDOW_MS` | Length of that window | `60000` | Domain checker |
| `DOMAIN_CHECKER_TLS_TIMEOUT_MS` | Time limit for one TLS certificate fetch during a lookup (minimum `1000`) | `5000` | Domain checker |
| `DOMAIN_CHECKER_IMPORT_SOCKET_TIMEOUT_MS` | Socket timeout for a long certificate import request; unset or `0` means no socket timeout | `unset` | Domain checker |
| `DOMAIN_CHECKER_TOOL_TMPDIR` | Writable parent directory for discovery tool scratch space | system temp directory | Domain checker |
| `CONTACT_GROUP_PLURAL_WRITES`             | Allow two-or-more contact groups per asset via `contact_group_ids` / `contactGroupIds`. Unset or empty = **on**. Set `false` only to 400 two-or-more `contact_group_ids` on a 0.16.0 replica. It does **not** make 0.15.0 write join tables. Do not mix 0.15.0 + 0.16.0 API/worker. Migrations 52-54 add the join tables; rolling a 0.15.0 binary onto a post-54 database is unsupported. Dashboard exposes the flag on `GET /api/auth/features` as `contactGroupPluralWrites`. | `unset` (on) | API, dashboard |
| `CONTACT_GROUP_LIMITS`                    | JSON plan-to-limit map (core defaults unlimited)                            | `{"oss":Infinity}`                    | Contact groups       |
| `CONTACT_GROUP_MEMBER_LIMITS`             | JSON plan-to-limit map (core defaults unlimited)                            | `{"oss":Infinity}`                    | Contact groups       |
| `WORKSPACE_PLAN_LIMITS`                   | JSON plan-to-limit map (core defaults unlimited)                            | `{"oss":Infinity}`                    | Workspaces           |
| `MEMBER_PLAN_LIMITS`                      | JSON plan-to-limit map (core defaults unlimited)                            | `{"oss":Infinity}`                    | Workspace members    |

**Operator guidance:** Exact CertOps machine POSTs share a separate IP limit and slowdown across agents behind a NAT, per API replica and in addition to per-credential limits. Size `CERTOPS_MACHINE_IP_RATE_LIMIT_MAX` and `CERTOPS_MACHINE_IP_SLOWDOWN_DELAY_AFTER` for peak polling and job traffic; raising them reduces flood protection. Compose forwards these settings from `.env`; Helm accepts them through `api.env`.

The three operational notification settings accept integers of at least `1`.
`ALERT_DEGRADED_ATTEMPTS_THRESHOLD` is read by the delivery worker,
`AUTO_SYNC_CRITICAL_THRESHOLD` by the auto-sync worker, and
`OP_NOTIFICATION_EMAIL_DAILY_CAP` by both workers.

## Vault AppRole authentication

Inventory import can authenticate to Vault with a static token **or**
AppRole (role ID and secret ID). The two modes are exclusive. A Vault
Enterprise namespace is optional and applies to both modes
(`X-Vault-Namespace` on every Vault HTTP call, including login). The
Vault address must use `http` or `https`. For a private Vault CA, set
`NODE_EXTRA_CA_CERTS` on the API (Node reads it at process start; see also
the Proxy section below). Core scheduled auto-sync stays GitHub/GitLab;
Vault AppRole auto-sync is offered where the edition already schedules
Vault scans.

### Minimum policy

Grant the scan token the permissions for the engines you scan.

```hcl
path "sys/mounts" {
  capabilities = ["read"]
}

path "secret/metadata/*" {
  capabilities = ["list"]
}

path "secret/data/*" {
  capabilities = ["read"]
}

path "pki/certs" {
  capabilities = ["list"]
}
```

Adjust the mount names to match your deployment. The scanner reads
`sys/mounts` to discover engines. The `secret/metadata/*` rule allows
listing the KV v2 mount root and its subfolders. For PKI, TokenTimer lists
stored serials on `pki/certs` and fetches public certificates by serial
from `pki/cert/:serial`, which Vault and OpenBao expose without authentication.

TokenTimer processes KV v2 secret data and public certificates in memory
to discover expiry and type. It retains only the resulting metadata.

### Custom auth mount

If AppRole is enabled at a path other than `approle`, set `authMount` to
that path (no leading or trailing slashes). TokenTimer POSTs
`/v1/auth/<authMount>/login`. Dot segments (`.` / `..`) are rejected.

### Client-token TTL and re-authentication

TokenTimer reads TTL from `auth.lease_duration` on the login response
(not the top-level `lease_duration`, which is typically 0). When that
TTL is positive, it logs in again after 80% of the lease, measured from
when the login response is received. `auth.lease_duration` of exactly 0
keeps the client token for that scan only. A downstream Vault `403` is
not retried as expiry; it stays a permission or revocation failure. A
scan that cannot list mounts after a successful login is HTTP 403 with
`code: VAULT_PERMISSION_DENIED`, not 502. A scan that can list a mount but
cannot read some objects reports `hasErrors` / `permissionDenied` on that
mount. The import UI shows a warning, not a green success badge.

Load engines and Scan are separate API calls, so a manual import
performs two AppRole logins.

### Revocation

TokenTimer does not revoke Vault tokens or secret IDs. Revoking the
AppRole role or a secret ID stops future logins. An already-issued
client token remains valid until its own TTL ends or an operator
revokes it in Vault. Prefer short role and token TTLs.

### Secret ID lifetime

AppRole secret IDs can have a TTL and a finite `secret_id_num_uses`.
Each login consumes a use when that limit is set. TokenTimer does not
issue or rotate secret IDs. Recurring TokenTimer authentication
requires either a reusable SecretID (`secret_id_num_uses=0`) or an
external SecretID rotation mechanism; finite-use SecretIDs are
preferable when such rotation is available. `secret_id_num_uses=0` is
the practical configuration when TokenTimer stores a reusable SecretID
and no external rotation exists, not HashiCorp's recommended security
posture.

Kubernetes auth is out of scope unless operators confirm AppRole is
insufficient.

## Single sign-on

To manage provider secrets in the dashboard, give every API replica the same `SSO_SECRETS_KEYRING_FILE` or `SSO_SECRETS_KEYRING`. The JSON shape is `{"primary":"k1","keys":{"k1":"<base64 key>"}}`. Generate 32 random bytes per key. Store the keyring separately from the database and restrict access to the API identity.

- **Compose.** For dashboard setup, set `SSO_SECRETS_KEYRING` in the deployment's `.env` and recreate the API. For file bootstrap, copy the [OIDC example](../deploy/compose/sso-providers.example.json) or the [SAML example](../deploy/compose/sso-providers.saml.example.json) to `sso-providers.json` beside the Compose file. Use `secrets/sso-keyring.json` in place of the inline keyring, and put the selected example's referenced variables in `secrets/sso.env` before starting with the [SSO override](../deploy/compose/docker-compose.sso.yml). Leave `claim_mapping` or `security` out of the manifest to keep the saved setting. Use an explicit object to replace it. An empty mapping clears the mappings and an empty security object restores provider security defaults.
- **Helm.** See [SSO keyring setup](../deploy/helm/README.md#sso-keyring). For bootstrap, use the [example values](../deploy/helm/examples/values-sso.yaml) to mount the provider manifest and supply the referenced IdP credentials.
- **Bootstrap.** Supply the referenced environment variables for every listed provider, including disabled entries. Set `enabled: true` on at most one manifest entry. Core rejects a manifest with multiple enabled providers at startup. To recover an adopted database with multiple enabled providers through GitOps, name one of the currently enabled providers as the only enabled entry and make sure a local administrator can sign in.
- **Network.** The API blocks private IdP addresses by default. Set `SSO_ALLOWED_IDP_CIDRS` to the intended IPv4 CIDRs in the Compose `.env` or Helm `api.env`. If the shared outbound policy is enabled, also add each IdP host to `OUTBOUND_ALLOWLIST`. Discovery and metadata requests then connect directly to the validated endpoint. Recreate the API containers or roll out the pods after changing the settings.
- **Logout and secrets.** Set `SSO_POST_LOGOUT_REDIRECT=true` in the Compose `.env` or Helm `api.env` only after the IdP is registered to return users to `${APP_URL}/login`. File-based bootstrap refuses the provider when `SSO_SECRETS_KEYRING` or `SSO_SECRETS_KEYRING_FILE` cannot store a manifest secret. Dashboard edits keep the provider and warn instead.
- **Linking and strict sync.** `SSO_ALLOW_AUTO_LINK_LOCAL_ACCOUNTS` and `SSO_STRICT_MEMBERSHIP_SYNC` default off. Forward them from the Compose `.env` or Helm `api.env` the same way as the other SSO settings. Leave them empty or unset so System Settings stays editable. Setting either value forces that policy on every API replica. See [authentication](AUTHENTICATION.md#single-sign-on).
- **First administrator.** Keep the local bootstrap enabled for recovery. To skip it on a fresh SSO-only installation, bootstrap one working provider with `config.bootstrap_admin_groups` set to groups emitted for the intended administrator. Sign in and verify access to System Settings before inviting users.
- **Rotation and rollback.** Distribute the new key to all replicas while retaining the old key. Switch the primary, restart the API and run `node apps/api/scripts/rotate-sso-secrets.js` inside the API container. Keep old keys with backups that need them. Before adopting an existing database, back up PostgreSQL, the manifest, external secret references and matching keyring together. To roll back, stop writers and restore that set with the previous images.

See [authentication and provider setup](AUTHENTICATION.md#single-sign-on).

## Integration base URLs

Use `OUTBOUND_ALLOWLIST` (Helm `config.outboundAllowlist`) to restrict app-initiated integration, webhook, email, WhatsApp, endpoint and metrics connections. List exact hosts, wildcard domains or literal IP ranges. Set `OFFLINE_MODE=true` (Helm `config.offlineMode`) to deny these connections when the list is empty. Domain discovery is disabled with a policy because Subfinder selects its own external sources. Existing webhook and integration private-address restrictions still apply. Include any forward-proxy host used by those requests. Use the exact destination hostname in `NO_PROXY` when your proxy is outside the allowlist. Existing monitors show when policy blocks checks. After allowing a host, use a manual check to verify recovery. Production webhook tests and delivery require HTTPS. Deployment-internal database and worker-to-API connections run independently of this policy.

By default the API rejects private, loopback, link-local or other reserved addresses for Vault, GitLab, GitHub and Azure Key Vault inventory scans and ACME directory checks. This includes hostnames that resolve to these addresses. Look for `INTEGRATION_PRIVATE_ADDRESS_BLOCKED` (HTTP 400 for inventory scans or 403 for directory checks). To permit a private service you operate, set `INTEGRATION_ALLOW_PRIVATE_IPS=true` (Helm `config.integrationAllowPrivateIps`) on the API. The general `OUTBOUND_ALLOWLIST` and any integration-specific `*_ADDRESS_ALLOWLIST` still apply. Webhooks use their own `WEBHOOK_ALLOW_PRIVATE_IPS` setting.

## Proxy

Corporate proxy support for outbound HTTP(S) calls: the API's `fetch`/undici
calls (OAuth/SAML callbacks, and the webhook Test button when
`NODE_USE_ENV_PROXY=1`) and worker webhook delivery (which honors
`HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` on any Node version, the same way
`axios` did before the shared webhook client).

Webhook delivery does not hand the destination hostname to the proxy to
resolve. The process looks the name up locally, applies the private-IP
check, then asks the proxy to connect to that IP. TLS SNI and the HTTP
`Host` header still carry the original hostname, and certificate
verification stays on (`rejectUnauthorized` is not disabled). Extra CAs
come from Node's normal `NODE_EXTRA_CA_CERTS` handling at process start.
If private-IP enforcement is on and DNS fails, the webhook is blocked. Set
`WEBHOOK_ALLOW_PRIVATE_IPS=true` only when you trust the proxy (or the
destination network) to filter private targets, including names this
process cannot resolve. The proxy still sees the destination IP and can
apply its own ACLs; it is not asked to re-resolve the hostname.

The table below is the variable **inside the container**, which is what Node
actually reads. Docker Compose sources each one from a dedicated,
`TOKENTIMER_`-prefixed `.env` input (`TOKENTIMER_USE_ENV_PROXY`,
`TOKENTIMER_HTTP_PROXY`, `TOKENTIMER_HTTPS_PROXY`, `TOKENTIMER_NO_PROXY`)
rather than the bare name, so a corporate shell's own ambient `HTTP_PROXY` (or
`NODE_USE_ENV_PROXY`) can never silently apply to your containers. Set
`TOKENTIMER_USE_ENV_PROXY=1` whenever you set the proxy URLs in `.env`, or the
API's `fetch` stays unproxied (the Test button keeps failing) while worker
webhook delivery still proxies -- exactly the half-on state this release
fixes.

| Variable              | Description                                                                     | Default value | Scope       |
| --------------------- | -------------------------------------------------------------------------------- | -------------- | ----------- |
| `NODE_USE_ENV_PROXY`   | Set to `1` to make Node's global `fetch`/undici (and the webhook Test button) honor `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`. On an unsupported Node version the API and worker log a non-fatal startup warning and `fetch`/undici simply ignore the proxy vars (worker webhook delivery keeps working regardless of Node version). Compose sets `NODE_OPTIONS=--disable-warning=UNDICI-EHPA` alongside this variable to silence Node's own `EnvHttpProxyAgent is experimental` warning. Compose input: `TOKENTIMER_USE_ENV_PROXY`. | `unset (disabled)` | API, worker |
| `HTTP_PROXY`           | Proxy URL for plain HTTP destinations, e.g. `http://user:pass@proxy:3128`. Compose input: `TOKENTIMER_HTTP_PROXY`. | `unset`        | API, worker |
| `HTTPS_PROXY`          | Proxy URL for HTTPS destinations. Compose input: `TOKENTIMER_HTTPS_PROXY`.        | `unset`        | API, worker |
| `NO_PROXY`             | Comma-separated hosts/domains that bypass the proxy. Supports `*` (all hosts), suffix forms (`example.com`, `.example.com`, `*.example.com`), and `host:port` (bypass only on that port). Only affects HTTP(S) traffic through `HTTP_PROXY`/`HTTPS_PROXY`, not raw SMTP. Compose input: `TOKENTIMER_NO_PROXY` (default `localhost,127.0.0.1,::1,api,postgres` -- overriding it must preserve the `api`/`postgres` service names). | `unset`        | API, worker |

**Helm.** The chart does not accept plain-text proxy URLs as values (they
commonly embed credentials). Set `config.useEnvProxy: true` plus
`config.proxyExistingSecret` (name of a pre-existing Secret containing
`HTTP_PROXY`/`HTTPS_PROXY` keys, mounted via `envFrom`; **required** -- the
chart fails the render if `useEnvProxy=true` without it) and, optionally,
`config.noProxy` for extra `NO_PROXY` entries -- the chart always appends
`localhost`, `127.0.0.1`, `::1`, the in-cluster API service hostname, and
`.svc`/`.cluster.local`, so intra-cluster calls never route through the
proxy. When `networkPolicy.enabled` and `config.useEnvProxy` are both `true`,
`networkPolicy.egress.proxyCidrs`/`proxyPorts` are **required** (the chart
fails the render naming whichever is missing, rather than silently rendering
a NetworkPolicy that blocks the proxy it was just told to use). See
[`deploy/helm/README.md`](../deploy/helm/README.md) for details and examples.

## Azure inventory authentication

Azure Key Vault and Microsoft Entra (Azure AD) inventory scans accept either
a pasted access token or an Entra app (`authMethod: client_credentials`,
with tenant ID, client ID, and client secret). TokenTimer mints a token from
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`.

Commercial Azure only (`login.microsoftonline.com`, `vault.azure.net`,
`graph.microsoft.com`). National clouds are not supported.
`AZURE_VAULT_ADDRESS_ALLOWLIST` cannot make China or US Government Azure
work, because token minting is hardcoded to those commercial endpoints.

| Surface | Audience / scope | Least privilege |
| ------- | ---------------- | --------------- |
| Azure Key Vault inventory | `https://vault.azure.net/.default` | Key Vault Reader on the vault. Inventory lists secret, certificate, and key metadata; it does not fetch secret **values**. Public certificate material (`cer`) may be read to enrich subject/issuer. |
| Entra (Azure AD) inventory | `https://graph.microsoft.com/.default` | Application.Read.All as an application permission (metadata only: names, `endDateTime`, key ids; no secret values). Directory.Read.All also works and is broader than this inventory needs. |

Granting Microsoft Graph **application** permissions requires admin consent
from a **Global Administrator** or **Privileged Role Administrator**
(Application Administrator / Cloud Application Administrator cannot consent
to Graph application permissions).

This is not CertOps Azure DNS. CertOps DNS-01 still uses its own Entra app
with DNS Zone Contributor on the DNS zone as documented in
[`docs/certops/agent.md`](certops/agent.md). Do not reuse that app for
inventory unless you intentionally want both roles on one identity.
Client-credential Entra scans attribute results to the tenant GUID from
OpenID discovery (`/{tenant}/v2.0/.well-known/openid-configuration`); a
tenant domain is canonicalized to that GUID before minting. Key Vault
client-credential mint uses the tenant GUID or domain as supplied.

### Multiple auto-sync configurations

Configuration names are editable and unique without regard to case within a
workspace and provider. Each configuration has its own schedule, credentials,
scan settings, run history, and token associations. A token discovered by
several configurations with the same canonical source identity remains one inventory row. Only tokens originally
created by a fenced auto-sync run are eligible for automatic deletion after
all associations disappear; manual imports make an existing token unmanaged.
Deleting a configuration detaches its tokens and retains them in inventory.
Legacy tokens start unmanaged and are associated only when rediscovered.

The multi-configuration capability is off after migration. A system
administrator activates it from **System settings** (Auto-sync configurations)
after draining old auto-sync workers and verifying the fencing-aware worker
image, or with `POST /api/v1/admin/auto-sync/activation` and JSON
`{"workers_drained":true,"worker_image_verified":true}`.
That settings card is shown only until activation.
The corresponding GET route reports activation state. From activation onward,
worker imports without a current fenced run ID are rejected. Run-now clicks
during a run are persisted as one follow-up manual run. A scan setting or
enabled-state edit supersedes the current run and queues a replacement.
An incomplete scan never removes associations. See [Auto-sync lifecycle and rollout](AUTO_SYNC.md) for the exact identity, fencing, cleanup, history, and verification contracts.

Once multiple configurations exist, older API and worker images cannot be
rolled back into that installation. Restore from a pre-activation backup or
roll forward to a fencing-aware image instead.

Pasted-token scans still work. Existing auto-sync configs keep their stored
token until you use **Replace credentials**. Core scheduled auto-sync stays
GitHub and GitLab; Azure Key Vault and Entra auto-sync remain an Enterprise
capability.

`AZURE_VAULT_ADDRESS_ALLOWLIST` still applies to Key Vault URLs for both
auth methods (`token` and `client_credentials`). It does not change the
commercial mint endpoints above.

## CertOps (certificate operations)

### Upgrading to fingerprint inventory

The fingerprint inventory requires additive Core migrations 62–66 and matching
API, worker and ingestion code. Back up the database and deployment secrets,
drain existing automation and prevent lifecycle writes during the upgrade.
Apply migrations, deploy all matching components, then enable the new actions
and resume automation. Do not leave older writers running against the new
management-period model.

Backfill preserves source records, observations, jobs and audit history. Review
ambiguous historical retirement evidence before assigning lifecycle to a
fingerprint. Verify grouping, rotation, endpoint removal/re-add, quota and
decommission eligibility after deployment. Legacy record retirement clients
must supply the expected certificate identity; incompatible requests fail
without mutation. Reverting images does not undo migrations; recovery needs a
matching backup or an explicitly supported migration path.

Retiring a certificate closes its current source management periods and disables
their automation while retaining source and observation history. Seeing a fresh
replacement fingerprint does not resume management. After verifying that fresh
certificate, select **Re-add management** and choose its renewal configuration
explicitly. The retired fingerprint remains terminal and cannot be re-added.
Bound terminal AD CS key cleanup can still finish; retirement does not classify
read-only or dry-run work as an uncertain installation.

Cloud applies the corresponding schema as migrations 80–84. Enterprise must
ship the Core runtime containing these changes alongside its overlays. Promote
the final Core pin, contract digests, matching image/chart versions and release
notes together after green release CI; an unreleased local composition is not
a published compatibility guarantee.

| Variable           | Description                                                                                                                                                                                                                                                                                                                                 | Default value | Scope  |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- | ------ |
| `CERTOPS_ENABLED`  | Enable the certificate operations layer. When enabled, TokenTimer maintains a managed-certificate inventory linked to cert-category tokens, accepts public certificate (PEM) import, and bridges observations from HTTPS endpoint/domain monitors into the inventory (when the monitor has a linked token). When disabled, CertOps API endpoints return 404. Precedence: this env var > System Settings DB > code default. | `false` (app default when unset) | CertOps |
| `CERTOPS_SIGNING_ENCRYPTION_KEY` | AES-256-GCM wrap key for the control-plane's Ed25519 job-signing private key at rest (64 hex chars = 32 bytes). Required the first time any agent registers, when the signing key is first generated; encrypt/decrypt fail closed when unset or malformed, so registration and job dispatch cannot proceed without it. `pnpm certops:rotate-signing-key` rotates the operational signing key, not this wrapping key. Replacing this value requires a separate encrypted-record migration; changing it alone makes existing signing private keys unreadable. | unset (required before registering any agent) | API |
| `CERTOPS_REGISTRATION_ENCRYPTION_KEY` | AES-256-GCM wrap key for CertOps agent registration-replay credentials at rest (64 hex chars = 32 bytes). Required for agent registration; encrypt/decrypt fail closed when unset or malformed. Never store replay credentials as plaintext. | unset (required when registering agents) | API |
| `CERTOPS_AGENT_ROTATION_ALL_API_FENCED` | Experimental; do not enable in production. An unexpired preparation pauses new job claims; once committed, claims remain paused until a separately gated acknowledgement. Expired preparations allow claims again until the same candidate is explicitly retried and checks pass. Enabling requires every API instance to enforce credential and job-claim fencing and a client that durably prepares its new credential. It cannot prove workspace-wide quiescence or stop effects already in flight, and does not isolate an older privileged process on the same host. | `false` | API |
| `CERTOPS_AGENT_ROTATION_ACK_ENABLED` | Experimental; keep disabled in production until a qualified client verifies durable storage and coordinates concurrent local processes before acknowledging. The server cannot verify client disk durability. Unknown workspace effects block the first ACK, and no supported in-product closure path currently exists. This gate also requires `CERTOPS_AGENT_ROTATION_ALL_API_FENCED=true`. | `false` | API |
| `CERTOPS_REGISTRATION_REPLAY_TTL_MS` | Short TTL for registrationId → credential replay rows after a successful register (lost-response recovery). Expired rows are swept by the CertOps maintenance worker. | `900000` (15 minutes) | API |
| `CERTOPS_AGENT_OFFLINE_AFTER_MS` | How long an agent may go without a heartbeat (`last_seen_at`, or `created_at` if it never heartbeated) before it is treated as not-live. Read independently by two places that must be kept in sync if overridden: the API's `livenessState` fleet field (real-time, computed on every list/read call) and the CertOps maintenance worker's stale-agent sweep (periodic, persists `status='offline'`; requires the `certops` worker/CronJob target to actually be scheduled — see `docs/certops/agent.md`). | `600000` (10 minutes) | API + Worker |
| `CERTOPS_CAPABILITY_FRESHNESS_MS` | How recently `certops_agents.capabilities_updated_at` must have been stamped (by a `register` or `heartbeat` that included `declaredCapabilities`) for a capability-gated job format to dispatch, e.g. the v2 signed-payload-b64 envelope (`signed-payload-b64-v1`) or `evidence-claim-binding-v1`-gated jobs. Merely having declared a capability at some point in the past is not enough once its declaration is older than this window; an agent that stops heartbeating for longer than the window is dispatched the legacy/ungated format on its next claim, and reverts automatically once its next heartbeat lands. Deliberately reuses `CERTOPS_AGENT_OFFLINE_AFTER_MS`'s value rather than an independently chosen number (see ADR-0012 decision on capability epochs and ADR-0003's addendum), on the reasoning that an agent whose capability assertion is already stale enough to be liveness-stale has no business being offered a capability-gated job either. | `600000` (10 minutes) | API |
| `CERTOPS_TRANSFERABLE_KEY_BINDINGS` | JSON array of `{ workspaceId, agentId, hostname }` entries, at most 256, allowed to create [transferable Windows ACME keys](certops/agent/dns-and-acme.md#transferable-windows-keys). The agent must also list the hostname. Use the same value on both services. Helm: `config.certopsTransferableKeyBindings`. | unset (denied) | API, CertOps worker |
| `CERTOPS_AGENT_MIN_PROTOCOL_VERSION` / `CERTOPS_AGENT_MAX_PROTOCOL_VERSION` | Supported agent protocol version window used to compute fleet `compatibilityState`. | `1.0.0` / `1.999.999` | API |
| `CERTOPS_AGENT_MIN_AGENT_VERSION` / `CERTOPS_AGENT_MAX_AGENT_VERSION` | Supported agent build version window used to compute fleet `compatibilityState` (`blocked` outside this window). `MAX` is intentionally an unbounded reject-ceiling so the control plane never blocks an agent purely for being newer than this server knows about; it is not the reference used for the `outdated` label below. | `0.1.0` / `99.999.999` | API |
| `CERTOPS_AGENT_LATEST_KNOWN_VERSION` | Reference agent build version used only to compute the `outdated` fleet label (more than one minor behind this value, but still inside the min/max window above). Defaults to the version of the agent package this server actually ships (`packages/agent/package.json`), so it tracks every release automatically; override only if the API is intentionally serving a different agent build than the one bundled with it. | shipped agent package version | API |
| `CERTOPS_AGENT_CLOCK_DRIFT_WARN_MS` / `CERTOPS_AGENT_CLOCK_DRIFT_ALERT_MS` | Absolute clock-offset thresholds used to compute fleet `clockDriftState` (`warn`/`alert`). | `5000` / `30000` | API |
| `CERTOPS_RENEWAL_THRESHOLD_DAYS` | Fleet-wide renewal lead time in days. A renewal profile's lead time takes priority. With neither set, certificates valid for under 10 days renew no earlier than halfway through their lifetime; certificates valid for 10 to under 90 days use about one-third of their lifetime before expiry, with a 7-day minimum. The sweep cadence and job execution time must fit the remaining lifetime. Certificate details show suggested alert thresholds for lifetimes of at least two days. Disabled and archived profiles are excluded from automatic renewal. | Adaptive for known short lifetimes, otherwise `30` days | API + Worker |
| `CERTOPS_RENEWAL_PER_CA_CAP` | Maximum in-flight renewals per CA endpoint per workspace, so one CA cannot be flooded. Enforced on **every** renew creation path (scheduler sweep, manual job, bulk renew): the sweep skips over-cap certificates and retries them next tick, while manual and bulk creation fail with `409 CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED`. Certificates waiting on this cap show a distinct **At CA capacity** badge and a separate, non-alarming notice in Upcoming renewals, instead of looking like a healthy auto-renewing certificate. The wait clears automatically once earlier renewals for that CA finish. | `5` | API + Worker |
| `CERTOPS_JOB_LEASE_SECONDS` | How long an agent's claim on a job stays valid before it must be renewed. Raise this if legitimate renewals routinely take longer. | `900` | API |
| `CERTOPS_LEASE_HARD_GRACE_MS` | Extra time a still-heartbeating agent gets before its expired-lease job is judged. | `3600000` (1 hour) | API + Worker |
| `CERTOPS_AGENT_LOG_RETENTION_DAYS` | Days to keep agent execution-console lines (the job's **Agent output** panel). `0` turns storage off: claims stop offering a log stream, agents send nothing, the panel reports storage as disabled, and the next retention sweep deletes every line already stored. Per-claim stream status rows are kept 30 days longer than lines. Valid integers are `0`–`3650` (10 years), bounded so purge interval math stays inside PostgreSQL `int`. Helm `config.certopsAgentLogRetentionDays` rejects out-of-range values at template time; invalid Compose or env values fall back to `30` with an API boot warning. Set the same value on the API and the `certops` worker; Compose forwards it to both. Empty Helm value omits the env so the code default applies. | `30` | API + Worker |
| `CERTOPS_AGENT_LOG_DAILY_BYTES` | Per-workspace daily byte quota for stored console lines, shared by every job and agent in the workspace. Lines over the quota are acknowledged and counted as dropped, never retried; the panel shows how many. `0` means no quota. Valid integers are `0`–`9007199254740991` (JavaScript safe integer); Helm `config.certopsAgentLogDailyBytes` rejects out-of-range values at template time. Invalid Compose or env values fail closed at API boot (`CERTOPS_AGENT_LOG_DAILY_BYTES_INVALID`) so a mistyped quota cannot silently become unlimited. | `0` | API |
| `TT_AGENT_LOG_STREAM` | Set to `off` on an agent to stop it streaming console lines even when the server offers a stream. Job execution and results are unaffected either way. | unset (stream when offered) | Agent |
| `CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID` | Agent-side flag governing only the compatibility decoder's tolerance for a signed job whose `agentId` is **missing** entirely (ADR-0012 decision 3). It has zero effect on a job whose `agentId` is present but does not match this agent's own id: a mismatch always fails closed, regardless of this flag's value, and is logged/counted as a distinct mismatch-observability event an operator can alert on (never conflated with the generic "signature verification failed" log line). It also has zero effect on the control-plane producer schema, which requires `agentId` unconditionally. By default (`true`), a signed job missing `agentId` fails closed with a distinct incompatibility error rather than a generic verification failure. Set to `false` (env var or config.json) as a **temporary rollback** only while this agent still talks to a control plane that has not finished emitting `agentId` on every signed dispatch; while overridden, the decoder tolerates absence and proceeds. The `agent-id-binding-v1` capability is advertised only from this flag's effective runtime value, never from its compiled-in default: overriding to `false` withdraws the capability on the agent's next heartbeat, and removing the override (or setting it back to `true`) restores it on the next heartbeat after that, with no agent restart required either way. **Sunset:** this flag and the absence-tolerant decoder branch it gates are a temporary rollout bridge, not a permanent option, and are expected to be removed entirely in a later release once no fleet still needs the override back to `false`. | `true` | Agent |

### Job approval {#certops-job-approval}

Workspace admins can require approval for new certificate jobs, regardless
of the per-job checkbox. This is a workspace setting, not an env var.
Fail-closed: the server reads `workspaces.certops_require_approval_always`
at job creation, so omitting `requiresApproval` or passing `false` cannot
bypass it.

| Setting | Description | Default | Scope |
| ------- | ----------- | ------- | ----- |
| `certOpsRequireApprovalAlways` | When on, new certificate jobs start `pending_approval`, including jobs from the dashboard, machine API tokens, bulk or scheduled renewals, and trust-anchor distribute/revoke. Diagnostic smoke checks are exempt. | `false` | Workspace |

Toggle it from **Certificate Management → Settings** under **Job approval** (badges
**On** / **Off**; switch label **Require workspace job approval**), or via
`GET`/`PUT /api/v1/workspaces/:id/certops/settings` (admin-only for the
`PUT`). It shares that endpoint with the pause/resume kill switch: a
request that sets both together applies them as one transaction, so a
failure partway through leaves neither changed. Enabling or disabling it is
audited (`CERTOPS_WORKSPACE_APPROVAL_POLICY_ENABLED` /
`CERTOPS_WORKSPACE_APPROVAL_POLICY_DISABLED`).

Leave **Job approval off** for unattended scheduled renewals and ordinary
latest-version rollouts. A request can still opt in with
`requiresApproval: true`. With the setting on, scheduled jobs wait for a
different authorized user. Turning it off affects new jobs only.

Exact-version Vault/OpenBao cleanup, read-only reconciliation of an uncertain
deployment, retained-version rollouts, disruptive or approval-required
deployments, and enabling preauthorized automatic distribution require separate
approval even when **Job approval** is off. Diagnostic transport smoke checks
run in dry-run mode without job approval. See the
[distribution lifecycle guide](certops/distribution-lifecycle.md) for details.

**Operator guidance for upgrades from 0.18.0:** if an ordinary latest-version
Vault rollout is already waiting for approval and you want to proceed alone,
cancel that pending job, leave workspace Job approval off, and submit a new
rollout with a new `Idempotency-Key`. Reusing the old key returns the original
gated request.

Vault publication and rollout are separate operations. A scheduled renewal can
publish a new version, but publication alone does not request a rollout to
consumers. Request that rollout explicitly; approval-off execution does not
add an automatic distribution schedule.

This setting governs TokenTimer jobs. Approving an issuer or trust anchor, or
a CA's own enrollment-approval policy, are separate controls. Turning Job
approval off does not approve a CA, change an AD CS template, or release a
request awaiting the CA's decision.

### CertOps maintenance sweeps (worker)

The `certops` worker target runs twelve independent sweeps. Each has an enable
flag (default enabled) and a per-sweep timeout (default `120000` ms,
`DEFAULT_SWEEP_TIMEOUT_MS`). Disabling a sweep is an operational escape hatch,
not a normal configuration.

How it is scheduled depends on the deployment:

| Deployment | Unit | Schedule set by |
|---|---|---|
| Compose | service `worker-certops` (cron runner) | `WORKER_CERTOPS_CRON`, default `*/1 * * * *` |
| Kubernetes | `cronjob-certops` (one-shot `node apps/worker/src/certops-worker.js`) | `worker.cronjobs.certops.schedule` in Helm values, default `*/1 * * * *` |

`WORKER_CERTOPS_CRON` has no effect in Kubernetes: the CronJob invokes the
one-shot entrypoint directly, not the cron-scheduling runner, so the Kubernetes
schedule is the CronJob's own `schedule` field. Set
`worker.cronjobs.certops.enabled=false` to turn the sweeps off there.

| Sweep | Enable | Timeout | What it does |
| ----- | ------ | ------- | ------------ |
| Lease reaper | `CERTOPS_SWEEP_LEASE_REAPER_ENABLED` | `CERTOPS_SWEEP_LEASE_REAPER_TIMEOUT_MS` | Requeues or flags jobs whose lease expired |
| Stale agents | `CERTOPS_SWEEP_STALE_AGENTS_ENABLED` | `CERTOPS_SWEEP_STALE_AGENTS_TIMEOUT_MS` | Persists `status='offline'` for agents past `CERTOPS_AGENT_OFFLINE_AFTER_MS` |
| Nonce cache | `CERTOPS_SWEEP_NONCE_ENABLED` | `CERTOPS_SWEEP_NONCE_TIMEOUT_MS` | Expires consumed job nonces |
| Registration replay | `CERTOPS_SWEEP_REGISTRATION_REPLAY_ENABLED` | `CERTOPS_SWEEP_REGISTRATION_REPLAY_TIMEOUT_MS` | Expires registration-replay credential rows |
| Renewal scheduler | `CERTOPS_SWEEP_RENEWAL_SCHEDULER_ENABLED` | `CERTOPS_SWEEP_RENEWAL_SCHEDULER_TIMEOUT_MS` | Creates renewal jobs for certificates near expiry |
| Outbox drain | `CERTOPS_SWEEP_OUTBOX_DRAIN_ENABLED` | `CERTOPS_SWEEP_OUTBOX_DRAIN_TIMEOUT_MS` | Delivers recorded CertOps side effects from `certops_outbox`: resolves alert contacts and queues `cert_renewal_failed`, with backoff under an owner-scoped lease |
| Diagnostic agent inactivity | `CERTOPS_SWEEP_DIAGNOSTIC_AGENT_INACTIVITY_ENABLED` | `CERTOPS_SWEEP_DIAGNOSTIC_AGENT_INACTIVITY_TIMEOUT_MS` | Retires a `diagnostic`-mode agent past its 24-hour inactivity TTL (ADR-0012 decision 7) |
| Agent recovery alerts | `CERTOPS_SWEEP_AGENT_RECOVERY_ALERTS_ENABLED` | `CERTOPS_SWEEP_AGENT_RECOVERY_ALERTS_TIMEOUT_MS` | Detects an agent's down->recovered transition and queues the corresponding alert |
| Trust-anchor reconciliation | `CERTOPS_SWEEP_TRUST_ANCHOR_RECONCILIATION_ENABLED` | `CERTOPS_SWEEP_TRUST_ANCHOR_RECONCILIATION_TIMEOUT_MS` | Reschedules or marks stale a `certops_trust_anchor_installations` row still pending past its `next_reconcile_at` (ADR-0012 decision 20b/20f/20h) |
| Agent log close/abandon | `CERTOPS_SWEEP_AGENT_LOG_ABANDON_ENABLED` | `CERTOPS_SWEEP_AGENT_LOG_ABANDON_TIMEOUT_MS` | Closes console streams whose claim ended without a final batch (cancel, requeue, reaped lease), then marks them abandoned once their 5-minute grace window passes, so the panel stops polling |
| Agent log retention | `CERTOPS_SWEEP_AGENT_LOG_PURGE_ENABLED` | `CERTOPS_SWEEP_AGENT_LOG_PURGE_TIMEOUT_MS` | Deletes console lines older than `CERTOPS_AGENT_LOG_RETENTION_DAYS`, closed stream rows 30 days after that, and old daily quota rows |
| Assistant requests | `CERTOPS_SWEEP_OPERATOR_REQUESTS_ENABLED` | `CERTOPS_SWEEP_OPERATOR_REQUESTS_TIMEOUT_MS` | Ends renewal requests from an assistant connection that can no longer be approved: the approval window closed, the connection expired or was revoked, or the requester lost the required role. Finds nothing until assistant requests exist |

**The outbox drain is not optional if you rely on renewal-failure alerts.** A
terminal renewal failure records its *intent* to alert in `certops_outbox` inside
the same transaction that decided the failure, and this sweep is what turns that
intent into a queued alert. With the sweep disabled or the worker not deployed,
intents accumulate as `pending` rather than being lost, so nothing is
unrecoverable, but **no renewal-failure notification is delivered** in the
meantime. See `docs/adr/0009-certops-durable-side-effects-and-alert-policy.md`.

`CERTOPS_ENABLED` must be set for the worker too, not just the API. If the
worker's value is out of sync, the renewal scheduler treats every workspace
as ineligible and counts each certificate as "skipped, paused" without
logging an error, so **nothing renews automatically** while the API and
dashboard look healthy. See `docs/certops/agent.md` for the liveness/sweep
interaction.

**Deployment defaults differ from the app-level default above.** The Helm chart (`config.certopsEnabled`, see `deploy/helm/values.yaml`) and the Docker Compose files (`CERTOPS_ENABLED:-true` in `deploy/compose/docker-compose.yml` / `docker-compose.dev.yml`) both set `CERTOPS_ENABLED=true` unless explicitly overridden, so CertOps is **enabled by default** for Helm and Compose deployments. Set `config.certopsEnabled: false` (Helm) or `CERTOPS_ENABLED=false` (Compose `.env`) to opt out.

TokenTimer stores only public certificate material (fingerprints, serials, issuers, subjects, SANs, validity, chains) and external key references. Requests containing private key material are rejected with HTTP 422. Agent registration-replay credentials are stored only as an encrypted envelope (see `docs/certops/agent.md`).

<a name="mcp-operator-interface"></a>

### Assistant (MCP) operator interface

Connect an assistant from **Preferences → MCP assistants**. Remote HTTP with browser sign-in is recommended and needs no Node; the local stdio adapter is optional. Start read-only and follow the visual [setup guide](https://tokentimer.ch/docs/api/mcp-setup). All deployment flags below default to off.

| Variable | Helm value | Description | Default |
| -------- | ---------- | ----------- | ------- |
| `MCP_OPERATOR_INTERFACE_ENABLED` | `config.mcpOperatorInterfaceEnabled` | Enables the `/api/v1/operator` namespace, connection management and setup codes. Writes need the separate write flag. | `false` |
| `MCP_OPERATOR_REMOTE_ENABLED` | `config.mcpOperatorRemoteEnabled` | Enables remote HTTP MCP and browser sign-in; requires the interface flag. | `false` |
| `MCP_PUBLIC_URL` | `config.mcpPublicUrl` | Exact public HTTPS URL ending `/api/v1/operator/mcp`; issuer/audience and Host binding. | unset |
| `MCP_ALLOWED_ORIGINS` | `config.mcpAllowedOrigins` | Additional comma-separated browser client origins; no wildcards. Does not extend account API CORS. | unset |
| `MCP_OPERATOR_WRITES_ENABLED` | `config.mcpOperatorWritesEnabled` | Enables reviewed assistant write actions when their connection permissions and workspace controls allow them. Requires the interface flag. | `false` |

Remote clients must support the TLS version required by your deployment; TLS 1.3-only endpoints need a TLS 1.3-capable client.

Publish `/api/v1/mcp/oauth/*` and both `/.well-known/oauth-*` discovery paths to the API, preserving Host and port. Set `APP_URL` to the dashboard. Remote sign-in requires clients that support dynamic registration; URL-based client metadata is not supported.

Inventory import needs an explicit manager grant of `mcp:inventory:import`. It adds reviewed metadata only and preserves existing records. It uses a preview, not CertOps Job approval. Renewals separately need `mcp:renew:request` and owner/manager enablement in **Certificate Management → Settings → Allow MCP renewal requests**. **Job approval On** requires a different manager or admin within 24 hours; **Off** queues claimable work. Policy changes require a fresh preview; existing jobs retain their gate. Disabling workspace MCP renewals cancels unapproved work. Submission does not prove installation or live TLS.

Issuance separately needs `mcp:issue:request` and the workspace issuance switch. Successful issuance can establish a renewal profile. Other write actions require their own connection permissions; see the [tool list](https://tokentimer.ch/docs/api/mcp-setup#available-tools).

Connections default to 30 days, with longer durations or explicit **No expiry**. No expiry keeps access until revoked; OAuth access tokens still last 15 minutes and rotating refresh credentials expire after 90 days of inactivity. Revocation cancels unclaimed work; already claimed jobs can finish. See [ADR-0017](adr/0017-mcp-operator-interface.md) for the authority and lifecycle rules.

## Metrics and observability

| Variable             | Description                                                | Default value | Scope          |
| -------------------- | ---------------------------------------------------------- | ------------- | -------------- |
| `ENABLE_METRICS`     | Enable `/metrics` and metric push attempts when `true`     | `false`       | API, worker    |
| `PUSHGATEWAY_URL`    | Prometheus Pushgateway endpoint                            | `unset`       | Worker metrics |
| `ENVIRONMENT_SUFFIX` | Metrics environment label (if you have multiple instances) | `unset`       | Worker metrics |

API `/metrics` exposes `auto_sync_items_created_total{provider}` when
`ENABLE_METRICS=true`, along with durable run outcomes and last-attempt and
last-success timestamps; no Pushgateway is required. See
[auto-sync monitoring](AUTO_SYNC.md#new-inventory-metrics).

## WhatsApp (Twilio)

| Variable                                               | Description                                        | Default value | Scope               |
| ------------------------------------------------------ | -------------------------------------------------- | ------------- | ------------------- |
| `TWILIO_ACCOUNT_SID`                                   | Twilio account SID                                 | `unset`       | WhatsApp            |
| `TWILIO_AUTH_TOKEN`                                    | Twilio auth token                                  | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_FROM`                                 | WhatsApp sender (E.164)                            | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRES`            | Content template SID for expiring alerts           | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_ALERT_CONTENT_SID_EXPIRED`            | Content template SID for expired alerts            | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN`      | Content template SID for endpoint down alerts      | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED` | Content template SID for endpoint recovered alerts | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_ALERT_CONTENT_SID_DISTRIBUTION`       | Content template SID for certificate distribution alerts | `unset` | WhatsApp            |
| `TWILIO_WHATSAPP_WEEKLY_DIGEST_CONTENT_SID`            | Content template SID for weekly digest             | `unset`       | WhatsApp            |
| `TWILIO_WHATSAPP_TEST_CONTENT_SID`                     | Content template SID for test messages             | `unset`       | WhatsApp            |
| `TWILIO_WEBHOOK_RATE_LIMIT_WINDOW_MS`                  | Inbound Twilio StatusCallback limiter window. Product send does not set StatusCallback. | `60000`       | API                 |
| `TWILIO_WEBHOOK_RATE_LIMIT_MAX`                        | Inbound Twilio StatusCallback requests per window. If callbacks return 429 `TWILIO_WEBHOOK_RATE_LIMITED`, raise this value. | `1200` in production (`10000` in development/test) | API |
| `WHATSAPP_RATE_PER_MIN`                                | Outbound WhatsApp message rate cap                 | `60`          | WhatsApp throttling |
| `WHATSAPP_DRY_RUN`                                     | Log messages without sending when `true`           | `false`       | WhatsApp testing    |

### Admin Setup: Twilio WhatsApp

Use this flow when an admin wants to enable WhatsApp notifications, expiry templates, weekly digest, and endpoint alert templates.

#### 1. Configure Twilio credentials in System Settings

As an admin, open `System Settings` -> `WhatsApp (Twilio)` and fill:

- `Account SID`
- `Auth Token`
- `WhatsApp From Number`

Optional template SIDs that can already be configured in the UI:

- `Alert (Expires) Template SID`
- `Alert (Expired) Template SID`
- `Test Message Template SID`
- `Weekly Digest Template SID`

#### 2. Configure endpoint alert template SIDs at deployment level

Endpoint down and endpoint recovered WhatsApp alerts use dedicated deployment variables:

- `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_DOWN`
- `TWILIO_WHATSAPP_ALERT_CONTENT_SID_ENDPOINT_RECOVERED`

Set them in your deployment method:

- local compose: `deploy/compose/.env`
- Helm: `deploy/helm/values.yaml`
- Kubernetes manifests or secret/config injection in your runtime environment

After changing these values, restart the delivery worker so it picks up the new template SIDs.

#### 3. Create Twilio content templates

Create 2 approved Twilio WhatsApp templates with these exact variable names.

**Endpoint down template:**

```text
Hello {{recipient_name}},

TokenTimer detected that endpoint {{endpoint_name}} is DOWN.
URL: {{endpoint_url}}
Linked token: {{token_name}}
Detected at: {{detected_at}}
```

**Endpoint recovered template:**

```text
Hello {{recipient_name}},

TokenTimer detected that endpoint {{endpoint_name}} has RECOVERED.
URL: {{endpoint_url}}
Linked token: {{token_name}}
Detected at: {{detected_at}}
```

Variables sent by TokenTimer for endpoint WhatsApp alerts:

- `recipient_name`
- `endpoint_name`
- `endpoint_url`
- `token_name`
- `detected_at`

#### 4. Verification checklist

- Use `Send test WhatsApp` in `System Settings` to verify base Twilio credentials and sender configuration.
- Trigger an endpoint outage and confirm the delivery log shows channel `whatsapp`.
- Confirm the delivery metadata records:
  - `template_kind = endpoint_down` for outage alerts
  - `template_kind = endpoint_recovered` for recovery alerts

## PagerDuty expiration incidents

Named PagerDuty webhooks use the existing Events API v2 routing key. Expiration
incidents now correlate retries and thresholds, then automatically resolve after
validated recovery outside the destination's risk window. No extra credentials
or schedules are needed. See [PagerDuty configuration and operations](PAGERDUTY.md)
for multiple groups, credential rotation, historical incidents, retry handling
and Event Orchestration routing.

## Legacy and compatibility

| Variable            | Description                                                                 | Default value | Scope                   |
| ------------------- | --------------------------------------------------------------------------- | ------------- | ----------------------- |
| `PLAN_API_LIMITS`   | API limiter plan map override (parsed as `plan:value`, fallback `oss:6000`) | `unset`       | API middleware          |
| `RATE_LIMIT_WINDOW` | Config package generic rate-limit window (ms)                               | `60000`       | Shared config consumers |
| `RATE_LIMIT_MAX`    | Config package generic rate-limit max requests                              | `100`         | Shared config consumers |

For test and CI variables, see [Local development](../DEVELOPMENT.md#test-ci-and-local-orchestration).
