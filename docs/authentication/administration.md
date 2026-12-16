# Account administration

## First startup

The API reads `ADMIN_EMAIL`, `ADMIN_PASSWORD` and `ADMIN_NAME` when no users exist. It logs the email and hides the password. [Compose](../INSTALL_COMPOSE.md) reads these settings from `.env`. [Helm](../INSTALL_HELM.md) can generate the password when you set `config.adminEmail`. For managed credentials, see [existing Secrets](../install/helm-options.md#existing-secrets).

If you disable bootstrap with `DISABLE_ADMIN_BOOTSTRAP=true`, arrange account provisioning separately. Setting the bootstrap password again has no effect once users exist.

## Password recovery

Use password reset through [SMTP](../CONFIGURATION_BASICS.md#smtp). If SMTP is unavailable, contact your administrator for account recovery or a new invitation. For installations without a working administrator, use your approved database recovery procedure. Keep a verified local administrator when enabling [SSO](sso.md).

## Invitations

Set `DISABLE_MANUAL_INVITES=true` to block new manual invitations. Pending invitations stay valid until accepted or cancelled. Cancel one with `DELETE /api/v1/workspaces/:id/invitations/:invitationId`. See [invitation and session endpoints](api.md).

## Auth tuning

These settings have no effect in Core.

`LOCAL_AUTH_ENABLED`, `REQUIRE_EMAIL_VERIFICATION`, `TWO_FACTOR_ENABLED`,
`SESSION_MAX_AGE`, `MIN_PASSWORD_LENGTH`, `REQUIRE_UPPERCASE`,
`REQUIRE_NUMBERS`, `CSRF_ENABLED`.

| Behavior | Actual value | Where |
|---|---|---|
| Session cookie lifetime | 2 hours, `rolling` (renewed on activity) | `apps/api/session-cookie-options.js` |
| CSRF protection | Always on in development and production (skipped only when `NODE_ENV=test`). Double-submit cookie on `/api` and `/auth`. Cookie names `x-csrf-token` or `__Host-psifi.x-csrf-token`. Exempt: logout, worker-to-API bearer (`WORKER_API_KEY`), and CertOps machine-token routes. Missing header is 403 `EBADCSRFTOKEN`. | `apps/api/index.js`, `apps/api/middleware/csrf-exempt.js` |
| Local email/password auth | Always available | `apps/api/routes/auth.js` |
| Two-factor (TOTP) | Always available, opt-in per user | `apps/api/routes/auth.js` |
| Password rules | Fixed 5 rules, see [Password requirements](../AUTHENTICATION.md#password-requirements) | `apps/api/routes/auth.js` |

Email verification applies to local accounts only. The login method and password rules are fixed in Core.

[Return to sign-in](../AUTHENTICATION.md)
