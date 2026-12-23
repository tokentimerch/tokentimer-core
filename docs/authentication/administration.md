# Account administration

## First startup

With bootstrap enabled and no users in the database, the API needs `ADMIN_EMAIL` and `ADMIN_PASSWORD`. `ADMIN_NAME` defaults to `Administrator`. The API logs the email and hides the password. [Compose](../INSTALL_COMPOSE.md#first-login) reads these settings from `.env`. [Helm](../INSTALL_HELM.md#first-login) can generate the password when you set `config.adminEmail`. For managed credentials, see [existing Secrets](../install/helm-options.md#existing-secrets).

If the API logs `Users already exist, skipping admin bootstrap`, changing the bootstrap password has no effect. Use [password recovery](#password-recovery). Before setting `DISABLE_ADMIN_BOOTSTRAP=true` on a fresh installation, arrange separate provisioning. For SSO-only access, see [first administrator settings](../CONFIGURATION.md#single-sign-on).

## Password recovery

For an SSO account, recover access through your identity provider. Keep a verified local administrator when enabling [SSO](sso.md).

For a local account, including the first administrator:

1. On the sign-in page, select **Forgot your password?** Enter the account email and select **Send Reset Link**.
2. Open the link within five minutes. Choose a [new password](../AUTHENTICATION.md#password-requirements), select **Reset Password** and sign in again.
3. Check that your workspace opens. If you are a system administrator, also check **System Settings**.

If the link expires, request a new one. If no email arrives, confirm the address and ask a system administrator to [test SMTP](../CONFIGURATION_BASICS.md#smtp). A new workspace invitation does not reset a password. For installations without a working administrator or email recovery, use your approved database recovery procedure.

## Invitations

Set `DISABLE_MANUAL_INVITES=true` to block both new manual invitations and direct additions of existing users. Pending invitations stay valid until accepted or cancelled. Cancel one with `DELETE /api/v1/workspaces/:id/invitations/:invitationId`. See [invitation and session endpoints](api.md).

## Former system administrators

Removing **System admin** also removes the workspace access that the role added. Access added before version 0.24.0 has no recorded origin. TokenTimer keeps it, and the API logs `Former system admin keeps workspace access of unknown origin` with the workspace IDs.

To list former system administrators who still have such access, run this command. It only reads the database.

```bash
docker compose exec -T api node /app/apps/api/scripts/former-system-admin-access.js
```

For Helm, replace the namespace and deployment name if yours differ. `kubectl get deployments -n <namespace>` lists them.

```bash
kubectl exec -n tokentimer deployment/tokentimer-api -- node /app/apps/api/scripts/former-system-admin-access.js
```

`former_system_admins` gives the user and workspace IDs, the SSO provider if one manages the access, and the last role found in the audit history. Ask the workspace owner, then remove access that is no longer needed in **Workspaces → Members**. For SSO access, check the [group mappings](sso.md#map-groups-and-recover-access) first. `other_user_ids_without_recorded_grant` lists people with unexplained Manager access but no system admin event on record.

Also review the workspace automation tokens. They belong to the workspace and keep working until they expire or are revoked, even after their creator loses **System admin**, leaves the workspace or deletes their account. The token list does not show who created a token, so look for `AUTOMATION_TOKEN_CREATED` in **Audit**. A workspace manager can revoke it in **Workspaces → Manage automation tokens**.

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
