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

## Account deletion

People delete their own account in **Account Settings**. TokenTimer then handles their workspaces as follows:

- A workspace they created is deleted when they are its only member.
- Any other workspace they own is listed first. It is deleted with its data only after they confirm, even if it has other members.
- Every other workspace stays, and its members keep their access. If the deleted account created it, the workspace owner becomes its recorded creator.

A remaining workspace may have no owner. The API then logs `Account deletion leaves workspaces without an admin` with the workspace IDs.

If a step fails, nothing is deleted and the person can try again. The API logs the cause as `Error deleting user account`.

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
