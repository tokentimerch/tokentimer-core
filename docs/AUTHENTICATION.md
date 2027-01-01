# Sign in and invite your team

<a id="tokentimer-authentication-model"></a>

For a new Core installation, start below. Already have an account? [Reset a local password](authentication/administration.md#password-recovery), [join a workspace](#for-invited-users) or [set up single sign-on](authentication/sso.md).

<a id="admin-bootstrap-automatic-on-first-start"></a>

## Initial setup

<a id="step-1-set-admin-credentials"></a>
<a id="step-2-start-tokentimer"></a>
<a id="step-3-remove-admin-password"></a>

1. Before first startup, configure a unique administrator password for [Docker Compose](INSTALL_COMPOSE.md) or use the [Helm secret](INSTALL_HELM.md#first-login). With [bootstrap enabled](authentication/administration.md#first-startup) and no users in the database, the API creates a system administrator who owns the Default workspace.
2. Check that you can open both the Default workspace and **System Settings**. Remove the bootstrap password from `.env` or any explicit Helm values and [apply the change](CONFIGURATION_BASICS.md#restart). Keep the shared Helm Secret intact.
3. [Configure and test email](CONFIGURATION_BASICS.md#smtp) for password reset and invitation links. Changing `ADMIN_PASSWORD` later cannot reset an existing account.

## Adding users (invitation flow)

### For admins

You need to be the workspace owner or a Manager. If [manual invitations are disabled](authentication/administration.md#invitations), ask the system administrator how your installation provisions accounts.

1. Open **Workspaces**, select the workspace and open **Members**.
2. Invite the person by email. Choose **Viewer** unless they need **Manager** access to manage assets, alerts and invitations. See [what each role can do](authentication/roles.md#workspace-permissions).
3. Check the membership. A verified local user gets access immediately. Other users receive a pending invitation. Without SMTP, share the invitation link over a secure channel.
4. Cancel unused invitations. The links never expire. See [membership audit events](audit-events.md#workspaces-and-membership).

### For invited users

- **Existing verified local account:** Sign in and look for the workspace. You do not need an invitation link.
- **New local account:** Open the invitation link for your email address and set a [password](#password-requirements).
- **Single sign-on:** Sign in through your identity provider. It must send the exact invited address and its verification claim.

Check the workspace and role with the person who invited you if you see only the [Default workspace](authentication/roles.md#default-workspace-on-join).

## Password requirements

For invitation acceptance, password reset and password changes, use at least 12 characters with a lowercase letter, an uppercase letter, a number and a special character (`!@#$%^&*()_+-=[]{};':"\|,.<>/?`).

Password reset also rejects three or more identical characters in a row and common prefixes such as `password`, `123456`, `qwerty`, `admin`, `letmein`, `welcome`, `monkey` and `dragon`. Users can enable two-factor authentication (TOTP) on their own accounts.

<a id="default-workspace-on-join"></a>
<a id="what-you-cannot-do-from-the-ui"></a>
<a id="granting-a-second-system-admin"></a>

<a id="q-can-invited-users-invite-others"></a>
<a id="q-does-system-admin-imply-workspace-owner-on-default"></a>
<a id="q-can-i-make-a-second-workspace-owner-on-default"></a>
<a id="q-who-can-transfer-tokens-between-workspaces"></a>

## System admin vs workspace owner

System administrators manage installation settings. Only a system administrator can grant that access under **Workspaces → Members → System admin**. That user gets manager access to all workspaces and keeps any workspaces they own. The last system administrator cannot demote themselves.

Workspace ownership goes to the creator. You cannot invite, promote, demote or remove an owner in **Members**. See [default membership](authentication/roles.md#default-workspace-on-join), [owner restrictions](authentication/roles.md#what-you-cannot-do-from-the-ui) and [who can transfer tokens](authentication/roles.md#transfer-tokens-between-workspaces).

<a id="provider-configuration-notes"></a>

## Single sign-on

Core supports one active OIDC or SAML provider. Keep a working local administrator for recovery. [Set up a provider](authentication/sso.md), [check provider settings](authentication/sso.md#provider-configuration-notes) or [manage SSO keys](CONFIGURATION.md#single-sign-on).

<a id="api-endpoints"></a>
<a id="authentication-features"></a>
<a id="configuration"></a>
<a id="environment-variables"></a>
<a id="helm"></a>
<a id="auth-tuning"></a>
<a id="security-considerations"></a>
<a id="best-practices"></a>
<a id="faq"></a>

<a id="q-can-i-disable-admin-bootstrap-and-create-users-manually"></a>
<a id="q-can-users-reset-their-passwords"></a>
<a id="q-what-if-admin-forgets-password"></a>

## Account administration

Store credentials in a secrets manager or Helm [`existingSecret`](install/helm-options.md#existing-secrets). Encourage each user to enable two-factor authentication.

- [First startup](authentication/administration.md#first-startup) · [Password recovery](authentication/administration.md#password-recovery) · [Cancel an invitation](authentication/administration.md#invitations)
- [Session settings and authentication defaults](authentication/administration.md#auth-tuning)
- [Delete your account](authentication/administration.md#account-deletion)

If TokenTimer asks you to sign in again after saving a change to your password or two-factor authentication, use your updated sign-in details.

For API clients, see the [authentication and membership API](authentication/api.md) for request examples and CSRF requirements.

<a id="add-member--invite-user-admin-or-manager"></a>[Invite a user](authentication/api.md#add-member--invite-user-admin-or-manager) · <a id="list-members"></a>[List members](authentication/api.md#list-members) · <a id="change-member-role-admin-or-manager"></a>[Change a role](authentication/api.md#change-member-role-admin-or-manager)

<a id="grant-or-revoke-system-admin-system-admin-only"></a>[Grant or revoke system access](authentication/api.md#grant-or-revoke-system-admin-system-admin-only) · <a id="remove-member-admin-or-manager"></a>[Remove a member](authentication/api.md#remove-member-admin-or-manager) · <a id="accept-invitation-public"></a>[Accept an invitation](authentication/api.md#accept-invitation-public)

<a id="login"></a>[Sign in](authentication/api.md#login) · <a id="logout"></a>[Sign out](authentication/api.md#logout)

## Workspace automation tokens

As a workspace manager or owner, open **Workspaces**, select the workspace, and choose **Manage automation tokens**. **Run provider scans** and **Import scan results** are selected by default; keep only the scopes your job needs. Leave **Delete obsolete items when requested** unchecked unless the job needs cleanup. It requires **Import scan results**. **Expires in (days)** defaults to 90 and accepts 1 to 365. **Track expiry in Tokens inventory** is on by default. The record stays in this workspace and follows its expiry alert settings. Revoking the token removes the record. Deleting the record does not revoke the token.

To rotate a token, create a replacement with the required scopes, update your secret store and confirm a successful run before revoking the old token. Check any pending renewals first. A replacement cannot read the old token’s requests.

After you select **Create token**, copy the `ttauto_` secret to your secret store before selecting **Done**. It cannot be shown again. If creation was not confirmed, select **Refresh token list**. If the new token is listed but you did not receive its secret, select **Revoke**, then **Confirm revoke**, and create a replacement. Any workspace manager can revoke it, even after the creator leaves.

Send the token as `Authorization: Bearer` without cookies. Use the [manual scan guide](MANUAL_INTEGRATION_SCANS.md) for provider scans and imports; those operations do not need CertOps or MCP. For a CI job that requests a certificate renewal, select **Preview, request and check certificate renewals** (`renew`) and follow the [CI renewal examples](../examples/ci/README.md) on a build that supports this scope. Renewal requires CertOps, but not MCP. These tokens cannot authenticate a dashboard session or report executor job events.

## Contact

[Support](mailto:support@tokentimer.ch) · [Sales](mailto:sales@tokentimer.ch)
