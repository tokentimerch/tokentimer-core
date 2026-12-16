# Sign in and invite your team

<a id="tokentimer-authentication-model"></a>
<a id="admin-bootstrap-automatic-on-first-start"></a>

## Initial setup

<a id="step-1-set-admin-credentials"></a>
<a id="step-2-start-tokentimer"></a>
<a id="step-3-remove-admin-password"></a>

Follow [Docker Compose](INSTALL_COMPOSE.md#first-login) or [Helm](INSTALL_HELM.md#first-login) for your first sign-in. When the database has no users, the API creates a system administrator and the Default workspace. That administrator owns the workspace.

After sign-in, remove the bootstrap password from `.env` or any explicit Helm values and [apply the change](CONFIGURATION_BASICS.md#restart). Changing `ADMIN_PASSWORD` later cannot reset an existing account. [Configure email](CONFIGURATION_BASICS.md#smtp) for password reset and invitation links.

## Adding users (invitation flow)

### For admins

1. Open **Workspaces**, select the workspace and open **Members**.
2. Invite the person by email. Choose **Viewer** for read access or **Manager** to manage assets, alerts and invitations.
3. Check the membership. A verified local user gets access immediately. Other users receive a pending invitation. Without SMTP, share the invitation link over a secure channel.
4. Cancel unused invitations. The links never expire. See [membership audit events](audit-events.md#workspaces-and-membership).

### For invited users

Open the invitation link for your email address, set a password and check that you joined the expected workspace. For single sign-on, sign in with the exact invited address and its verification claim.

## Password requirements

For invitation acceptance, password reset and password changes, use at least 12 characters with a lowercase letter, an uppercase letter, a number and a special character (`!@#$%^&*()_+-=[]{};':"\|,.<>/?`).

Password reset also rejects common prefixes such as `password`, `123456`, `qwerty`, `admin`, `letmein`, `welcome`, `monkey` and `dragon`. Users can enable two-factor authentication (TOTP) on their own accounts.

<a id="default-workspace-on-join"></a>
<a id="what-you-cannot-do-from-the-ui"></a>
<a id="granting-a-second-system-admin"></a>

<a id="q-can-invited-users-invite-others"></a>
<a id="q-does-system-admin-imply-workspace-owner-on-default"></a>
<a id="q-can-i-make-a-second-workspace-owner-on-default"></a>
<a id="q-who-can-transfer-tokens-between-workspaces"></a>

## System admin vs workspace owner

System administrators manage installation settings. Only a system administrator can grant that access under **Workspaces → Members → System admin**. That user gets manager access to all workspaces and keeps any workspaces they own. The last system administrator cannot demote themselves.

Workspace ownership goes to the creator. You cannot invite, promote, demote or remove an owner in **Members**. See [roles, default membership and transfers](authentication/roles.md).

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

- [Bootstrap settings and account recovery](authentication/administration.md)

<a id="add-member--invite-user-admin-or-manager"></a>[Invite a user](authentication/api.md#add-member--invite-user-admin-or-manager) · <a id="list-members"></a>[List members](authentication/api.md#list-members) · <a id="change-member-role-admin-or-manager"></a>[Change a role](authentication/api.md#change-member-role-admin-or-manager)

<a id="grant-or-revoke-system-admin-system-admin-only"></a>[Grant or revoke system access](authentication/api.md#grant-or-revoke-system-admin-system-admin-only) · <a id="remove-member-admin-or-manager"></a>[Remove a member](authentication/api.md#remove-member-admin-or-manager) · <a id="accept-invitation-public"></a>[Accept an invitation](authentication/api.md#accept-invitation-public)

<a id="login"></a>[Sign in](authentication/api.md#login) · <a id="logout"></a>[Sign out](authentication/api.md#logout)

- [Session settings and authentication defaults](authentication/administration.md#auth-tuning)

## Contact

[Support](mailto:support@tokentimer.ch) · [Sales](mailto:sales@tokentimer.ch)
