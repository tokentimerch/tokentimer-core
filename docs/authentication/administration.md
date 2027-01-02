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

## Recover a workspace without an owner

An older workspace may have no owner. [Deleting an account](#account-deletion) can delete its workspaces. This command cannot restore them. Check both IDs before you run it. You cannot replace an active owner. Choose an active account with a verified email address for local sign-in.

For Docker Compose, run this from your deployment directory:

```bash
docker compose exec -T api node apps/api/scripts/recover-workspace-admin.js \
  --workspace <workspace-id> --user <user-id-or-email> --reason "No owner after upgrade, approved by IT"
```

For Helm, replace the namespace and deployment name if yours differ. `kubectl get deployments -n <namespace>` lists them.

```bash
kubectl exec -n tokentimer deployment/tokentimer-api -- node apps/api/scripts/recover-workspace-admin.js \
  --workspace <workspace-id> --user <user-id-or-email> --reason "No owner after upgrade, approved by IT"
```

The command records the new owner as the workspace creator. The alert queue and current month’s delivery usage move to that owner. Earlier deliveries stay in the workspace history without being sent again. The previous creator keeps any existing membership until you change or remove it. Check the default contact group afterwards. Reminders may still go to the previous owner. The [audit history](../audit-events.md#workspaces-and-membership) records `WORKSPACE_ADMIN_RECOVERED` with your reason. Leave out sensitive details.

Use the workspace and user IDs from the [workspace access report](#check-workspace-access). For `choose_admin`, select an active user to become the owner. For `add_creator_membership`, pass `creator_user_id` to `--user`. That person still has owner access. Choosing anyone else returns `ACTIVE_ADMIN_EXISTS`. For `verify_creator`, the creator still has owner access but has not verified their email address, so the command refuses them and anyone else. Ask them to verify it, then run the report again. If they are not available, contact [TokenTimer support](mailto:support@tokentimer.ch). For `review_creator_role`, the creator has the Manager or Viewer role, so the workspace has no owner. Check why before you choose one. The command accepts any verified user. On success, the command prints one JSON line with the workspace, the user and their role.

## Invitations

Set `DISABLE_MANUAL_INVITES=true` to block both new manual invitations and direct additions of existing users. Pending invitations stay valid until accepted or cancelled. Cancel one with `DELETE /api/v1/workspaces/:id/invitations/:invitationId`. See [invitation and session endpoints](api.md).

## Check workspace access

Find workspaces without an owner, accounts that may no longer need access, Manager access without a recorded origin and active automation tokens. The report reads your database in a read-only transaction and changes nothing. You need permission to run commands in the API container.

For Docker Compose, run it from your deployment directory:

```bash
docker compose exec -T api node apps/api/scripts/workspace-access-report.js > workspace-access.json
```

For Helm, replace the namespace and deployment name if yours differ. `kubectl get deployments -n <namespace>` lists them.

```bash
kubectl exec -n tokentimer deployment/tokentimer-api -- node apps/api/scripts/workspace-access-report.js > workspace-access.json
```

On success, the file contains one JSON document. Start with `summary`, which counts the entries in each list. Read `workspaces_without_admin` and `creator_role_conflicts` before you remove anyone. Do not remove the creators they name, even if another list includes them. If the command prints `Workspace access report failed`, check that the API container can reach PostgreSQL, then run it again.

| Section | What it shows | What to do |
|--|--|--|
| `workspaces_without_admin`, `creator_role_conflicts` | Workspaces without an owner, or whose creator is not the owner | For a workspace without an owner, [choose a new one](#recover-a-workspace-without-an-owner). For `creator_role_conflicts`, change nothing and keep the result for a later upgrade. |
| `system_admins` | System administrators and their workspace memberships | Confirm that each person still needs installation access |
| `admins_without_recent_sign_in` | Owners and system administrators without a recorded sign-in for 180 days. Change the period with `--inactive-days 90`. | Ask the person before revoking system administrator access. Older sign-ins may have left the audit history. |
| `inactive_account_memberships` | Memberships of deleted or unverified accounts | In **Workspaces → Members**, remove Viewer and Manager entries you do not expect. Owner entries cannot be changed there. If the owner's account was deleted, [choose a new owner](#recover-a-workspace-without-an-owner), which also removes that entry. Keep the others with the result. |
| `managers_without_recorded_origin` | Manager access without a recorded inviter or accepted invitation, including access given to system administrators | Remove access that is no longer needed. For system administrators, revoke **System admin** first, which also ends their automatic access since version 0.24.0. Otherwise their next sign-in restores it. For older access, see [Former system administrators](#former-system-administrators). |
| `sso_memberships` | Memberships managed by each SSO provider | Compare them with your [group mappings](sso.md#map-groups-and-recover-access) |
| `connections_using_creator_access` | Active assistant connections for creators without a membership | Check who should own the workspace. Match `connection_id` and `user_id` to `id` and `userId` on `GET /api/v1/workspaces/{id}/operator/connections` before revoking a connection. |
| `active_automation_tokens` | [Automation tokens](../AUTHENTICATION.md#workspace-automation-tokens) that still work, with their scopes, expiry date and creator. A `null` `creator_role` means that the creator is not a member of the workspace. | A token keeps working after its creator leaves. Check which job uses it, then revoke it in **Workspaces → Manage automation tokens** if it is no longer needed. |

The other lists are usually empty. Keep any entries with the result.

The report does not cover CertOps machine tokens or agents. Review them for each workspace in **Certificate Management → Settings → Machine API tokens** and **Certificate Management → Agents**.

The report identifies people and workspaces by ID. It also contains roles, last sign-in dates and SSO provider slugs, so share it only with people who manage access. It leaves out the names of people and workspaces, email addresses and secrets. Automation tokens appear with their name and prefix, never the token itself. To identify a person, match `user_id` with [List members](api.md#list-members). A `null` section means that your database version does not record that information.

## Former system administrators

System admins automatically become Manager of every workspace. When you remove the role, that person loses this automatic access. They keep access they were given another way, and people they invited keep theirs. Automatic access from before version 0.24.0 has no recorded origin, so TokenTimer keeps it. The exception is access managed by SSO: once the person has signed in on 0.24.0, removing the role lowers it to Viewer if their groups give only Viewer, and removes it if strict sync is on and no group gives it. When access stays, **Workspaces → Members** shows a message after the removal. It names up to five workspaces and gives the total. The API also logs `Former system admin keeps workspace access of unknown origin` with their IDs.

To list former system administrators who still have such access, run this command after every API replica runs 0.24.0. It only reads the database.

```bash
docker compose exec -T api node apps/api/scripts/former-system-admin-access.js
```

For Helm, replace the namespace and deployment name if yours differ. `kubectl get deployments -n <namespace>` lists them.

```bash
kubectl exec -n tokentimer deployment/tokentimer-api -- node apps/api/scripts/former-system-admin-access.js
```

`former_system_admins` gives the user and workspace IDs, the SSO provider if one manages the access, and the last role found in the audit history. To see a workspace's name and members, sign in as a system administrator and open `/workspaces?workspace=<workspace-id>` in the dashboard. To find a person's name, match the user ID with [List members](api.md#list-members). Ask the workspace owner. If the access is no longer needed, change the role to **Viewer** in **Workspaces → Members**. If you remove the person from every workspace, their next sign-in can make them Manager of the [Default workspace](roles.md#default-workspace-on-join). For SSO access, check the [group mappings](sso.md#map-groups-and-recover-access) first. `other_user_ids_without_recorded_grant` lists people with unexplained Manager access but no system admin event on record.

Also review the workspace automation tokens. They keep working after their creator loses **System admin**, leaves the workspace or deletes their account. The [access report](#check-workspace-access) lists them in `active_automation_tokens`. Start with tokens whose `creator_role` is `null` or `viewer`, because their creator can no longer create or revoke tokens in that workspace.

## Account deletion

Delete your account in **Account Settings**. If you are the last system administrator, grant another active user access in **Workspaces → Members → System admin** first. See [system administrator and workspace owner roles](../AUTHENTICATION.md#system-admin-vs-workspace-owner). The **Members** page cannot transfer workspace ownership. Cancel deletion if you need to keep a workspace listed for confirmation.

Deletion disconnects your assistants, revokes their unused setup codes and cancels their unstarted certificate requests. Jobs already claimed by an agent continue.

What happens to your workspaces depends on your role.

- A workspace you created is deleted automatically if you are its only member.
- If you are the only admin of a shared workspace, check its name and ID. Confirming deletes it for everyone. Cancel to keep it. If the list changes, start again.
- Other workspaces and member access stay intact. If you created a workspace you no longer own, its owner becomes its recorded creator.

In remaining workspaces, TokenTimer disables only an unchanged contact it can identify as automatically created for your current email since 0.24.0. Older and shared contacts stay in place. Delivery history follows the existing retention policy. If unsure, ask the workspace administrator or support to review recipients.

A workspace with no members is kept for recovery. A remaining workspace may have no owner. The API then logs `Account deletion leaves workspaces without an admin` with the workspace IDs. An operator can then [choose a new owner](#recover-a-workspace-without-an-owner).

If the connection closes before you see confirmation, ask your administrator to check whether the account still exists before trying again. The API logs deletion errors as `Error deleting user account`.

## Auth tuning

These settings have no effect in Core.

`LOCAL_AUTH_ENABLED`, `REQUIRE_EMAIL_VERIFICATION`, `TWO_FACTOR_ENABLED`,
`SESSION_MAX_AGE`, `MIN_PASSWORD_LENGTH`, `REQUIRE_UPPERCASE`,
`REQUIRE_NUMBERS`, `CSRF_ENABLED`.

| Behavior | Actual value | Where |
|---|---|---|
| Session cookie lifetime | 2 hours, `rolling` (renewed on activity) | `apps/api/session-cookie-options.js` |
| CSRF protection | Always on in development and production (skipped only when `NODE_ENV=test`). Double-submit cookie on `/api` and `/auth`. Cookie names `x-csrf-token` or `__Host-psifi.x-csrf-token`. Exempt: logout, worker-to-API bearer (`WORKER_API_KEY`), CertOps machine-token routes and cookie-free workspace automation bearer requests on supported scan, import and renewal routes. Missing header is 403 `EBADCSRFTOKEN`. | `apps/api/index.js`, `apps/api/middleware/csrf-exempt.js`, `apps/api/middleware/automation-token-boundary.js` and `apps/api/middleware/csrf.js` |
| Local email/password auth | Always available | `apps/api/routes/auth.js` |
| Two-factor (TOTP) | Always available, opt-in per user | `apps/api/routes/auth.js` |
| Password rules | Fixed 5 rules, see [Password requirements](../AUTHENTICATION.md#password-requirements) | `apps/api/routes/auth.js` |

Email verification applies to local accounts only. The login method and password rules are fixed in Core.

[Return to sign-in](../AUTHENTICATION.md)
