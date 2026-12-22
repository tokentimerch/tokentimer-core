# Workspace roles and system access

| | System admin | Workspace owner |
|--|--------------|-----------------|
| **Stored as** | `users.is_admin = TRUE` | `workspace_memberships.role = 'admin'` |
| **Scope** | Whole installation (System Settings, SMTP, grant/revoke system admin, SSO provider administration) | One workspace (rename, delete workspace, org-scoped audit for that workspace) |
| **Dashboard** | **System Settings** nav (when `session.user.isAdmin`) | **Workspaces** owner actions (rename, delete) |
| **How to grant** | **Workspaces → Members → System admin** toggle (system admins only), or SSO `admin` group mapping | Automatic when **creating** a workspace; not assignable from Members tab |
| **How many** | Multiple system admins supported | One owner per workspace in normal operation (creator at provision time) |

Granting system admin access gives the user at least Manager access in every workspace. Owners keep their role. This applies to manual grants, SSO group grants and accounts updated at sign-in.

Removing system admin access also removes the workspace access it added. People leave the workspaces they reached only through that role, and Viewers raised to Manager become Viewers again. Accepted invitations, roles given in a workspace and SSO group mappings stay. Access added before version 0.24.0 has no recorded origin, so it stays until you [review it](administration.md#former-system-administrators).

## Default workspace on join

When someone signs in without a workspace, Core checks for invitations and available workspaces.

1. Pending invitations are accepted first.
2. Otherwise they join the installation **Default workspace** (or the sole legacy workspace).
3. Join role is always **workspace_manager** when Default already exists, even if `users.is_admin = TRUE`.
4. Join role is **admin** only when this login creates a brand-new Default workspace (empty install).

## What you cannot do from the UI

- **Invite** someone as workspace owner (`admin` membership is rejected by the API).
- **Promote** an existing member to workspace owner via the role dropdown (only Viewer and Manager).
- **Demote or remove** a workspace owner via the Members tab (API blocks changes to `admin` membership rows).

See the [role roadmap](../../ROADMAP.md#v100----rbac-and-role-model-cleanup) for planned changes.

## Transfer tokens between workspaces

A `POST` transfer requires a membership in **both** the
source and target workspace, where each membership is `admin` **or**
`workspace_manager`. If either side is `workspace_manager`, the caller must also
hold at least **2** workspace memberships in total. Otherwise the request is
rejected with `403 FORBIDDEN`. The move is transactional and audited as
`TOKENS_TRANSFERRED_BETWEEN_WORKSPACES`.

Linked domain monitors and managed certificates move with the token, together
with their associated targets, instances, jobs, and evidence. Destination
identity or idempotency conflicts can block the transfer. Renewal profiles stay
in the source workspace, and transferred certificate/target profile links are
cleared. Agent enrollment and private keys are not transferred.

Contact-group assignments keep an ID already present in the destination;
otherwise they are matched by case-insensitive group name. Unmatched assignments
are removed. Check destination recipients and configure renewal profiles and an
eligible agent before relying on alerts or automatic renewal.

[Invite a member](../AUTHENTICATION.md#adding-users-invitation-flow) · [Membership API](api.md)
