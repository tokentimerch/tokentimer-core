# Workspace roles and system access

| | System admin | Workspace owner |
|--|--------------|-----------------|
| **Stored as** | `users.is_admin = TRUE` | `workspace_memberships.role = 'admin'` |
| **Scope** | Whole installation (System Settings, SMTP, grant/revoke system admin, SSO provider administration) | One workspace (rename, delete workspace, org-scoped audit for that workspace) |
| **Dashboard** | **System Settings** nav (when `session.user.isAdmin`) | **Workspaces** owner actions (rename, delete) |
| **How to grant** | **Workspaces → Members → System admin** toggle (system admins only), or SSO `admin` group mapping | Automatic when **creating** a workspace; not assignable from Members tab |
| **How many** | Multiple system admins supported | One owner per workspace in normal operation (creator at provision time) |

System admins automatically become Manager of every workspace. Owners keep their role. This applies to manual grants, SSO group grants and accounts updated at sign-in.

Workspaces created after the grant are added at the administrator's next sign-in. Inside a workspace, a system administrator has the permissions of their membership, usually Manager. The system admin role also lets them read and export audit events across the installation.

When you remove the role, that person loses this automatic access. They keep access they were given another way, and people they invited keep theirs. Access given another way means an accepted invitation, a role given in a workspace or an SSO group mapping. Where they were a Viewer before, they become a Viewer again. Automatic access from before version 0.24.0 has no recorded origin, so it usually stays until you [review it](administration.md#former-system-administrators).

If no workspace is left, the person joins the [Default workspace](#default-workspace-on-join) as Manager at their next sign-in, or becomes its owner if that sign-in creates it. To prevent this, set their role to **Viewer** in one workspace before you remove **System admin**. For SSO, you can also enable [strict sync](sso.md#map-groups-and-recover-access), which refuses the sign-in when no group or invitation gives them access.

## Workspace permissions

| Action | Viewer | Manager | Owner |
|--|--|--|--|
| Read assets, certificates, jobs, contacts and members | Yes | Yes | Yes |
| Read the workspace audit feed (`GET /api/v1/audit`) | Yes, except deployment details, `OPERATOR_CONNECTION_INITIALIZED` and `OPERATOR_READ_ACTIVITY`. Connection creation stays visible. | Yes | Yes |
| Open the **Audit** page and export audit events | No | Yes | Yes |
| Open Certificate Management and see [deployment paths, CRL and OCSP addresses, and agent logs](../certops/certificate-details.md#what-each-role-sees) | No | Yes | Yes |
| Change assets, contacts, integrations and alert settings; manage automation tokens | No | Yes | Yes |
| Invite and remove members, switch them between Viewer and Manager | No | Yes | Yes |
| Request certificate jobs; manage issuers, profiles and machine tokens | No | Yes | Yes |
| Approve or reject a job requested by someone else | No | Yes | Yes |
| Confirm your own job with **Confirm execution** | No | Only with [solo confirmation](../CONFIGURATION.md#certops-job-approval) | Only with [solo confirmation](../CONFIGURATION.md#certops-job-approval) |
| Rename or delete the workspace | No | No | Yes |
| Change **Job approval**, pause certificate operations, manage trust anchors | No | No | Yes |
| Grant an **Administrator emergency exception** or use **Request cleanup approval** in certificate distribution | No | No | Yes |
| See and revoke other members' connections in **MCP assistants** | No | No | Yes |
| Register a diagnostic agent, or move all assets from one contact group to another (API only) | No | No | Yes |

- With **Job approval** off, authorized requests, including assistant requests, can start immediately unless the operation requires approval, such as exact-version cleanup. If approval is required, another Manager or owner must approve. A token creator cannot approve their own automation token’s renewal request. You can withdraw a pending request with **Reject**.
- [Solo confirmation](../CONFIGURATION.md#certops-job-approval) is off by default. When enabled on a self-hosted installation with **Job approval** off, Managers and owners can confirm eligible pending jobs they requested themselves. It excludes assistant requests, machine and automation tokens, and exact-version cleanup.
- **Machine tokens and agents** can use only the endpoints their scope or credential allows. They cannot approve jobs.
- **Assistant (MCP) connections** are limited by their scopes and by the user's current role. They cannot approve jobs. See the [MCP settings](../CONFIGURATION.md#mcp-operator-interface).
- **A creator without a membership** keeps owner access through most workspace API endpoints, but the workspace does not appear in their list. [Check workspace access](administration.md#check-workspace-access) to find these cases.

## Default workspace on join

When someone signs in without a workspace, Core checks for invitations and available workspaces.

1. Pending invitations are accepted first.
2. Otherwise they join the installation **Default workspace** (or the sole legacy workspace).
3. They join an existing Default as **Manager** (`workspace_manager`), even if they are a system administrator.
4. They become **Owner** (`admin`) only when this login creates a new Default workspace. This happens on an empty installation, or when several workspaces exist and none is named `Default workspace`.

Core finds this workspace by its name, so keep the name unchanged.

## What you cannot do from the UI

- **Invite** someone as workspace owner (`admin` membership is rejected by the API).
- **Promote** an existing member to workspace owner via the role dropdown (only Viewer and Manager).
- **Demote or remove** a workspace owner via the Members tab (API blocks changes to `admin` membership rows).

If a workspace has no owner left, an operator can [choose a new one](administration.md#recover-a-workspace-without-an-owner).

See the [role roadmap](../../ROADMAP.md#v100----rbac-and-role-model-cleanup) for planned changes.

## Transfer tokens between workspaces

A `POST` transfer requires a membership in **both** the
source and target workspace, where each membership is `admin` **or**
`workspace_manager`. If either side is `workspace_manager`, the caller must also
hold at least **2** workspace memberships in total. Otherwise the request is
rejected with `403 FORBIDDEN`. The move is transactional and audited as
`TOKENS_TRANSFERRED_BETWEEN_WORKSPACES`.

Automation token expiry records stay in their original workspace. Selecting one blocks
the entire transfer with `409 TRANSFER_CONFLICT`. Deselect the marked records and retry.

Linked domain monitors and managed certificates move with the token, together
with their associated targets, instances, jobs, and evidence. Destination
identity or idempotency conflicts can block the transfer. Renewal profiles stay
in the source workspace, and transferred certificate/target profile links are
cleared. Agent enrollment and private keys are not transferred. The asset also
stops following the auto-sync configurations of the source workspace, which can
import it again at their next sync.

Contact-group assignments keep an ID already present in the destination;
otherwise they are matched by case-insensitive group name. Unmatched assignments
are removed. Check destination recipients and configure renewal profiles and an
eligible agent before relying on alerts or automatic renewal.

[Invite a member](../AUTHENTICATION.md#adding-users-invitation-flow) · [Membership API](api.md)
