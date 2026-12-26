# Authentication and membership API

For the dashboard, see [Sign in and invite your team](../AUTHENTICATION.md). Cookie-session clients need the [CSRF token](#accept-invitation-public) for mutating requests other than logout. Replace `:id` with the workspace ID and `:userId` with the member's user ID. In membership requests, `admin` means [workspace owner](roles.md), not system administrator.

## Add Member / Invite User (Admin or Manager)

Returns `403 { code: "MANUAL_INVITES_DISABLED" }` when `DISABLE_MANUAL_INVITES=true`.
Use this to lock down user provisioning to your identity provider (SSO/IDM)
only; already-pending invitations and their acceptance via
`POST /auth/register` are unaffected, as is listing or cancelling existing
invitations.

```
POST /api/v1/workspaces/:id/members
Content-Type: application/json

{
  "email": "user@company.com",
  "role": "workspace_manager"
}
```

An existing verified local account receives access immediately. Other recipients receive a pending invitation. An SSO user redeems it by signing in with proof of the exact invited address. To change a current SSO member’s role, use the member ID endpoint below.

## List Members

```
GET /api/v1/workspaces/:id/members
```

## Change Member Role (Admin or Manager)

```
PATCH /api/v1/workspaces/:id/members/:userId
Content-Type: application/json

{
  "role": "workspace_manager"
}
```

Allowed roles: `viewer`, `workspace_manager` only. The workspace owner role (`admin` membership) is not assignable via this endpoint.

## Grant or Revoke System Admin (System Admin only)

```
PATCH /api/admin/users/:userId/system-admin
Content-Type: application/json

{
  "is_admin": true
}
```

Sets `users.is_admin` (installation-wide). Requires an authenticated system admin. The last system admin cannot demote themselves. Revoking also removes the Manager access that the role automatically gave this user since version 0.24.0. Older access may stay, and `manager_access_to_review` in the response lists those workspaces. The access of other users does not change. See [system access](roles.md).

## Remove Member (Admin or Manager)

```
DELETE /api/v1/workspaces/:id/members/:userId
```

## Accept Invitation (Public)

Cookie-session clients must `GET /api/csrf-token` and send the JSON
`csrfToken` as `X-CSRF-Token`. Do not copy the cookie. Cookie names are
`x-csrf-token` (default) or `__Host-psifi.x-csrf-token` (production +
Secure + no `SESSION_COOKIE_DOMAIN`). The cookie is an httpOnly HMAC, not
the header token. A missing header is 403 `EBADCSRFTOKEN`. The dashboard
already does this.

```
GET /api/csrf-token
```

Use the JSON `csrfToken` on the register and login POSTs below.

```
POST /auth/register
Content-Type: application/json
X-CSRF-Token: <csrfToken>

{
  "token": "invitation-token-here",
  "email": "user@company.com",
  "password": "NewSecurePassword123!",
  "first_name": "John",
  "last_name": "Doe"
}
```

## Login

```
POST /auth/login
Content-Type: application/json
X-CSRF-Token: <csrfToken>

{
  "email": "admin@company.com",
  "password": "YourPassword123!"
}
```

## Logout

```
POST /auth/logout
```

Logout does not require `X-CSRF-Token`.

## Password validation

A rejected password returns `400`. On invitation acceptance and password reset,
`error` gives the first failing rule and `details` lists every failing rule.
Invitation acceptance also returns `code: "VALIDATION_ERROR"`. Do not rely on
that field for password reset. Password *change*
(`POST /api/account/change-password`) returns only `error`, set to a single fixed
message listing the rules, with no `code` or `details`.

[Password requirements](../AUTHENTICATION.md#password-requirements) · [Authentication settings](administration.md)
