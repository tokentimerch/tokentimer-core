"use strict";

const assert = require("node:assert/strict");
const { randomBytes, randomUUID } = require("node:crypto");
const {
  releaseClient, loginReleaseUser, enrollReleaseTotp, seedReleaseUser, releasePassword,
} = require("./release-upgrade-identity.cjs");

const pendingInviteEmail = "pending-invite@example.test";

async function seedOwnership(client, baseUrl, admin, workspace) {
  const { session } = await loginReleaseUser(baseUrl, admin);
  const rename = await session.request(`/api/v1/workspaces/${workspace.workspace_id}`, "PATCH", { name: "Renamed installation workspace" });
  assert.equal(rename.status, 200, "Historical default rename failed");

  const manager = await seedReleaseUser(client, "manager-with-totp");
  const viewer = await seedReleaseUser(client, "viewer-with-totp-recovery");
  const former = await seedReleaseUser(client, "historically-deleted");
  const removable = await seedReleaseUser(client, "delete-after-migration");
  const outsiders = [await seedReleaseUser(client, "unrelated-owner"), await seedReleaseUser(client, "other-default-owner")];
  const privateWorkspaces = [];
  const competingWorkspaces = [];
  for (const owner of outsiders) {
    // Historical personal-default rows can share the old shared default name.
    const id = randomUUID();
    await client.query("INSERT INTO workspaces (id, name, created_by, is_personal_default) VALUES ($1, $2, $3, true)",
      [id, workspace.name, owner.id]);
    await client.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES ($1,$2,'admin')", [id, owner.id]);
    const { session: ownerSession } = await loginReleaseUser(baseUrl, owner);
    const competing = await ownerSession.request("/api/v1/workspaces", "POST", { name: workspace.name });
    assert.equal(competing.status, 201, "Could not create a second ordinary workspace with the old display name");
    competingWorkspaces.push(competing.body.id);
    privateWorkspaces.push(id);
  }

  for (const [account, role] of [[manager, "workspace_manager"], [viewer, "viewer"], [former, "viewer"], [removable, "viewer"]]) {
    const invited = await session.request(`/api/v1/workspaces/${workspace.workspace_id}/members`, "POST", { email: account.email, role });
    assert.equal(invited.status, 201, `Historical ${role} grant failed`);
  }
  const invited = await session.request(`/api/v1/workspaces/${workspace.workspace_id}/members`, "POST", {
    email: pendingInviteEmail, role: "viewer",
  });
  assert.equal(invited.status, 201, "Pending invitation creation failed");

  await enrollReleaseTotp(baseUrl, manager);
  await enrollReleaseTotp(baseUrl, viewer);

  // Use the same persisted token form as User.setResetTokenByUserId in v0.21.1.
  // Test the consumption/recovery endpoint without dispatching email.
  const issueReset = async account => {
    account.reset = randomBytes(32).toString("hex");
    await client.query("UPDATE users SET reset_token=$1, reset_token_expires=NOW()+interval '1 hour' WHERE id=$2",
      [account.reset, account.id]);
  };
  await issueReset(viewer);

  const legacy = randomUUID();
  // Explicit recovery case. Current workspace creation also writes an admin
  // membership, but 0.x retains a creator fallback for incomplete older data.
  await client.query("INSERT INTO workspaces (id,name,created_by) VALUES ($1,'Legacy creator recovery fixture',$2)", [legacy, outsiders[0].id]);
  const fixture = {
    shared: workspace.workspace_id, privateWorkspaces, competingWorkspaces, originalName: workspace.name,
    outsiders, manager, viewer, former, removable, legacy,
  };
  fixture.formerAuditId = await assertDeletion(client, baseUrl, fixture, former);
  await seedApprovalHistory(client, baseUrl, fixture);
  return fixture;
}

async function approvalHistory(client, jobIds) {
  return (await client.query(`SELECT id,status,requested_by_user_id,approved_by_user_id,approved_payload_hash
    FROM certificate_jobs WHERE id=ANY($1::uuid[]) ORDER BY id`, [jobIds])).rows;
}

async function seedApprovalHistory(client, baseUrl, fixture) {
  // Carry both pending and independently approved work forward. An 0.x
  // upgrade must preserve the recorded decision and its payload binding.
  const prefix = `/api/v1/workspaces/${fixture.competingWorkspaces[0]}`;
  const { session: requester } = await loginReleaseUser(baseUrl, fixture.outsiders[0]);
  const { session: approver } = await loginReleaseUser(baseUrl, fixture.manager);
  assert.equal((await requester.request(`${prefix}/members`, "POST", {
    email: fixture.manager.email, role: "workspace_manager",
  })).status, 201);
  assert.equal((await requester.request(`${prefix}/certops/settings`, "PUT", {
    certOpsRequireApprovalAlways: true, reason: "Historical approval continuity fixture",
  })).status, 200);
  const create = async () => {
    const result = await requester.request(`${prefix}/certops/jobs`, "POST", { operation: "noop", idempotencyKey: randomUUID() });
    assert.equal(result.status, 201);
    assert.equal(result.body?.job?.status, "pending_approval");
    return result.body.job.id;
  };
  const pending = await create();
  const approved = await create();
  const reason = { reason: "Historical independent approval" };
  assert.equal((await requester.request(`${prefix}/certops/jobs/${pending}/approve`, "POST", reason)).status, 403);
  assert.equal((await approver.request(`${prefix}/certops/jobs/${approved}/approve`, "POST", reason)).status, 200);
  fixture.approvalJobs = [pending, approved];
  fixture.approvalHistory = await approvalHistory(client, fixture.approvalJobs);
  assert.ok(fixture.approvalHistory.some(job => job.id === approved && job.approved_by_user_id === fixture.manager.id));
}

async function assertDeletion(client, baseUrl, fixture, account) {
  const { session, userId } = await loginReleaseUser(baseUrl, account);
  assert.equal(userId, account.id);
  const audit = await client.query(
    "SELECT id FROM audit_events WHERE actor_user_id=$1 AND action='LOGIN_SUCCESS' ORDER BY id DESC LIMIT 1", [userId],
  );
  assert.ok(audit.rows[0]?.id, "Expected attributable historical login");
  assert.equal((await session.request("/api/account", "DELETE")).status, 200, "Account deletion failed");
  assert.equal((await session.request("/api/session")).body?.loggedIn, false, "A deleted user's session stayed authorized");
  const reference = await client.query("SELECT actor_user_id, subject_user_id FROM audit_events WHERE id=$1", [audit.rows[0].id]);
  assert.deepEqual(reference.rows, [{ actor_user_id: null, subject_user_id: userId }], "Historical audit reference changed unexpectedly");
  await assertAnonymized(client, fixture, account);
  return audit.rows[0].id;
}

async function assertAnonymized(client, fixture, account) {
  const { rows } = await client.query(`
    SELECT display_name, email_verified, two_factor_enabled,
           EXISTS (SELECT 1 FROM workspace_memberships WHERE user_id=users.id) AS membership
      FROM users WHERE id=$1`, [account.id]);
  assert.deepEqual(rows, [{ display_name: "Deleted Account", email_verified: false, two_factor_enabled: false, membership: false }]);
  const shared = await client.query("SELECT id FROM workspaces WHERE id=$1", [fixture.shared]);
  assert.equal(shared.rowCount, 1, "Account deletion removed another owner's workspace");
}

async function assertOwnership(client, baseUrl, fixture, admin) {
  const { session: manager, userId } = await loginReleaseUser(baseUrl, fixture.manager);
  assert.equal(userId, fixture.manager.id);
  const managerAccess = await manager.request(`/api/v1/workspaces/${fixture.shared}`);
  assert.equal(managerAccess.status, 200);
  assert.equal(managerAccess.body?.role, "workspace_manager");
  for (const id of fixture.privateWorkspaces) {
    const denied = await manager.request(`/api/v1/workspaces/${id}`);
    assert.equal(denied.status, 403, "Manager crossed the workspace boundary");
  }
  const { session: viewer } = await loginReleaseUser(baseUrl, fixture.viewer);
  const reader = await viewer.request(`/api/v1/workspaces/${fixture.shared}`);
  assert.equal(reader.status, 200);
  assert.equal(reader.body?.role, "viewer");
  assert.equal((await viewer.request(`/api/v1/workspaces/${fixture.shared}`, "PATCH", { name: "Unauthorized rename" })).status, 403);
  const { session: outsider } = await loginReleaseUser(baseUrl, fixture.outsiders[0]);
  assert.equal((await outsider.request(`/api/v1/workspaces/${fixture.shared}`)).status, 403);
  const personal = await outsider.request(`/api/v1/workspaces/${fixture.privateWorkspaces[0]}`);
  assert.equal(personal.status, 200);
  assert.equal(personal.body?.is_personal_default, true);
  const legacy = await outsider.request(`/api/v1/workspaces/${fixture.legacy}`);
  assert.equal(legacy.status, 200, "0.x creator fallback no longer reaches the labeled recovery fixture");
  assert.equal(legacy.body?.role, "admin");
  // Core can grant the system admin a separate manager membership at login.
  // The recovery case is the creator's missing explicit membership.
  const legacyMembership = await client.query("SELECT 1 FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",
    [fixture.legacy, fixture.outsiders[0].id]);
  assert.equal(legacyMembership.rowCount, 0, "The legacy creator-only fixture unexpectedly gained an explicit membership");
  const candidates = await client.query("SELECT name,is_personal_default FROM workspaces WHERE id=ANY($1::uuid[])",
    [fixture.competingWorkspaces]);
  assert.equal(candidates.rowCount, 2);
  assert.ok(candidates.rows.every(row => row.name === fixture.originalName && row.is_personal_default === false));
  assert.deepEqual(await approvalHistory(client, fixture.approvalJobs), fixture.approvalHistory, "Historical approval state changed");
  const { session: recoveryAdmin } = await loginReleaseUser(baseUrl, admin);
  const invitations = await recoveryAdmin.request(`/api/v1/workspaces/${fixture.shared}/invitations`);
  assert.equal(invitations.status, 200);
  assert.ok(invitations.body?.items?.some(invite => invite.email === pendingInviteEmail), "Historical pending invitation disappeared");
  assert.equal((await recoveryAdmin.request("/api/account", "DELETE")).status, 409, "Sole system admin deletion was allowed");
  await assertAnonymized(client, fixture, fixture.former);
  assert.deepEqual((await client.query("SELECT actor_user_id, subject_user_id FROM audit_events WHERE id=$1", [fixture.formerAuditId])).rows,
    [{ actor_user_id: null, subject_user_id: fixture.former.id }]);
  return { manager, admin: recoveryAdmin };
}

async function assertTotpRecovery(baseUrl, account) {
  const anonymous = releaseClient(baseUrl);
  await anonymous.refreshCsrf();
  const newPassword = releasePassword();
  const request = { token: account.reset, newPassword, resetTwoFactor: true };
  assert.equal((await anonymous.request("/auth/reset-password", "POST", request)).status, 200, "Historical reset token failed");
  assert.equal((await anonymous.request("/auth/reset-password", "POST", request)).status, 400, "Reset token replay succeeded");
  const { userId } = await loginReleaseUser(baseUrl, { email: account.email, password: newPassword });
  assert.equal(userId, account.id, "2FA recovery changed the account");
}

module.exports = { seedOwnership, assertOwnership, assertDeletion, assertTotpRecovery };
