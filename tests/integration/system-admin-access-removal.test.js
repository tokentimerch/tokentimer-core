"use strict";

const crypto = require("node:crypto");
const { TestUtils, request, expect } = require("./test-server");
const { ensureSystemAdminWorkspaceAccess } = require("../../apps/api/services/systemAdmin");
const { runReport } = require("../../apps/api/scripts/former-system-admin-access");
const { recoverWorkspaceAdmin } = require("../../apps/api/scripts/recover-workspace-admin");
const { pool } = require("../../apps/api/db/database");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";
const PASSWORD = "SecureTest123!@#";

describe("Workspace access after system admin removal", () => {
  let admin;
  let adminCookie;
  let owner;
  let person;

  async function signIn(user) {
    const session = await TestUtils.loginTestUser(user.email, PASSWORD);
    expect(session.cookie, "sign-in failed").to.be.ok;
    return session.cookie;
  }

  async function createWorkspace(members = []) {
    const id = crypto.randomUUID();
    await TestUtils.execQuery(
      "INSERT INTO workspaces (id, name, plan, created_by) VALUES ($1, $2, 'oss', $3)",
      [id, `Access workspace ${id.slice(0, 8)}`, owner.id],
    );
    for (const [user, role] of [[owner, "admin"], ...members]) await join(id, user, role);
    return id;
  }

  const join = (id, user, role) => TestUtils.execQuery(
    "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, $3)",
    [user.id, id, role],
  );

  const setSystemAdmin = (user, isAdmin) => request(BASE)
    .patch(`/api/admin/users/${user.id}/system-admin`)
    .set("Cookie", adminCookie)
    .send({ is_admin: isAdmin })
    .expect(200);

  async function roleIn(id, user = person) {
    const { rows } = await TestUtils.execQuery(
      "SELECT role FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
      [id, user.id],
    );
    return rows[0]?.role || null;
  }

  async function auditEvents(action, id = null) {
    const { rows } = await TestUtils.execQuery(
      `SELECT actor_user_id, metadata FROM audit_events
        WHERE subject_user_id = $1 AND action = $2 AND workspace_id IS NOT DISTINCT FROM $3
        ORDER BY id`,
      [person.id, action, id],
    );
    return rows;
  }

  before(async () => {
    admin = await TestUtils.createVerifiedTestUser();
    await TestUtils.execQuery(
      "UPDATE users SET is_admin = TRUE, is_admin_manual = TRUE WHERE id = $1", [admin.id]);
    adminCookie = await signIn(admin);
  });

  beforeEach(async () => {
    owner = await TestUtils.createVerifiedTestUser();
    person = await TestUtils.createVerifiedTestUser();
  });

  it("removes created access, restores viewers and leaves other memberships alone", async () => {
    const added = await createWorkspace();
    const viewer = await createWorkspace([[person, "viewer"]]);
    const manager = await createWorkspace([[person, "workspace_manager"]]);
    const owned = await createWorkspace();
    await TestUtils.execQuery("DELETE FROM workspace_memberships WHERE workspace_id = $1", [owned]);
    await join(owned, person, "admin");

    await setSystemAdmin(person, true);
    for (const id of [added, viewer, manager]) {
      expect(await roleIn(id)).to.equal("workspace_manager");
    }
    await setSystemAdmin(person, false);

    expect(await roleIn(added)).to.equal(null);
    expect(await roleIn(viewer)).to.equal("viewer");
    expect(await roleIn(manager)).to.equal("workspace_manager");
    expect(await roleIn(owned)).to.equal("admin");
    expect(await roleIn(added, owner)).to.equal("admin");
    expect(await auditEvents("MEMBER_REMOVED", added)).to.deep.equal([{
      actor_user_id: admin.id,
      metadata: { removed_role: "workspace_manager", reason: "system_admin_revoked" },
    }]);
    expect(await auditEvents("MEMBER_ROLE_CHANGED", viewer)).to.deep.equal([{
      actor_user_id: admin.id,
      metadata: { role: "viewer", previous_role: "workspace_manager", reason: "system_admin_revoked" },
    }]);
  });

  it("removes access added at a later sign-in", async () => {
    await setSystemAdmin(person, true);
    const later = await createWorkspace();
    await signIn(person);
    expect(await roleIn(later)).to.equal("workspace_manager");

    await setSystemAdmin(person, false);
    expect(await roleIn(later)).to.equal(null);
    await signIn(person);
    expect(await roleIn(later)).to.equal(null);
  });

  it("keeps a role that a workspace owner gives or confirms", async () => {
    const [byEmail, confirmed, lowered] = [
      await createWorkspace(), await createWorkspace(), await createWorkspace()];
    await setSystemAdmin(person, true);
    const ownerCookie = await signIn(owner);
    await request(BASE).post(`/api/v1/workspaces/${byEmail}/members`)
      .set("Cookie", ownerCookie).send({ email: person.email, role: "workspace_manager" }).expect(201);
    for (const [id, role] of [[confirmed, "workspace_manager"], [lowered, "viewer"]]) {
      await request(BASE).patch(`/api/v1/workspaces/${id}/members/${person.id}`)
        .set("Cookie", ownerCookie).send({ role }).expect(200);
    }
    await signIn(person);
    expect(await roleIn(lowered)).to.equal("workspace_manager");

    await setSystemAdmin(person, false);
    expect(await roleIn(byEmail)).to.equal("workspace_manager");
    expect(await roleIn(confirmed)).to.equal("workspace_manager");
    expect(await roleIn(lowered)).to.equal("viewer");
    expect(await auditEvents("MEMBER_ROLE_CHANGED", confirmed)).to.deep.equal([{
      actor_user_id: owner.id,
      metadata: {
        role: "workspace_manager", previous_role: "workspace_manager", reason: "system_admin_access_confirmed",
      },
    }]);
    const [, revoked] = await auditEvents("SYSTEM_ADMIN_CHANGED");
    expect(revoked.metadata.workspaces_to_review).to.equal(0);
  });

  it("gives nothing to a person without the role", async () => {
    const [other, viewer] = [await createWorkspace(), await createWorkspace([[person, "viewer"]])];
    expect(await ensureSystemAdminWorkspaceAccess(pool, person.id)).to.deep.equal({ applied: 0 });
    await signIn(person);
    expect(await roleIn(other)).to.equal(null);
    expect(await roleIn(viewer)).to.equal("viewer");
  });

  it("keeps the role of an invitation accepted while a system admin", async () => {
    const [manager, viewer] = [await createWorkspace(), await createWorkspace()];
    await setSystemAdmin(person, true);
    for (const [id, role] of [[manager, "workspace_manager"], [viewer, "viewer"]]) {
      await TestUtils.execQuery(
        `INSERT INTO workspace_invitations (id, workspace_id, email, role, invited_by, token)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [crypto.randomUUID(), id, person.email, role, owner.id, crypto.randomBytes(32).toString("hex")],
      );
    }
    await signIn(person);

    await setSystemAdmin(person, false);
    expect(await roleIn(manager)).to.equal("workspace_manager");
    expect(await roleIn(viewer)).to.equal("viewer");
  });

  it("keeps an owner chosen with the recovery command", async () => {
    const [added, raised] = [await createWorkspace(), await createWorkspace([[person, "viewer"]])];
    await setSystemAdmin(person, true);
    for (const id of [added, raised]) {
      await TestUtils.execQuery(
        "UPDATE workspace_memberships SET role = 'viewer' WHERE workspace_id = $1 AND user_id = $2", [id, owner.id]);
      await recoverWorkspaceAdmin(pool, { workspaceId: id, user: { id: person.id }, reason: "Owner left" });
    }

    await setSystemAdmin(person, false);
    for (const id of [added, raised]) expect(await roleIn(id)).to.equal("admin");
  });

  it("keeps and reports access of unknown origin", async () => {
    const [unknown, raised, accepted] = [
      await createWorkspace([[person, "workspace_manager"]]),
      await createWorkspace([[person, "workspace_manager"]]),
      await createWorkspace([[person, "workspace_manager"]])];
    for (const [id, role] of [[raised, "viewer"], [accepted, "workspace_manager"]]) {
      await TestUtils.execQuery(
        `INSERT INTO audit_events (actor_user_id, subject_user_id, action, target_type, workspace_id, metadata)
         VALUES ($1, $1, 'WORKSPACE_MEMBERSHIP_ACCEPTED', 'workspace', $2, $3)`,
        [person.id, id, { role }],
      );
    }
    await setSystemAdmin(person, true);
    await setSystemAdmin(person, false);
    for (const id of [unknown, raised, accepted]) {
      expect(await roleIn(id)).to.equal("workspace_manager");
    }

    const [, revoked] = await auditEvents("SYSTEM_ADMIN_CHANGED");
    expect(revoked.metadata).to.include({ is_admin: false, workspaces_to_review: 2 });
    const report = await runReport(pool);
    const entry = report.former_system_admins.find((item) => item.user_id === person.id);
    expect(entry.workspaces).to.have.deep.members([
      { workspace_id: unknown, source: "manual", source_provider_slug: null, last_recorded_role: null },
      { workspace_id: raised, source: "manual", source_provider_slug: null, last_recorded_role: "viewer" },
    ]);
    expect(JSON.stringify(report)).not.to.include(person.email);
  });

  it("reports added access that an earlier version left when it removed the role", async () => {
    const [added, raised] = [await createWorkspace(), await createWorkspace([[person, "viewer"]])];
    await setSystemAdmin(person, true);
    await TestUtils.execQuery(
      "UPDATE users SET is_admin = FALSE, is_admin_manual = FALSE WHERE id = $1", [person.id]);

    const report = await runReport(pool);
    const entry = report.former_system_admins.find((item) => item.user_id === person.id);
    expect(entry?.workspaces.map((item) => item.workspace_id)).to.include.members([added, raised]);
  });

  it("adds nothing when a sign-in overlaps the removal", async () => {
    const id = await createWorkspace();
    await setSystemAdmin(person, true);
    const demotion = await pool.connect();
    let signInAccess;
    try {
      await demotion.query("BEGIN");
      await demotion.query(
        "UPDATE users SET is_admin = FALSE, is_admin_manual = FALSE WHERE id = $1", [person.id]);
      await demotion.query("DELETE FROM workspace_memberships WHERE user_id = $1 AND workspace_id = $2", [person.id, id]);
      signInAccess = ensureSystemAdminWorkspaceAccess(pool, person.id);
      await new Promise((resolve) => setTimeout(resolve, 200));
      await demotion.query("COMMIT");
    } finally {
      demotion.release();
    }
    expect(await signInAccess).to.deep.equal({ applied: 0 });
    expect(await roleIn(id)).to.equal(null);
  });

  it("waits for a member change that keeps the access", async () => {
    const id = await createWorkspace();
    await setSystemAdmin(person, true);
    const change = await pool.connect();
    let removal;
    try {
      await change.query("BEGIN");
      await change.query(
        "SELECT role FROM workspace_memberships WHERE user_id = $1 AND workspace_id = $2 FOR UPDATE", [person.id, id]);
      removal = setSystemAdmin(person, false).then((response) => response);
      let waiting = false;
      for (let attempt = 0; attempt < 100 && !waiting; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 50));
        waiting = (await pool.query(
          `SELECT 1 FROM pg_stat_activity
            WHERE datname = current_database() AND wait_event_type = 'Lock'
              AND query LIKE 'DELETE FROM workspace_memberships%'`)).rowCount > 0;
      }
      expect(waiting, "the removal must wait for the member change").to.equal(true);
      await change.query(
        "UPDATE workspace_memberships SET role = 'workspace_manager' WHERE user_id = $1 AND workspace_id = $2", [person.id, id]);
      await change.query(
        `INSERT INTO audit_events (actor_user_id, subject_user_id, action, target_type, workspace_id, metadata)
         VALUES ($1, $2, 'MEMBER_ROLE_CHANGED', 'user', $3, '{"role": "workspace_manager"}')`, [owner.id, person.id, id]);
      await change.query("COMMIT");
    } finally {
      change.release();
    }
    await removal;
    expect(await roleIn(id)).to.equal("workspace_manager");
  });
});
