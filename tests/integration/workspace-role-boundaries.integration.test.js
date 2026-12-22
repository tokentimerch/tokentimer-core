"use strict";

// Characterizes who can do what in a workspace through the real API and
// database. A failure means effective access changed: check that the change is
// intended, then update docs/authentication/roles.md with this file.

const crypto = require("node:crypto");
const { expect, request, TestUtils } = require("./setup");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";

describe("Workspace role boundaries (real API and database)", function () {
  this.timeout(60000);

  const users = {};
  const workspaceId = crypto.randomUUID();
  const root = `/api/v1/workspaces/${workspaceId}`;

  const call = (actor, method, path, body) => {
    const pending = request(BASE)[method](path).set("Cookie", users[actor].cookie);
    return body === undefined ? pending : pending.send(body);
  };

  const createWorkspace = (id, creator) =>
    TestUtils.execQuery(
      "INSERT INTO workspaces (id, name, created_by, plan) VALUES ($1, 'Role boundaries', $2, 'oss')",
      [id, users[creator].id],
    );

  const addMember = (id, user, role) =>
    TestUtils.execQuery(
      "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1, $2, $3)",
      [id, users[user].id, role],
    );

  const roleOf = async (id, user) => {
    const { rows } = await TestUtils.execQuery(
      "SELECT role FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
      [id, users[user].id],
    );
    return rows[0]?.role ?? null;
  };

  const createPendingJob = async (requester) => {
    const { rows } = await TestUtils.execQuery(
      `INSERT INTO certificate_jobs (workspace_id, operation, status, requested_by_user_id)
       VALUES ($1, 'noop', 'pending_approval', $2) RETURNING id`,
      [workspaceId, users[requester].id],
    );
    return `${root}/certops/jobs/${rows[0].id}`;
  };

  before(async () => {
    for (const name of ["admin", "manager", "otherManager", "viewer", "outsider"]) {
      users[name] = await TestUtils.createAuthenticatedUser();
    }
    await createWorkspace(workspaceId, "admin");
    await addMember(workspaceId, "admin", "admin");
    await addMember(workspaceId, "manager", "workspace_manager");
    await addMember(workspaceId, "otherManager", "workspace_manager");
    await addMember(workspaceId, "viewer", "viewer");
  });

  after(async () => {
    const ids = Object.values(users).map((user) => user.id);
    if (ids.length === 0) return;
    await TestUtils.execQuery(
      `DELETE FROM audit_events
        WHERE actor_user_id = ANY($1::int[]) OR subject_user_id = ANY($1::int[])
           OR workspace_id IN (SELECT id FROM workspaces WHERE created_by = ANY($1::int[]))`,
      [ids],
    );
    await TestUtils.execQuery("DELETE FROM workspaces WHERE created_by = ANY($1::int[])", [ids]);
    await TestUtils.execQuery("DELETE FROM users WHERE id = ANY($1::int[])", [ids]);
  });

  const token = {
    name: "Role boundary token",
    type: "api_key",
    category: "key_secret",
    expiresAt: "2099-01-01",
    workspace_id: workspaceId,
  };
  const cases = [
    // action, method, path, body, admin, manager, viewer
    ["read the workspace", "get", root, undefined, 200, 200, 200],
    ["list members", "get", `${root}/members`, undefined, 200, 200, 200],
    ["list certificate jobs", "get", `${root}/certops/jobs`, undefined, 200, 200, 200],
    ["read the redacted audit feed", "get", `/api/v1/audit?workspace_id=${workspaceId}`, undefined, 200, 200, 200],
    ["read the full workspace audit", "get", `${root}/audit-events`, undefined, 200, 200, 403],
    ["create a token", "post", "/api/tokens", token, 201, 201, 403],
    ["change alert settings", "put", `${root}/alert-settings`, { weekly_digest_day: 2 }, 200, 200, 403],
    ["rename the workspace", "patch", root, { name: "Role boundaries" }, 200, 403, 403],
  ];

  for (const [action, method, path, body, admin, manager, viewer] of cases) {
    it(`${action}: admin ${admin}, manager ${manager}, viewer ${viewer}, other workspace 403`, async () => {
      const expected = { admin, manager, viewer, outsider: 403 };
      for (const [actor, status] of Object.entries(expected)) {
        const response = await call(actor, method, path, body);
        expect(response.status, `${actor}: ${JSON.stringify(response.body)}`).to.equal(status);
      }
    });
  }

  it("returns no tokens to a user who asks for another workspace", async () => {
    const response = await call("outsider", "get", `/api/tokens?workspace_id=${workspaceId}`);
    expect(response.status).to.equal(200);
    expect(response.body.items).to.deep.equal([]);
  });

  it("lets nobody grant the admin role through member endpoints", async () => {
    for (const actor of ["admin", "manager"]) {
      const invited = await call(actor, "post", `${root}/members`, {
        email: users.outsider.email,
        role: "admin",
      });
      expect(invited.status, JSON.stringify(invited.body)).to.equal(403);
      const promoted = await call(actor, "patch", `${root}/members/${users.viewer.id}`, {
        role: "admin",
      });
      expect(promoted.status, JSON.stringify(promoted.body)).to.be.oneOf([400, 403]);
    }
    expect(await roleOf(workspaceId, "outsider")).to.equal(null);
    expect(await roleOf(workspaceId, "viewer")).to.equal("viewer");
  });

  it("refuses approval by the requester, whether manager or admin", async () => {
    for (const requester of ["manager", "admin"]) {
      const job = await createPendingJob(requester);
      const response = await call(requester, "post", `${job}/approve`, {});
      expect(response.status, JSON.stringify(response.body)).to.equal(403);
      expect(response.body.code).to.equal("CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN");
    }
  });

  it("accepts approval by another manager, not by a viewer or another workspace", async () => {
    const job = await createPendingJob("manager");
    for (const actor of ["viewer", "outsider"]) {
      expect((await call(actor, "post", `${job}/approve`, {})).status).to.equal(403);
      expect((await call(actor, "post", `${job}/reject`, {})).status).to.equal(403);
    }
    const approved = await call("otherManager", "post", `${job}/approve`, {});
    expect(approved.status, JSON.stringify(approved.body)).to.equal(200);
  });

  it("lets a requester withdraw their own pending job", async () => {
    const job = await createPendingJob("manager");
    const response = await call("manager", "post", `${job}/reject`, {});
    expect(response.status, JSON.stringify(response.body)).to.equal(200);
  });

  it("treats a creator without membership as admin on workspace routes only", async () => {
    const id = crypto.randomUUID();
    await createWorkspace(id, "outsider");

    const opened = await call("outsider", "get", `/api/v1/workspaces/${id}`);
    expect(opened.status).to.equal(200);
    expect(opened.body.role).to.equal("admin");
    const renamed = await call("outsider", "patch", `/api/v1/workspaces/${id}`, { name: "Renamed" });
    expect(renamed.status).to.equal(200);

    // These checks read the membership itself.
    const listed = await call("outsider", "get", "/api/v1/workspaces?limit=100&offset=0");
    expect(listed.body.items.map((item) => item.id)).to.not.include(id);
    const created = await call("outsider", "post", "/api/tokens", { ...token, workspace_id: id });
    expect(created.status).to.equal(403);
    const deleted = await call("outsider", "delete", `/api/v1/workspaces/${id}`);
    expect(deleted.status).to.equal(403);
  });

  it("gives a system administrator manager access to workspaces that exist at sign-in", async () => {
    const account = await TestUtils.createVerifiedTestUser();
    users.systemAdmin = account;
    await TestUtils.execQuery("UPDATE users SET is_admin = TRUE, is_admin_manual = TRUE WHERE id = $1", [
      account.id,
    ]);
    const session = await TestUtils.loginTestUser(account.email, account.password);
    users.systemAdmin = { ...account, cookie: session.cookie };

    expect(await roleOf(workspaceId, "systemAdmin")).to.equal("workspace_manager");
    const renamed = await call("systemAdmin", "patch", root, { name: "Renamed" });
    expect(renamed.status).to.equal(403);
    const deleted = await call("systemAdmin", "delete", root);
    expect(deleted.status).to.equal(403);

    // The system administrator flag alone opens no workspace.
    const laterId = crypto.randomUUID();
    await createWorkspace(laterId, "admin");
    const opened = await call("systemAdmin", "get", `/api/v1/workspaces/${laterId}`);
    expect(opened.status).to.equal(403);
  });
});
