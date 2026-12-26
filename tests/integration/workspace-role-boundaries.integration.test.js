"use strict";

// Characterizes who can do what in a workspace through the real API and
// database. A failure means effective access changed: check that the change is
// intended, then update docs/authentication/roles.md with this file.

const crypto = require("node:crypto");
const { Pool } = require("pg");
const { expect, request, TestUtils } = require("./setup");
const { approveJob, requestApprovalReview } = require("../../apps/api/services/certops/jobApprovals");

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
    for (const name of ["admin", "manager", "otherManager", "viewer", "member", "outsider"]) {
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
  const newContact = () => ({
    first_name: "Role",
    last_name: "Boundary",
    details: { email: `${crypto.randomUUID()}@example.com` },
  });
  const newInvitation = () => ({ email: `${crypto.randomUUID()}@example.com`, role: "viewer" });
  const emergencyException = () => ({
    expectedAuthorizationRevision: 1,
    policy: {
      method: "reload",
      disruptive: true,
      requiresApproval: true,
      timezone: "UTC",
      windows: [],
      blackouts: [],
      validUntil: null,
      emergency: {
        start: new Date().toISOString(),
        end: new Date(Date.now() + 3600000).toISOString(),
        reference: "change-1",
      },
    },
  });
  const group = `${root}/certops/distribution-groups/${crypto.randomUUID()}`;
  const consumer = `${group}/consumers/${crypto.randomUUID()}`;
  const exportPath = `/api/account/export-audit?scope=workspace&workspace_id=${workspaceId}&format=json`;
  it("uses current membership for workspace audit downloads", async () => {
    const id = crypto.randomUUID();
    await createWorkspace(id, "admin");
    await addMember(id, "admin", "viewer");
    await addMember(id, "manager", "workspace_manager");
    for (const format of ["json", "csv"]) {
      const path = `/api/account/export-audit?scope=workspace&workspace_id=${id}&format=${format}`;
      await call("admin", "get", path).expect(403);
      await call("manager", "get", path).expect(200);
    }
  });

  // Statuses are for the workspace owner, a manager and a viewer. A 400, 404 or
  // 422 means the role check passed and the incomplete request was then refused.
  const cases = [
    ["read the workspace", "get", root, undefined, 200, 200, 200],
    ["list members", "get", `${root}/members`, undefined, 200, 200, 200],
    ["list contacts", "get", `${root}/contacts`, undefined, 200, 200, 200],
    ["list certificates", "get", `${root}/certops/certificates`, undefined, 200, 200, 200],
    ["list certificate jobs", "get", `${root}/certops/jobs`, undefined, 200, 200, 200],
    ["read the redacted audit feed", "get", `/api/v1/audit?workspace_id=${workspaceId}`, undefined, 200, 200, 200],
    ["read the full workspace audit", "get", `${root}/audit-events`, undefined, 200, 200, 403],
    ["export the workspace audit", "get", exportPath, undefined, 200, 200, 403],
    ["create a token", "post", "/api/tokens", token, 201, 201, 403],
    ["create a contact", "post", `${root}/contacts`, newContact, 201, 201, 403],
    ["add a domain", "post", `${root}/domains`, {}, 400, 400, 403],
    ["change alert settings", "put", `${root}/alert-settings`, { weekly_digest_day: 2 }, 200, 200, 403],
    ["invite a member", "post", `${root}/members`, newInvitation, 201, 201, 403],
    ["request a certificate job", "post", `${root}/certops/jobs`, {}, 400, 400, 403],
    ["list issuers", "get", `${root}/certops/issuers`, undefined, 200, 200, 403],
    ["list renewal profiles", "get", `${root}/certops/profiles`, undefined, 200, 200, 403],
    ["list machine tokens", "get", `${root}/certops/tokens`, undefined, 200, 200, 403],
    ["list automation tokens", "get", `${root}/automation-tokens`, undefined, 200, 200, 403],
    ["rename the workspace", "patch", root, { name: "Role boundaries" }, 200, 403, 403],
    [
      "change Job approval",
      "put",
      `${root}/certops/settings`,
      { certOpsRequireApprovalAlways: false },
      200,
      403,
      403,
    ],
    ["pause certificate operations", "put", `${root}/certops/settings`, { certOpsPaused: false }, 200, 403, 403],
    ["list trust anchors", "get", `${root}/certops/trust-anchors`, undefined, 200, 403, 403],
    ["request exact-version cleanup", "post", `${group}/cleanups`, {}, 422, 403, 403],
    ["grant an emergency exception", "post", `${consumer}/emergency`, emergencyException, 404, 403, 403],
    ["register a diagnostic agent", "post", `${root}/certops/agents/diagnostic-bootstrap`, {}, 400, 403, 403],
    ["move assets between contact groups", "post", `${root}/tokens/reassign-contact-group`, {}, 400, 403, 403],
  ];

  for (const [action, method, path, body, admin, manager, viewer] of cases) {
    it(`${action}: admin ${admin}, manager ${manager}, viewer ${viewer}, other workspace refused`, async () => {
      const payload = () => (typeof body === "function" ? body() : body);
      for (const [actor, status] of Object.entries({ admin, manager, viewer })) {
        const response = await call(actor, method, path, payload());
        expect(response.status, `${actor}: ${JSON.stringify(response.body)}`).to.equal(status);
      }
      // Certificate settings answer 404 so that the workspace stays hidden.
      const refused = await call("outsider", method, path, payload());
      expect(refused.status).to.equal(path.endsWith("/certops/settings") ? 404 : 403);
    });
  }

  it("returns no tokens to a user who asks for another workspace", async () => {
    const response = await call("outsider", "get", `/api/tokens?workspace_id=${workspaceId}`);
    expect(response.status).to.equal(200);
    expect(response.body.items).to.deep.equal([]);
  });

  it("lets owners and managers switch members between viewer and manager and remove them", async () => {
    await addMember(workspaceId, "member", "viewer");
    const member = `${root}/members/${users.member.id}`;
    for (const actor of ["admin", "manager"]) {
      for (const role of ["workspace_manager", "viewer"]) {
        const changed = await call(actor, "patch", member, { role });
        expect(changed.status, JSON.stringify(changed.body)).to.equal(200);
        expect(await roleOf(workspaceId, "member")).to.equal(role);
      }
    }
    expect((await call("viewer", "patch", member, { role: "workspace_manager" })).status).to.equal(403);
    expect((await call("viewer", "delete", member)).status).to.equal(403);
    expect(await roleOf(workspaceId, "member")).to.equal("viewer");
    const removed = await call("manager", "delete", member);
    expect(removed.status, JSON.stringify(removed.body)).to.equal(204);
    expect(await roleOf(workspaceId, "member")).to.equal(null);
  });

  it("keeps the owner membership out of reach of a manager", async () => {
    const owner = `${root}/members/${users.admin.id}`;
    const changed = await call("manager", "patch", owner, { role: "viewer" });
    expect(changed.status, JSON.stringify(changed.body)).to.equal(403);
    const removed = await call("manager", "delete", owner);
    expect(removed.status, JSON.stringify(removed.body)).to.equal(403);
    expect(await roleOf(workspaceId, "admin")).to.equal("admin");
  });

  it("lets only the owner delete a workspace", async () => {
    const id = crypto.randomUUID();
    await createWorkspace(id, "admin");
    await addMember(id, "admin", "admin");
    await addMember(id, "manager", "workspace_manager");
    await addMember(id, "viewer", "viewer");
    for (const actor of ["manager", "viewer", "outsider"]) {
      expect((await call(actor, "delete", `/api/v1/workspaces/${id}`)).status).to.equal(403);
    }
    const deleted = await call("admin", "delete", `/api/v1/workspaces/${id}`);
    expect(deleted.status, JSON.stringify(deleted.body)).to.be.oneOf([200, 204]);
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

  it("refuses solo confirmation unless the installation enables it", async () => {
    for (const requester of ["manager", "admin"]) {
      const job = await createPendingJob(requester);
      const response = await call(requester, "post", `${job}/approve`, { soloConfirm: true });
      expect(response.status, JSON.stringify(response.body)).to.equal(403);
      expect(response.body.code).to.equal("CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE");
    }
  });

  it("lets a manager or the owner confirm their own job only while Job approval is off", async () => {
    // The running API keeps the default setting, so the service gets the
    // self-hosted option directly and uses the real membership and job rows.
    const pool = new Pool({
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME || "tokentimer",
      user: process.env.DB_USER || "tokentimer",
      password: process.env.DB_PASSWORD || "password",
      max: 1,
    });
    const client = await pool.connect();
    const env = { CERTOPS_DISABLE_JOB_APPROVALS: "true" };
    const setJobApproval = (required) =>
      client.query("UPDATE workspaces SET certops_require_approval_always = $2 WHERE id = $1", [
        workspaceId,
        required,
      ]);
    const confirm = async (actor, requester) => {
      const jobId = (await createPendingJob(requester)).split("/").pop();
      const userId = users[actor].id;
      const review = await requestApprovalReview({ client, workspaceId, jobId, viewerUserId: userId, env });
      try {
        const decision = await approveJob({
          client,
          workspaceId,
          jobId,
          approverUserId: userId,
          soloConfirm: true,
          soloReviewHash: review.soloReview.reviewHash,
          env,
        });
        return decision.approvalAuthority;
      } catch (error) {
        return error.code;
      }
    };

    try {
      expect(await confirm("manager", "manager")).to.equal("solo_confirmation");
      expect(await confirm("admin", "admin")).to.equal("solo_confirmation");
      expect(await confirm("viewer", "viewer")).to.equal("CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE");
      expect(await confirm("outsider", "outsider")).to.equal("CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE");
      await setJobApproval(true);
      expect(await confirm("admin", "admin")).to.equal("CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE");
    } finally {
      await setJobApproval(false);
      client.release();
      await pool.end();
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

  it("accepts rejection by another manager", async () => {
    const job = await createPendingJob("manager");
    const rejected = await call("otherManager", "post", `${job}/reject`, {});
    expect(rejected.status, JSON.stringify(rejected.body)).to.equal(200);
  });

  it("refuses approval with a machine token", async () => {
    const created = await call("admin", "post", `${root}/certops/tokens`, {
      name: "Role boundary machine token",
      scopes: ["certops:read", "certops:jobs:read", "certops:events:write", "certops:evidence:write"],
    });
    expect(created.status, JSON.stringify(created.body)).to.equal(201);
    const plaintext = created.body.plaintextToken;
    expect(plaintext).to.be.a("string");

    const job = await createPendingJob("manager");
    for (const decision of ["approve", "reject"]) {
      const response = await request(BASE)
        .post(`${job}/${decision}`)
        .set("Authorization", `Bearer ${plaintext}`)
        .send({});
      expect(response.status, JSON.stringify(response.body)).to.equal(401);
    }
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
