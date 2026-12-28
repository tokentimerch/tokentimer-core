"use strict";

const crypto = require("node:crypto");
const { Client } = require("pg");
const { TestUtils, request, expect } = require("./test-server");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";
const PASSWORD = "SecureTest123!@#";

describe("Account deletion and workspaces shared with other people", () => {
  async function signIn(user) {
    const session = await TestUtils.loginTestUser(user.email, PASSWORD);
    expect(session.cookie, "sign-in failed").to.be.ok;
    return session.cookie;
  }

  function deleteAccount(cookie, query = {}) {
    return request(BASE).delete("/api/account").query(query).set("Cookie", cookie);
  }

  async function createWorkspace(creator, members = []) {
    const id = crypto.randomUUID();
    await TestUtils.execQuery(
      "INSERT INTO workspaces (id, name, plan, created_by) VALUES ($1, $2, 'oss', $3)",
      [id, `Shared workspace ${id.slice(0, 8)}`, creator.id],
    );
    for (const [user, role] of members) {
      await TestUtils.execQuery(
        "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, $3)",
        [user.id, id, role],
      );
    }
    return id;
  }

  async function readWorkspace(id) {
    const { rows } = await TestUtils.execQuery(
      `SELECT w.created_by,
              COALESCE(
                (SELECT JSONB_OBJECT_AGG(m.user_id, m.role)
                   FROM workspace_memberships m WHERE m.workspace_id = w.id),
                '{}'::jsonb) AS roles
         FROM workspaces w WHERE w.id = $1`,
      [id],
    );
    return rows[0] || null;
  }

  let creator;
  let colleague;
  beforeEach(async () => {
    creator = await TestUtils.createVerifiedTestUser();
    colleague = await TestUtils.createVerifiedTestUser();
  });

  it("disables only identifiable automatic owner contacts in surviving workspaces", async () => {
    const cookie = await signIn(creator);
    const created = await request(BASE)
      .post("/api/v1/workspaces")
      .set("Cookie", cookie)
      .send({ name: "Operations fixture" })
      .expect(201);
    const transferredId = created.body.id;
    const { ensureInitialWorkspaceForUser, DEFAULT_WORKSPACE_NAME } = require("../../apps/api/services/workspace");
    const previouslyNamed = await TestUtils.execQuery(
      "UPDATE workspaces SET name = 'Alternate workspace fixture' WHERE LOWER(TRIM(name)) = LOWER($1) RETURNING id",
      [DEFAULT_WORKSPACE_NAME],
    );
    await TestUtils.execQuery("DELETE FROM workspace_memberships WHERE user_id = $1", [creator.id]);
    try {
      await ensureInitialWorkspaceForUser(creator.id, creator.email, "Synthetic owner");
    } finally {
      await TestUtils.execQuery("UPDATE workspaces SET name = $2 WHERE id = ANY($1::uuid[])",
        [previouslyNamed.rows.map(({ id }) => id), DEFAULT_WORKSPACE_NAME]);
    }
    const seeded = await TestUtils.execQuery(
      `SELECT c.id, c.workspace_id, c.details->>'email' AS email, c.automatic_owner_user_id
         FROM workspace_contacts c JOIN workspaces w ON w.id = c.workspace_id
        WHERE w.created_by = $1
          AND (w.name = $3 OR w.id = $2)
        ORDER BY (w.id = $2) DESC`,
      [creator.id, transferredId, DEFAULT_WORKSPACE_NAME],
    );
    expect(seeded.rows).to.have.length(2);
    for (const contact of seeded.rows) {
      expect(contact.email).to.equal(creator.email);
      expect(contact.automatic_owner_user_id).to.equal(creator.id);
    }
    const [auto, personal] = seeded.rows;

    const edited = await request(BASE)
      .put(`/api/v1/workspaces/${personal.workspace_id}/contacts/${personal.id}`)
      .set("Cookie", cookie)
      .send({ first_name: "Manually edited", details: { email: creator.email } })
      .expect(200);
    expect(edited.body).to.not.have.property("automatic_owner_user_id");
    // The same automatic provenance must survive attribution reassignment.
    await TestUtils.execQuery("UPDATE workspace_contacts SET created_by = $2 WHERE id = $1", [auto.id, colleague.id]);
    await TestUtils.execQuery("DELETE FROM workspace_memberships WHERE workspace_id = ANY($1::uuid[])",
      [[transferredId, personal.workspace_id]]);
    await TestUtils.execQuery("UPDATE workspaces SET name = $2 WHERE id = $1",
      [personal.workspace_id, "Initial workspace fixture"]);
    for (const [workspace, role] of [[transferredId, "admin"], [personal.workspace_id, "admin"]]) {
      await TestUtils.execQuery(
        "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1, $2, $3)",
        [workspace, colleague.id, role],
      );
    }

    const exOwner = await createWorkspace(colleague, [[colleague, "admin"]]);
    const managerOnly = await createWorkspace(creator, [[colleague, "workspace_manager"]]);
    const insert = async (workspace, email, marker = creator.id) => {
      const { rows } = await TestUtils.execQuery(
        `INSERT INTO workspace_contacts
           (workspace_id, first_name, last_name, details, created_by, automatic_owner_user_id)
         VALUES ($1, 'Synthetic', 'Recipient', jsonb_build_object('email', $2::text), $3, $4)
         RETURNING id`,
        [workspace, email, creator.id, marker],
      );
      return rows[0].id;
    };
    const former = await insert(exOwner, creator.email);
    const withoutAdmin = await insert(managerOnly, creator.email);
    const legacy = await insert(exOwner, creator.email, null);
    const staleEmail = "previous-address@example.test";
    const stale = await insert(exOwner, staleEmail);
    const shared = await insert(exOwner, creator.email);
    const other = await insert(exOwner, colleague.email, colleague.id);
    const groups = [
      { id: "default_admin", email_contact_ids: [former, shared] },
      { id: "operations", email_contact_ids: [shared, legacy, other] },
    ];
    await TestUtils.execQuery(
      `INSERT INTO workspace_settings (workspace_id, contact_groups, default_contact_group_id)
       VALUES ($1, $2::jsonb, 'default_admin')
       ON CONFLICT (workspace_id) DO UPDATE SET contact_groups = EXCLUDED.contact_groups,
         default_contact_group_id = EXCLUDED.default_contact_group_id`,
      [exOwner, JSON.stringify(groups)],
    );
    const sent = await addSentAlert(transferredId);
    await TestUtils.execQuery(
      "UPDATE alert_delivery_log SET metadata = jsonb_build_object('recipient', $2::text) WHERE id = $1",
      [sent.logId, creator.email],
    );

    const guard = "automatic_contact_rollback_" + crypto.randomBytes(6).toString("hex");
    await TestUtils.execQuery(
      `ALTER TABLE users ADD CONSTRAINT ${guard}
          CHECK (id <> ${Number(creator.id)} OR email NOT LIKE 'deleted+%')`,
    );
    try {
      await deleteAccount(cookie).expect(500);
      const before = await TestUtils.execQuery(
        "SELECT details->>'email' AS email, automatic_owner_user_id FROM workspace_contacts WHERE id = $1",
        [auto.id],
      );
      expect(before.rows[0]).to.deep.equal({ email: creator.email, automatic_owner_user_id: creator.id });
      expect((await readWorkspace(transferredId)).created_by).to.equal(creator.id);
      await assertSentAlert(sent, creator.id);
    } finally {
      await TestUtils.execQuery(`ALTER TABLE users DROP CONSTRAINT ${guard}`);
    }

    await deleteAccount(cookie).expect(200);

    const { rows } = await TestUtils.execQuery(
      `SELECT id, details->>'email' AS email, automatic_owner_user_id
         FROM workspace_contacts
        WHERE id = ANY($1::uuid[])`,
      [[auto.id, personal.id, former, withoutAdmin, legacy, stale, shared, other]],
    );
    const contacts = new Map(rows.map(({ id, email, automatic_owner_user_id: owner }) => [id, { email, owner }]));
    for (const id of [auto.id, former, withoutAdmin]) {
      expect(contacts.get(id), id).to.deep.equal({ email: null, owner: null });
    }
    expect(contacts.get(personal.id)).to.deep.equal({ email: creator.email, owner: null });
    expect(contacts.get(legacy)).to.deep.equal({ email: creator.email, owner: null });
    expect(contacts.get(stale)).to.deep.equal({ email: staleEmail, owner: creator.id });
    expect(contacts.get(shared)).to.deep.equal({ email: creator.email, owner: creator.id });
    expect(contacts.get(other)).to.deep.equal({ email: colleague.email, owner: colleague.id });
    const settings = await TestUtils.execQuery("SELECT contact_groups FROM workspace_settings WHERE workspace_id = $1", [exOwner]);
    expect(settings.rows[0].contact_groups).to.deep.equal(groups);
    const delivery = await TestUtils.execQuery("SELECT metadata FROM alert_delivery_log WHERE id = $1", [sent.logId]);
    expect(delivery.rows[0].metadata.recipient).to.equal(creator.email);
    await assertSentAlert(sent, colleague.id);
  });



  it("deletes a workspace whose creator is its only member", async () => {
    const own = await createWorkspace(creator, [[creator, "admin"]]);

    await deleteAccount(await signIn(creator)).expect(200);

    expect(await readWorkspace(own)).to.equal(null);
  });

  it("keeps a workspace whose only member is someone else and hands it to its admin", async () => {
    const shared = await createWorkspace(creator, [[colleague, "admin"]]);

    await deleteAccount(await signIn(creator)).expect(200);

    expect(await readWorkspace(shared)).to.deep.equal({
      created_by: colleague.id,
      roles: { [colleague.id]: "admin" },
    });
    await request(BASE)
      .get(`/api/v1/workspaces/${shared}/members`)
      .set("Cookie", await signIn(colleague))
      .expect(200);
  });

  it("hands a workspace to its admin when the creator has a weaker role", async () => {
    const shared = await createWorkspace(creator, [
      [creator, "viewer"],
      [colleague, "admin"],
    ]);

    await deleteAccount(await signIn(creator)).expect(200);

    expect(await readWorkspace(shared)).to.deep.equal({
      created_by: colleague.id,
      roles: { [colleague.id]: "admin" },
    });
  });

  it("revokes only the departing user's assistant connections across workspaces", async () => {
    const connections = require("../../apps/api/services/operator/connections");
    const first = await createWorkspace(creator, [[colleague, "workspace_manager"]]);
    const second = await createWorkspace(creator, [[creator, "viewer"], [colleague, "viewer"]]);
    const issue = (workspaceId, userId) => connections.createConnection({
      workspaceId, userId, name: "Test assistant", roleCeiling: "viewer",
      scopes: ["mcp:identity:read"], noExpiry: true,
    });
    const own = await issue(first, creator.id);
    const other = await issue(second, creator.id);
    const kept = await issue(first, colleague.id);
    const valid = async ({ plaintextCredential }) =>
      (await connections.authenticateCredential({ rawCredential: plaintextCredential })).valid;
    expect(await valid(own)).to.equal(true);
    expect(await valid(other)).to.equal(true);

    await deleteAccount(await signIn(creator)).expect(200);

    expect(await valid(own)).to.equal(false);
    expect(await valid(other)).to.equal(false);
    expect(await valid(kept)).to.equal(true);
    const { rows } = await TestUtils.execQuery(
      "SELECT id, workspace_id, status, revoked_at, revoked_by FROM operator_connections WHERE user_id = $1",
      [creator.id],
    );
    expect(rows).to.have.length(2);
    for (const row of rows) {
      expect(row.status).to.equal("revoked");
      expect(row.revoked_at).to.be.ok;
      expect(row.revoked_by).to.equal(creator.id);
      const audit = await TestUtils.execQuery(
        `SELECT metadata FROM audit_events
          WHERE action = 'OPERATOR_CONNECTION_REVOKED' AND workspace_id = $1
            AND subject_user_id = $2 AND metadata->>'connection_id' = $3`,
        [row.workspace_id, creator.id, row.id],
      );
      expect(audit.rows).to.have.length(1);
      expect(audit.rows[0].metadata.reason).to.equal("account_deleted");
    }
  });

  it("orders simultaneous account and workspace deletion before revoking connections", async () => {
    const workspaceId = await createWorkspace(colleague, [[colleague, "admin"], [creator, "viewer"]]);
    const { connection } = await require("../../apps/api/services/operator/connections").createConnection({
      workspaceId, userId: creator.id, name: "Local assistant",
      roleCeiling: "viewer", scopes: ["mcp:certs:read"],
    });
    const cookie = await signIn(creator);
    const adminCookie = await signIn(colleague);
    const gate = new Client({
      host: process.env.DB_HOST || "localhost", port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME || "tokentimer", user: process.env.DB_USER || "tokentimer",
      password: process.env.DB_PASSWORD || "password", ssl: false,
    });
    await gate.connect();
    try {
      await gate.query("BEGIN");
      await gate.query("SELECT 1 FROM workspaces WHERE id = $1 FOR UPDATE", [workspaceId]);
      const deletion = deleteAccount(cookie).then(response => response);
      await waitForBlockedRequest(gate);
      // The workspace delete must still be able to cascade to this row.
      await gate.query("SELECT 1 FROM operator_connections WHERE id = $1 FOR UPDATE NOWAIT", [connection.id]);
      const workspaceDeletion = request(BASE).delete(`/api/v1/workspaces/${workspaceId}`)
        .set("Cookie", adminCookie).then(response => response);
      await gate.query("COMMIT");
      expect((await deletion).status).to.equal(200);
      expect((await workspaceDeletion).status).to.equal(204);
      expect(await readWorkspace(workspaceId)).to.equal(null);
    } finally {
      await gate.end();
    }
  });

  it("commits a workspace deletion audit only if the workspace was deleted", async () => {
    const workspaceId = await createWorkspace(creator, [[creator, "admin"]]);
    const cookie = await signIn(creator);
    const remove = () => request(BASE).delete(`/api/v1/workspaces/${workspaceId}`).set("Cookie", cookie);
    const audits = async () => (await TestUtils.execQuery(
      "SELECT 1 FROM audit_events WHERE action = 'WORKSPACE_DELETED' AND metadata->>'workspaceId' = $1",
      [workspaceId],
    )).rowCount;
    const guard = "workspace_guard_" + crypto.randomBytes(6).toString("hex");
    await TestUtils.execQuery(`CREATE TABLE ${guard} (workspace_id uuid REFERENCES workspaces(id))`);
    try {
      await TestUtils.execQuery(`INSERT INTO ${guard} VALUES ($1)`, [workspaceId]);
      await remove().expect(500);
      expect(await audits()).to.equal(0);
    } finally {
      await TestUtils.execQuery(`DROP TABLE ${guard}`);
    }
    await remove().expect(204);
    expect(await audits()).to.equal(1);
  });

  it("cancels only the departing account's pending assistant enrollments", async () => {
    const enrollments = require("../../apps/api/services/operator/enrollments");
    const first = await createWorkspace(creator, [[colleague, "workspace_manager"]]);
    const second = await createWorkspace(creator, [[creator, "viewer"], [colleague, "viewer"]]);
    const issue = async (workspaceId, userId, now) => {
      const { grant } = await enrollments.createGrant({
        workspaceId, userId, now, name: "Pending assistant", roleCeiling: "viewer",
        scopes: ["mcp:identity:read"],
      });
      return () => enrollments.getGrant({ workspaceId, grantId: grant.id });
    };
    const own = await issue(first, creator.id);
    const other = await issue(second, creator.id);
    const kept = await issue(first, colleague.id);
    const expired = await issue(first, creator.id, new Date(Date.now() - 20 * 60 * 1000));

    await deleteAccount(await signIn(creator)).expect(200);

    for (const read of [own, other]) {
      const grant = await read();
      expect(grant.status).to.equal("revoked");
      expect(grant.revokedAt).to.be.ok;
      expect(grant.revokedBy).to.equal(creator.id);
    }
    expect((await kept()).status).to.equal("pending");
    expect((await expired()).status).to.equal("revoked");
    const events = await TestUtils.execQuery(
      `SELECT workspace_id, target_type, metadata FROM audit_events
        WHERE action = 'OPERATOR_ENROLLMENT_REVOKED' AND subject_user_id = $1`,
      [creator.id],
    );
    expect(events.rows).to.have.deep.members([
      { workspace_id: first, target_type: "operator_enrollment",
        metadata: { enrollment_id: (await own()).id, reason: "account_deleted" } },
      { workspace_id: second, target_type: "operator_enrollment",
        metadata: { enrollment_id: (await other()).id, reason: "account_deleted" } },
    ]);
  });

  it("keeps the assistant enrollment when account deletion needs confirmation", async () => {
    const enrollments = require("../../apps/api/services/operator/enrollments");
    const workspaceId = await createWorkspace(creator, [[creator, "admin"], [colleague, "viewer"]]);
    const { grant } = await enrollments.createGrant({
      workspaceId, userId: creator.id, name: "Unconfirmed deletion", roleCeiling: "viewer",
      scopes: ["mcp:identity:read"],
    });

    await deleteAccount(await signIn(creator)).expect(409);

    const saved = await enrollments.getGrant({ workspaceId, grantId: grant.id });
    expect(saved.status).to.equal("pending");
    expect(saved.revokedAt).to.equal(null);
    expect(saved.revokedBy).to.equal(null);
    const audit = await TestUtils.execQuery(
      "SELECT 1 FROM audit_events WHERE action = 'OPERATOR_ENROLLMENT_REVOKED' AND metadata->>'enrollment_id' = $1",
      [grant.id],
    );
    expect(audit.rows).to.be.empty;
  });

  it("preserves a workspace with no members for administrator recovery", async () => {
    const empty = await createWorkspace(creator);
    await deleteAccount(await signIn(creator)).expect(200);
    const remaining = await readWorkspace(empty);
    expect(remaining.created_by).to.equal(creator.id);
    expect(remaining.roles).to.deep.equal({});
  });

  it("never makes a manager or viewer the creator of a workspace without an admin", async () => {
    const managed = await createWorkspace(creator, [[colleague, "workspace_manager"]]);
    const viewed = await createWorkspace(creator, [[colleague, "viewer"]]);

    await deleteAccount(await signIn(creator)).expect(200);

    expect(await readWorkspace(managed)).to.deep.equal({
      created_by: creator.id,
      roles: { [colleague.id]: "workspace_manager" },
    });
    expect(await readWorkspace(viewed)).to.deep.equal({
      created_by: creator.id,
      roles: { [colleague.id]: "viewer" },
    });
  });

  it("asks for confirmation, then deletes only the workspaces the person administers", async () => {
    const administered = await createWorkspace(creator, [
      [creator, "admin"],
      [colleague, "viewer"],
    ]);
    const createdOnly = await createWorkspace(creator, [[colleague, "admin"]]);
    const managedOnly = await createWorkspace(colleague, [
      [colleague, "admin"],
      [creator, "workspace_manager"],
    ]);
    const cookie = await signIn(creator);

    const refused = await deleteAccount(cookie).expect(409);
    expect(refused.body.code).to.equal("ONLY_ADMIN");
    expect(refused.body.error).to.include("Cancel account deletion to keep the listed workspaces.");
    expect(refused.body.workspaces.map((w) => w.id)).to.deep.equal([administered]);
    expect(await readWorkspace(administered)).to.not.equal(null);

    await deleteAccount(cookie, {
      force: 1, confirmed_workspace_id: administered, workspace_confirmation: refused.body.workspace_confirmation,
    }).expect(200);

    expect(await readWorkspace(administered)).to.equal(null);
    expect(await readWorkspace(createdOnly)).to.deep.equal({
      created_by: colleague.id,
      roles: { [colleague.id]: "admin" },
    });
    expect(await readWorkspace(managedOnly)).to.deep.equal({
      created_by: colleague.id,
      roles: { [colleague.id]: "admin" },
    });
  });

  it("requires the exact confirmed IDs, including from older clients", async () => {
    const shared = await createWorkspace(creator, [
      [creator, "admin"],
      [colleague, "viewer"],
    ]);
    const cookie = await signIn(creator);

    const { body: { workspace_confirmation } } = await deleteAccount(cookie).expect(409);
    expect(workspace_confirmation).to.match(/^[a-f0-9]{64}$/);
    for (const query of [
      { force: 1 },
      { force: 1, confirmed_workspace_id: shared },
      { force: 1, confirmed_workspace_id: shared, workspace_confirmation: "stale" },
      { confirmed_workspace_id: shared, workspace_confirmation },
    ]) {
      const stale = await deleteAccount(cookie, query).expect(409);
      expect(stale.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    }
    for (const ids of [undefined, "", crypto.randomUUID(), [shared, shared]]) {
      const query = { force: 1, workspace_confirmation };
      if (ids !== undefined) query.confirmed_workspace_id = ids;
      const refused = await deleteAccount(cookie, query).expect(409);
      expect(refused.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
      expect(refused.body.workspaces.map(({ id }) => id)).to.deep.equal([shared]);
      expect(await readWorkspace(shared)).to.not.equal(null);
    }

    await deleteAccount(cookie, { force: 1, confirmed_workspace_id: shared, workspace_confirmation }).expect(200);
  });

  it("asks again when another workspace becomes shared before confirmation", async () => {
    const shared = await createWorkspace(creator, [
      [creator, "admin"],
      [colleague, "viewer"],
    ]);
    const personal = await createWorkspace(creator, [[creator, "admin"]]);
    const cookie = await signIn(creator);
    const initial = await deleteAccount(cookie).expect(409);
    expect(initial.body.workspaces.map(({ id }) => id)).to.deep.equal([shared]);

    await TestUtils.execQuery(
      "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1, $2, 'viewer')",
      [personal, colleague.id],
    );
    const stale = await deleteAccount(cookie, {
      force: 1,
      confirmed_workspace_id: shared,
      workspace_confirmation: initial.body.workspace_confirmation,
    }).expect(409);
    expect(stale.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect(stale.body.workspaces.map(({ id }) => id)).to.have.members([shared, personal]);
    for (const id of [personal, shared]) {
      expect((await readWorkspace(id)).roles[creator.id]).to.equal("admin");
    }
    const fresh = await deleteAccount(cookie).expect(409);
    await deleteAccount(cookie, {
      force: 1,
      workspace_confirmation: fresh.body.workspace_confirmation,
      confirmed_workspace_id: [personal, shared],
    }).expect(200);
    expect(await readWorkspace(shared)).to.equal(null);
    expect(await readWorkspace(personal)).to.equal(null);
  });

  it("rejects an old confirmation when the workspace is no longer shared", async () => {
    const shared = await createWorkspace(creator, [
      [creator, "admin"],
      [colleague, "viewer"],
    ]);
    const cookie = await signIn(creator);
    const initial = await deleteAccount(cookie).expect(409);
    await TestUtils.execQuery(
      "DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
      [shared, colleague.id],
    );

    const stale = await deleteAccount(cookie, {
      force: 1,
      confirmed_workspace_id: shared,
      workspace_confirmation: initial.body.workspace_confirmation,
    }).expect(409);
    expect(stale.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect(stale.body.workspaces).to.deep.equal([]);
    expect(await readWorkspace(shared)).to.not.equal(null);
    await deleteAccount(cookie, { force: 1 }).expect(409);
    await deleteAccount(cookie).expect(200);
  });

  function membershipClient() {
    return new Client({
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME || "tokentimer",
      user: process.env.DB_USER || "tokentimer",
      password: process.env.DB_PASSWORD || "password",
    });
  }

  it("rejects a stale confirmation when an identically named workspace replaces another", async () => {
    const first = await createWorkspace(creator, [[creator, "admin"], [colleague, "viewer"]]);
    const next = await createWorkspace(creator, [[creator, "admin"]]);
    await TestUtils.execQuery(
      "UPDATE workspaces SET name = 'Shared' WHERE id IN ($1, $2)", [first, next],
    );
    const cookie = await signIn(creator);
    const initial = await deleteAccount(cookie).expect(409);
    expect(initial.body.workspaces).to.deep.equal([{ id: first, name: "Shared" }]);

    await TestUtils.execQuery(
      "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1, $2, 'viewer')",
      [next, colleague.id],
    );
    const expanded = await deleteAccount(cookie, {
      force: 1, confirmed_workspace_id: first, workspace_confirmation: initial.body.workspace_confirmation,
    }).expect(409);
    expect(expanded.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect(expanded.body.workspaces.map((w) => w.id)).to.have.members([first, next]);

    // The original confirmation still cannot apply to a different single workspace.
    await TestUtils.execQuery(
      "DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
      [first, colleague.id],
    );
    const changed = await deleteAccount(cookie, {
      force: 1, confirmed_workspace_id: first, workspace_confirmation: initial.body.workspace_confirmation,
    }).expect(409);
    expect(changed.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect(changed.body.workspaces).to.deep.equal([{ id: next, name: "Shared" }]);
    expect((await readWorkspace(first)).created_by).to.equal(creator.id);
    expect((await readWorkspace(next)).created_by).to.equal(creator.id);

    const fresh = await deleteAccount(cookie).expect(409);
    await deleteAccount(cookie, {
      force: 1, confirmed_workspace_id: next, workspace_confirmation: fresh.body.workspace_confirmation,
    }).expect(200);
    expect(await readWorkspace(first)).to.equal(null);
    expect(await readWorkspace(next)).to.equal(null);
  });

  it("waits for a concurrent departure and requires review even when the list becomes empty", async () => {
    const shared = await createWorkspace(creator, [[creator, "admin"], [colleague, "viewer"]]);
    const cookie = await signIn(creator);
    const initial = await deleteAccount(cookie).expect(409);
    const leaving = membershipClient();
    await leaving.connect();
    try {
      await leaving.query("BEGIN");
      await leaving.query(
        "DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
        [shared, colleague.id],
      );
      const deletion = deleteAccount(cookie, {
        force: 1, confirmed_workspace_id: shared, workspace_confirmation: initial.body.workspace_confirmation,
      }).then((response) => response);
      await waitForBlockedRequest(leaving);
      await leaving.query("COMMIT");
      const changed = await deletion;
      expect(changed.status).to.equal(409);
      expect(changed.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
      expect(changed.body.workspaces).to.deep.equal([]);
      await deleteAccount(cookie, { force: 1 }).expect(409);
      expect((await readWorkspace(shared)).created_by).to.equal(creator.id);
      await deleteAccount(cookie).expect(200);
      expect(await readWorkspace(shared)).to.equal(null);
    } finally {
      await leaving.end();
    }
  });

  it("requires a fresh review for a renamed workspace or a newly created solo workspace", async () => {
    const shared = await createWorkspace(creator, [[creator, "admin"], [colleague, "viewer"]]);
    const cookie = await signIn(creator);
    const initial = await deleteAccount(cookie).expect(409);
    const confirm = (response) => deleteAccount(cookie, {
      force: 1, confirmed_workspace_id: shared,
      workspace_confirmation: response.body.workspace_confirmation,
    });
    await TestUtils.execQuery("UPDATE workspaces SET name = 'Renamed' WHERE id = $1", [shared]);
    const renamed = await confirm(initial).expect(409);
    expect(renamed.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect(renamed.body.workspaces).to.deep.equal([{ id: shared, name: "Renamed" }]);
    const second = await deleteAccount(cookie).expect(409);
    const solo = await createWorkspace(creator, [[creator, "admin"]]);
    const stale = await confirm(second).expect(409);
    expect(stale.body.code).to.equal("WORKSPACE_CONFIRMATION_CHANGED");
    expect((await readWorkspace(solo)).created_by).to.equal(creator.id);
    const fresh = await deleteAccount(cookie).expect(409);
    await confirm(fresh).expect(200);
    expect(await readWorkspace(shared)).to.equal(null);
    expect(await readWorkspace(solo)).to.equal(null);
  });

  it("audits only workspace rows committed by account deletion", async () => {
    const own = await createWorkspace(creator, [[creator, "admin"]]);
    const administered = await createWorkspace(creator, [
      [creator, "admin"],
      [colleague, "viewer"],
    ]);
    const orphanCandidate = await createWorkspace(creator, [[colleague, "viewer"]]);
    const transferred = await createWorkspace(creator, [[colleague, "admin"]]);
    // Login also creates a default personal workspace for each new test user.
    const { rows: workspacesToDelete } = await TestUtils.execQuery(
      "SELECT id, name FROM workspaces WHERE created_by = $1 AND id <> ALL($2::uuid[])",
      [creator.id, [orphanCandidate, transferred]],
    );
    expect(workspacesToDelete.map(({ id }) => id)).to.include.members([own, administered]);
    const readEvents = async () => (await TestUtils.execQuery(
      `SELECT workspace_id, actor_user_id, target_type, metadata
           FROM audit_events WHERE action = 'WORKSPACE_DELETED' AND subject_user_id = $1`,
      [creator.id],
    )).rows;
    await TestUtils.execQuery(
      "INSERT INTO audit_events (actor_user_id, subject_user_id, action) VALUES ($1, $1, 'TEST_EVENT')",
      [creator.id],
    );
    const cookie = await signIn(creator);

    const { body: { workspace_confirmation } } = await deleteAccount(cookie).expect(409);
    expect(await readEvents()).to.deep.equal([]);

    const removeFailure = await failUpdates("audit_events", "actor_user_id", creator.id);
    try {
      await deleteAccount(cookie, { force: 1, confirmed_workspace_id: administered, workspace_confirmation }).expect(500);
      expect(await readEvents()).to.deep.equal([]);
      expect(await readWorkspace(own)).to.not.equal(null);
      expect(await readWorkspace(administered)).to.not.equal(null);
    } finally {
      await removeFailure();
    }

    await deleteAccount(cookie, { force: 1, confirmed_workspace_id: administered, workspace_confirmation }).expect(200);
    for (const { id } of workspacesToDelete) {
      expect(await readWorkspace(id)).to.equal(null);
    }
    expect((await readWorkspace(orphanCandidate)).created_by).to.equal(creator.id);
    expect((await readWorkspace(transferred)).created_by).to.equal(colleague.id);
    expect(await readEvents()).to.have.deep.members(
      workspacesToDelete.map(({ id, name }) => ({
        workspace_id: null,
        actor_user_id: null,
        target_type: "workspace",
        metadata: { workspaceId: id, name, reason: "account_deleted" },
      })),
    );
  });

  it("counts a member who joins while the account is being deleted", async () => {
    const own = await createWorkspace(creator, [[creator, "admin"]]);
    const cookie = await signIn(creator);
    const joining = membershipClient();
    await joining.connect();
    try {
      await joining.query("BEGIN");
      await joining.query(
        "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, 'viewer')",
        [colleague.id, own],
      );
      const deletion = deleteAccount(cookie).then((response) => response);
      await waitForBlockedRequest(joining);
      await joining.query("COMMIT");

      const response = await deletion;
      expect(response.status).to.equal(409);
      expect(response.body.code).to.equal("ONLY_ADMIN");
    } finally {
      await joining.end();
    }

    expect((await readWorkspace(own)).roles).to.deep.equal({
      [creator.id]: "admin",
      [colleague.id]: "viewer",
    });
  });

  for (const { data, table, column } of [
    { data: "the audit history", table: "audit_events", column: "actor_user_id" },
    { data: "sent invitations", table: "workspace_invitations", column: "invited_by" },
  ]) {
    it(`deletes nothing and reports an error when anonymizing ${data} fails`, async () => {
      const own = await createWorkspace(creator, [[creator, "admin"]]);
      const joined = await createWorkspace(colleague, [
        [colleague, "admin"],
        [creator, "workspace_manager"],
      ]);
      await TestUtils.execQuery(
        `INSERT INTO workspace_invitations (id, workspace_id, email, role, invited_by, token)
         VALUES ($1, $2, $3, 'viewer', $4, $5)`,
        [crypto.randomUUID(), joined, "invited@example.test", creator.id, crypto.randomUUID()],
      );
      await TestUtils.execQuery(
        "INSERT INTO audit_events (actor_user_id, subject_user_id, action) VALUES ($1, $1, 'TEST_EVENT')",
        [creator.id],
      );
      const cookie = await signIn(creator);
      // Sign-in returns before its audit insert completes. Include that row in
      // the snapshot so this comparison measures only deletion rollback.
      await waitForSignInAudit(creator.id);
      const before = await readAccount(creator);

      const removeFailure = await failUpdates(table, column, creator.id);
      try {
        const response = await deleteAccount(cookie);
        expect(response.status).to.equal(500);
        expect(response.body.code).to.equal("INTERNAL_ERROR");
      } finally {
        await removeFailure();
      }

      expect(await readAccount(creator)).to.deep.equal(before);
      expect(await readWorkspace(own)).to.deep.equal({
        created_by: creator.id,
        roles: { [creator.id]: "admin" },
      });

      // The session is still valid, so the person can try again.
      await deleteAccount(cookie).expect(200);
      expect(await readAccount(creator)).to.deep.equal({
        email: `deleted+${creator.id}@example.invalid`,
        audit_events: 0,
        invitations: 0,
      });
      expect(await readWorkspace(own)).to.equal(null);
    });
  }

  async function waitForSignInAudit(userId) {
    for (let attempt = 0; attempt < 100; attempt++) {
      const result = await TestUtils.execQuery(
        "SELECT 1 FROM audit_events WHERE actor_user_id = $1 AND action = 'LOGIN_SUCCESS' LIMIT 1",
        [userId],
      );
      if (result.rows.length) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error("Sign-in audit event was not written before the rollback test");
  }

  async function readAccount(user) {
    const { rows } = await TestUtils.execQuery(
      `SELECT email,
              (SELECT COUNT(*)::int FROM audit_events WHERE actor_user_id = users.id) AS audit_events,
              (SELECT COUNT(*)::int FROM workspace_invitations WHERE invited_by = users.id) AS invitations
         FROM users WHERE id = $1`,
      [user.id],
    );
    return rows[0];
  }

  // Makes PostgreSQL reject updates of the rows that reference one user.
  async function failUpdates(table, column, userId) {
    const name = `test_fail_${crypto.randomBytes(6).toString("hex")}`;
    await TestUtils.execQuery(
      `CREATE FUNCTION ${name}() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN RAISE EXCEPTION 'simulated database failure'; END $$`,
    );
    await TestUtils.execQuery(
      `CREATE TRIGGER ${name} BEFORE UPDATE OF ${column} ON ${table}
         FOR EACH ROW WHEN (OLD.${column} = ${Number(userId)}) EXECUTE FUNCTION ${name}()`,
    );
    return () => TestUtils.execQuery(`DROP FUNCTION ${name}() CASCADE`);
  }

  // The API request must wait on the open transaction before it commits.
  async function waitForBlockedRequest(client) {
    const { rows } = await client.query("SELECT pg_backend_pid() AS pid");
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const blocked = await TestUtils.execQuery(
        "SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)) LIMIT 1",
        [rows[0].pid],
      );
      if (blocked.rowCount > 0) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error("The request did not wait for the open transaction");
  }

  async function addSentAlert(workspaceId, forAgent = false) {
    let tokenId = null;
    let agentId = null;
    if (forAgent) {
      const credential = crypto.randomBytes(32).toString("hex");
      const agent = await TestUtils.execQuery(
        `INSERT INTO certops_agents
           (workspace_id, agent_id, agent_version, protocol_version, credential_prefix, credential_hash)
         VALUES ($1, $2, '1.0.0', '1.0.0', $3, $4) RETURNING id`,
        [workspaceId, crypto.randomUUID(), `ttagent_${credential.slice(0, 16)}`, credential],
      );
      agentId = agent.rows[0].id;
    } else {
      const token = await TestUtils.execQuery(
        `INSERT INTO tokens (user_id, workspace_id, created_by, name, type, expiration)
         VALUES ($1, $2, $1, 'Expiry fixture', 'api_key', CURRENT_DATE + 6) RETURNING id`,
        [creator.id, workspaceId],
      );
      tokenId = token.rows[0].id;
    }
    const key = forAgent ? `agent_down:${agentId}` : `token_expiry:${tokenId}:poswin:7`;
    const queue = await TestUtils.execQuery(
      `INSERT INTO alert_queue
         (user_id, token_id, certops_agent_id, alert_key, threshold_days, due_date, channels, status, attempts)
       VALUES ($1, $2, $3, $4, 7, CURRENT_DATE, '["email"]', 'sent', 1) RETURNING id`,
      [creator.id, tokenId, agentId, key],
    );
    const queueId = queue.rows[0].id;
    const log = await TestUtils.execQuery(
      `INSERT INTO alert_delivery_log (user_id, alert_queue_id, token_id, workspace_id, channel, status)
       VALUES ($1, $2, $3, $4, 'email', 'success') RETURNING id`,
      [creator.id, queueId, tokenId, workspaceId],
    );
    return { tokenId, queueId, key, logId: log.rows[0].id, workspaceId };
  }

  async function assertSentAlert(event, ownerId) {
    const { rows } = await TestUtils.execQuery(
      `SELECT q.user_id AS queued_by, q.status, q.attempts, q.alert_key,
              d.user_id AS billed_to, d.workspace_id, d.status AS delivery
         FROM alert_queue q JOIN alert_delivery_log d ON d.alert_queue_id = q.id
        WHERE q.id = $1 AND d.id = $2`,
      [event.queueId, event.logId],
    );
    expect(rows).to.deep.equal([{
      queued_by: ownerId, status: "sent", attempts: 1, alert_key: event.key,
      billed_to: ownerId, workspace_id: event.workspaceId, delivery: "success",
    }]);
  }

  it("keeps workspace alerts and usage when their creator leaves, and cleans up deleted workspaces", async () => {
    const shared = await createWorkspace(creator, [[colleague, "admin"]]);
    const retained = await addSentAlert(shared);
    const agent = await addSentAlert(shared, true);
    const pending = await TestUtils.execQuery(
      `INSERT INTO alert_queue
         (user_id, token_id, alert_key, threshold_days, due_date, channels, status, attempts, next_attempt_at)
       VALUES ($1, $2, $3, 3, CURRENT_DATE, '["email"]', 'pending', 2, NOW() + INTERVAL '1 hour')
       RETURNING id, next_attempt_at`,
      [creator.id, retained.tokenId, `token_expiry:${retained.tokenId}:poswin:3`],
    );
    const archived = await TestUtils.execQuery(
      `INSERT INTO alert_delivery_log (user_id, workspace_id, channel, status)
       VALUES ($1, $2, 'email', 'success') RETURNING id`,
      [creator.id, shared],
    );
    const noAdmin = await createWorkspace(creator, [[colleague, "viewer"]]);
    const unchanged = await addSentAlert(noAdmin);
    const deleted = await addSentAlert(await createWorkspace(creator, [[creator, "admin"]]));

    await deleteAccount(await signIn(creator)).expect(200);

    await assertSentAlert(retained, colleague.id);
    await assertSentAlert(agent, colleague.id);
    const retry = await TestUtils.execQuery(
      "SELECT user_id, status, attempts, next_attempt_at FROM alert_queue WHERE id = $1",
      [pending.rows[0].id],
    );
    expect(retry.rows).to.deep.equal([{
      user_id: colleague.id, status: "pending", attempts: 2, next_attempt_at: pending.rows[0].next_attempt_at,
    }]);
    await assertSentAlert(unchanged, creator.id);
    const history = await TestUtils.execQuery(
      "SELECT user_id, workspace_id FROM alert_delivery_log WHERE id = $1", [archived.rows[0].id],
    );
    expect(history.rows).to.deep.equal([{ user_id: colleague.id, workspace_id: shared }]);
    expect((await TestUtils.execQuery("SELECT id FROM alert_queue WHERE id = $1", [deleted.queueId])).rowCount).to.equal(0);
    expect((await TestUtils.execQuery("SELECT id FROM alert_delivery_log WHERE id = $1", [deleted.logId])).rowCount).to.equal(0);
  });

  it("keeps transferred alerts and prior usage after the source owner deletes their account", async () => {
    const source = await createWorkspace(creator, [[creator, "admin"]]);
    const target = await createWorkspace(colleague, [[colleague, "admin"], [creator, "workspace_manager"]]);
    const sent = await addSentAlert(source);
    const { rows: [older] } = await TestUtils.execQuery(
      `INSERT INTO alert_delivery_log (user_id, token_id, workspace_id, channel, status, sent_at)
       VALUES ($1, $2, $3, 'email', 'success', NOW() - INTERVAL '2 months') RETURNING id`,
      [creator.id, sent.tokenId, source],
    );
    const cookie = await signIn(creator);
    await request(BASE).post(`/api/v1/workspaces/${target}/transfer-tokens`).set("Cookie", cookie)
      .send({ from_workspace_id: source, token_ids: [sent.tokenId] }).expect(200);

    await assertSentAlert(sent, colleague.id);
    const { rows: priorUsage } = await TestUtils.execQuery(
      "SELECT user_id, workspace_id FROM alert_delivery_log WHERE id = $1", [older.id],
    );
    expect(priorUsage).to.deep.equal([{ user_id: creator.id, workspace_id: source }]);
    // Older transfers left the source owner's ID in the queue and in past delivery logs.
    await TestUtils.execQuery("UPDATE alert_queue SET user_id = $1 WHERE id = $2", [creator.id, sent.queueId]);
    await TestUtils.execQuery(
      "UPDATE alert_delivery_log SET user_id = $1, sent_at = NOW() - INTERVAL '2 months' WHERE id = $2",
      [creator.id, sent.logId],
    );
    await deleteAccount(cookie).expect(200);

    await assertSentAlert(sent, colleague.id);
    expect(await readWorkspace(source)).to.equal(null);
  });

  it("waits for the destination owner before locking either workspace during a transfer", async () => {
    const source = await createWorkspace(creator, [[creator, "admin"]]);
    const target = await createWorkspace(colleague, [[colleague, "admin"], [creator, "workspace_manager"]]);
    const sent = await addSentAlert(source);
    const cookie = await signIn(creator);
    const gate = new Client({
      host: process.env.DB_HOST, port: Number(process.env.DB_PORT), user: process.env.DB_USER,
      password: process.env.DB_PASSWORD, database: process.env.DB_NAME,
    });
    await gate.connect();
    let transfer;
    try {
      await gate.query("BEGIN");
      await gate.query("SELECT id FROM users WHERE id = $1 FOR UPDATE", [colleague.id]);
      transfer = request(BASE).post(`/api/v1/workspaces/${target}/transfer-tokens`).set("Cookie", cookie)
        .send({ from_workspace_id: source, token_ids: [sent.tokenId] }).then(response => response);
      await waitForBlockedRequest(gate);
      await TestUtils.execQuery("SELECT id FROM workspaces WHERE id = ANY($1::uuid[]) FOR UPDATE NOWAIT", [[source, target]]);
    } finally {
      await gate.query("ROLLBACK");
      await gate.end();
      if (transfer) expect((await transfer).status).to.equal(200);
    }
    await assertSentAlert(sent, colleague.id);
  });
});
