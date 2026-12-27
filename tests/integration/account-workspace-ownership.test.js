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
      await waitForBlockedDeletion(gate);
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
    expect(refused.body.workspaces.map((w) => w.id)).to.deep.equal([administered]);
    expect(await readWorkspace(administered)).to.not.equal(null);

    await deleteAccount(cookie, { force: 1 }).expect(200);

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

  it("counts a member who joins while the account is being deleted", async () => {
    const own = await createWorkspace(creator, [[creator, "admin"]]);
    const cookie = await signIn(creator);
    const joining = new Client({
      host: process.env.DB_HOST || "localhost",
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME || "tokentimer",
      user: process.env.DB_USER || "tokentimer",
      password: process.env.DB_PASSWORD || "password",
    });
    await joining.connect();
    try {
      await joining.query("BEGIN");
      await joining.query(
        "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, 'viewer')",
        [colleague.id, own],
      );
      const deletion = deleteAccount(cookie).then((response) => response);
      await waitForBlockedDeletion(joining);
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
  async function waitForBlockedDeletion(client) {
    const { rows } = await client.query("SELECT pg_backend_pid() AS pid");
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const blocked = await TestUtils.execQuery(
        "SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)) LIMIT 1",
        [rows[0].pid],
      );
      if (blocked.rowCount > 0) return;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error("Account deletion did not wait for the open transaction");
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
    const cookie = await signIn(creator);
    await request(BASE).post(`/api/v1/workspaces/${target}/transfer-tokens`).set("Cookie", cookie)
      .send({ from_workspace_id: source, token_ids: [sent.tokenId] }).expect(200);

    await assertSentAlert(sent, colleague.id);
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
});
