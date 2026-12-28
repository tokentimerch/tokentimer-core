"use strict";

const crypto = require("node:crypto");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { TestUtils, request, expect } = require("./test-server");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";
const PASSWORD = "SecureTest123!@#";
const COMMAND = path.join(__dirname, "../../apps/api/scripts/recover-workspace-admin.js");
const REASON = "Owner left, request 4711";

describe("Workspace admin recovery command", () => {
  let creator;
  let person;

  const run = (...args) => new Promise((resolve) => {
    execFile(process.execPath, [COMMAND, ...args], { env: process.env }, (error, stdout, stderr) =>
      resolve({ code: error ? error.code : 0, stdout, stderr }));
  });

  const recover = (id, user, reason = REASON) =>
    run("--workspace", id, "--user", String(user), "--reason", reason);

  async function createWorkspace(members = []) {
    const id = crypto.randomUUID();
    await TestUtils.execQuery(
      "INSERT INTO workspaces (id, name, plan, created_by) VALUES ($1, $2, 'oss', $3)",
      [id, `Recovery workspace ${id.slice(0, 8)}`, creator.id],
    );
    for (const [user, role] of members) {
      await TestUtils.execQuery(
        "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, $3)",
        [user.id, id, role],
      );
    }
    return id;
  }

  const markDeleted = (user) => TestUtils.execQuery(
    `UPDATE users SET email = $2, display_name = 'Deleted Account', email_verified = FALSE WHERE id = $1`,
    [user.id, `deleted+${user.id}@example.invalid`],
  );

  async function readState(id) {
    const { rows } = await TestUtils.execQuery(
      `SELECT w.created_by,
              COALESCE((SELECT JSONB_OBJECT_AGG(m.user_id, m.role) FROM workspace_memberships m
                         WHERE m.workspace_id = w.id), '{}'::jsonb) AS roles,
              COALESCE((SELECT JSONB_AGG(JSONB_BUILD_OBJECT('actor', a.actor_user_id,
                          'subject', a.subject_user_id, 'metadata', a.metadata))
                          FROM audit_events a
                         WHERE a.workspace_id = w.id AND a.action = 'WORKSPACE_ADMIN_RECOVERED'),
                       '[]'::jsonb) AS events
         FROM workspaces w WHERE w.id = $1`,
      [id],
    );
    return rows[0];
  }

  async function expectRefusal(id, args, code) {
    const before = await readState(id);
    const result = await run(...args);
    expect(result.code).to.equal(1);
    expect(result.stdout).to.equal("");
    expect(result.stderr).to.match(new RegExp(`^${code}: `));
    expect(await readState(id)).to.deep.equal(before);
  }

  beforeEach(async () => {
    creator = await TestUtils.createVerifiedTestUser();
    person = await TestUtils.createVerifiedTestUser();
  });

  it("gives a workspace without an owner to the chosen person and records why", async () => {
    const id = await createWorkspace([[person, "workspace_manager"]]);
    await markDeleted(creator);
    const session = await TestUtils.loginTestUser(person.email, PASSWORD);
    const rename = (name) => request(BASE).patch(`/api/v1/workspaces/${id}`)
      .set("Cookie", session.cookie).send({ name });
    await rename("Before recovery").expect(403);

    const result = await recover(id, person.email.toUpperCase());
    expect(result.stderr).to.equal("");
    expect(JSON.parse(result.stdout)).to.deep.equal({
      workspace_id: id, user_id: person.id, role: "admin",
      previous_role: "workspace_manager", creator_changed: true,
    });

    expect(await readState(id)).to.deep.equal({
      created_by: person.id,
      roles: { [person.id]: "admin" },
      events: [{
        actor: null,
        subject: person.id,
        metadata: {
          role: "admin", previous_role: "workspace_manager", creator_changed: true,
          reason: REASON, via: "server_command",
        },
      }],
    });
    await rename("After recovery").expect(200);
  });

  for (const role of ["viewer", "workspace_manager"]) {
    it(`preserves a creator's ${role} role until the new owner removes them`, async () => {
      const id = await createWorkspace([[creator, role]]);
      const former = await TestUtils.loginTestUser(creator.email, PASSWORD);
      const owner = await TestUtils.loginTestUser(person.email, PASSWORD);
      const result = await recover(id, person.id);
      expect(result.code).to.equal(0);
      const state = await readState(id);
      expect(state.roles).to.deep.equal({ [creator.id]: role, [person.id]: "admin" });

      const base = `/api/v1/workspaces/${id}`;
      await request(BASE).delete(`${base}/members/${creator.id}`).set("Cookie", owner.cookie).expect(204);
      await request(BASE).get(`${base}/members`).set("Cookie", former.cookie).expect(403);
      await request(BASE).patch(base).set("Cookie", former.cookie).send({ name: "Denied" }).expect(403);
      await request(BASE).patch(base).set("Cookie", owner.cookie).send({ name: "Allowed" }).expect(200);
      expect(state.created_by).to.equal(person.id);
      expect(state.events[0].metadata.creator_changed).to.equal(true);
      expect(JSON.parse(result.stdout).creator_changed).to.equal(true);
    });
  }

  it("replaces an admin membership left by a deleted account", async () => {
    const id = await createWorkspace([[creator, "admin"]]);
    await markDeleted(creator);
    expect((await recover(id, person.id)).code).to.equal(0);
    expect((await readState(id)).roles).to.deep.equal({ [person.id]: "admin" });
  });

  it("preserves retained deliveries and reassigns this month's usage without reopening sent alerts", async () => {
    const id = await createWorkspace([[person, "workspace_manager"]]);
    const unrelated = await createWorkspace();
    const { rows: [{ id: tokenId }] } = await TestUtils.execQuery(
      `INSERT INTO tokens (user_id, workspace_id, name, type, expiration)
       VALUES ($1, $2, 'Recovery fixture', 'api_key', CURRENT_DATE + 5) RETURNING id`,
      [creator.id, id],
    );
    const { rows: [{ id: queueId }] } = await TestUtils.execQuery(
      `INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, status, attempts)
       VALUES ($1, $2, $3, 7, CURRENT_DATE, 'sent', 1) RETURNING id`,
      [creator.id, tokenId, `token_expiry:${tokenId}:poswin:7`],
    );
    const { rows: history } = await TestUtils.execQuery(
      `INSERT INTO alert_delivery_log (user_id, alert_queue_id, token_id, workspace_id, channel, status, sent_at)
       VALUES ($1, $2, $3, $4, 'email', 'success', NOW()),
              ($1, NULL, NULL, $4, 'email', 'success', NOW() - INTERVAL '2 months'),
              ($1, NULL, NULL, $5, 'email', 'success', NOW()) RETURNING id`,
      [creator.id, queueId, tokenId, id, unrelated],
    );
    await markDeleted(creator);
    expect((await recover(id, person.id)).code).to.equal(0);
    const { rows: queue } = await TestUtils.execQuery(
      "SELECT user_id, status, attempts, alert_key FROM alert_queue WHERE id = $1", [queueId],
    );
    expect(queue).to.deep.equal([{ user_id: person.id, status: "sent", attempts: 1, alert_key: `token_expiry:${tokenId}:poswin:7` }]);
    const { rows: logs } = await TestUtils.execQuery(
      "SELECT user_id, workspace_id FROM alert_delivery_log WHERE id = ANY($1::int[]) ORDER BY id",
      [history.map(row => row.id)],
    );
    expect(logs).to.deep.equal([
      { user_id: person.id, workspace_id: id },
      { user_id: creator.id, workspace_id: id },
      { user_id: creator.id, workspace_id: unrelated },
    ]);
  });

  it("records a manual membership when promoting a member who joined through SSO", async () => {
    const id = await createWorkspace();
    await markDeleted(creator);
    const slug = `recovery-${crypto.randomUUID().slice(0, 8)}`;
    await TestUtils.execQuery(
      "INSERT INTO sso_providers (slug, type, display_name, enabled) VALUES ($1, 'oidc', 'Test', FALSE)",
      [slug],
    );
    await TestUtils.execQuery(
      `INSERT INTO workspace_memberships (workspace_id, user_id, role, source, source_provider_slug)
       VALUES ($1, $2, 'viewer', 'sso', $3)`,
      [id, person.id, slug],
    );
    expect((await recover(id, person.id)).code).to.equal(0);
    const { rows } = await TestUtils.execQuery(
      "SELECT role, source, source_provider_slug FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2",
      [id, person.id],
    );
    expect(rows).to.deep.equal([{ role: "admin", source: "manual", source_provider_slug: null }]);
  });

  it("finds the canonical account for a Gmail address and rejects ambiguous matches", async () => {
    const id = await createWorkspace();
    await markDeleted(creator);
    const local = crypto.randomBytes(7).toString("hex");
    const email = `test.${local}+team@googlemail.com`;
    await TestUtils.execQuery("UPDATE users SET email = $1 WHERE id = $2", [`test${local}@gmail.com`, person.id]);
    const result = await recover(id, email);
    expect(result.code).to.equal(0);
    expect(JSON.parse(result.stdout).user_id).to.equal(person.id);

    const other = await TestUtils.createVerifiedTestUser();
    await TestUtils.execQuery("UPDATE users SET email = $1 WHERE id = $2", [email, other.id]);
    const ambiguous = await createWorkspace();
    await expectRefusal(ambiguous, ["--workspace", ambiguous, "--user", email, "--reason", REASON], "USER_AMBIGUOUS");
  });

  it("refuses while the workspace has an active admin", async () => {
    const id = await createWorkspace([[creator, "admin"], [person, "workspace_manager"]]);
    await expectRefusal(id, ["--workspace", id, "--user", String(person.id), "--reason", REASON],
      "ACTIVE_ADMIN_EXISTS");
  });

  it("refuses while the creator still has admin access, unless they are the chosen person", async () => {
    const id = await createWorkspace([[person, "workspace_manager"]]);
    await expectRefusal(id, ["--workspace", id, "--user", String(person.id), "--reason", REASON],
      "ACTIVE_ADMIN_EXISTS");
    const result = await recover(id, creator.id);
    expect(result.code).to.equal(0);
    expect(JSON.parse(result.stdout).creator_changed).to.equal(false);
    expect((await readState(id)).events[0].metadata.creator_changed).to.equal(false);
    expect((await readState(id)).roles).to.deep.equal({ [creator.id]: "admin", [person.id]: "workspace_manager" });
  });

  it("refuses people who cannot sign in and unknown workspaces", async () => {
    const id = await createWorkspace([[creator, "viewer"]]);
    const args = (user) => ["--workspace", id, "--user", String(user), "--reason", REASON];
    await expectRefusal(id, args("nobody@example.test"), "USER_NOT_FOUND");
    await TestUtils.execQuery("UPDATE users SET email_verified = FALSE WHERE id = $1", [person.id]);
    await expectRefusal(id, args(person.id), "USER_NOT_VERIFIED");
    await markDeleted(person);
    await expectRefusal(id, args(person.id), "USER_NOT_FOUND");
    const unknown = await recover(crypto.randomUUID(), creator.id);
    expect(unknown.stderr).to.match(/^WORKSPACE_NOT_FOUND: /);
  });

  it("requires a workspace, a person and a reason", async () => {
    const id = await createWorkspace([[creator, "viewer"]]);
    const [workspace, user, reason] = [["--workspace", id], ["--user", String(person.id)], ["--reason", REASON]];
    for (const args of [
      [], [...workspace, ...user], [...workspace, ...reason], [...user, ...reason],
      [...workspace, ...user, "--reason", "--force"],
      [...workspace, ...user, "--reason", "  "], [...workspace, ...user, "--reason", "two\nlines"],
      [...workspace, ...user, "--reason", "x".repeat(513)], [...workspace, "--user", "1; DROP", ...reason],
      [...workspace, ...user, ...reason, "--force", "true"],
    ]) await expectRefusal(id, args, "USAGE");
  });

  it("lets only one of two simultaneous recoveries succeed", async () => {
    const id = await createWorkspace([[creator, "viewer"]]);
    const other = await TestUtils.createVerifiedTestUser();
    const results = await Promise.all([recover(id, person.id), recover(id, other.id)]);
    expect(results.map((result) => result.code).sort()).to.deep.equal([0, 1]);
    const state = await readState(id);
    expect(Object.values(state.roles).filter((role) => role === "admin")).to.have.length(1);
    expect(state.events).to.have.length(1);
  });
});
