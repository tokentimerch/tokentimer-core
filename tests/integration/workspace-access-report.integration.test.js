"use strict";

const crypto = require("node:crypto");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { Pool } = require("pg");
const { expect } = require("./setup");
const {
  collectReport,
  parseArguments,
  runReport,
} = require("../../apps/api/scripts/workspace-access-report");

const SCRIPT = path.resolve(__dirname, "../../apps/api/scripts/workspace-access-report.js");
const MARKER = `access-report-${crypto.randomUUID()}`;
// Same defaults as TestUtils. The command itself has no default password.
const DATABASE = {
  DB_HOST: process.env.DB_HOST || "localhost",
  DB_PORT: process.env.DB_PORT || "5432",
  DB_NAME: process.env.DB_NAME || "tokentimer",
  DB_USER: process.env.DB_USER || "tokentimer",
  DB_PASSWORD: process.env.DB_PASSWORD || "password",
};

describe("Workspace access report (real database)", function () {
  this.timeout(60000);

  const pool = new Pool({
    host: DATABASE.DB_HOST,
    port: Number(DATABASE.DB_PORT),
    database: DATABASE.DB_NAME,
    user: DATABASE.DB_USER,
    password: DATABASE.DB_PASSWORD,
    max: 1,
  });
  after(() => pool.end());

  // Seeds stay in an open transaction that is rolled back, so the report can be
  // checked against a database that other tests are using.
  async function inRolledBackTransaction(work) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      return await work(client);
    } finally {
      await client.query("ROLLBACK");
      client.release();
    }
  }

  async function addUser(client, overrides = {}) {
    const values = {
      email: `${MARKER}-${crypto.randomUUID()}@example.test`,
      display_name: MARKER,
      auth_method: "local",
      password_hash: MARKER,
      email_verified: true,
      is_admin: false,
      ...overrides,
    };
    const columns = Object.keys(values);
    const { rows } = await client.query(
      `INSERT INTO users (${columns.join(", ")})
       VALUES (${columns.map((_, index) => `$${index + 1}`).join(", ")}) RETURNING id`,
      Object.values(values),
    );
    return rows[0].id;
  }

  async function addWorkspace(client, createdBy, members = {}) {
    const id = crypto.randomUUID();
    await client.query(
      "INSERT INTO workspaces (id, name, created_by) VALUES ($1, $2, $3)",
      [id, MARKER, createdBy],
    );
    for (const [userId, role] of Object.entries(members)) {
      await client.query(
        "INSERT INTO workspace_memberships (workspace_id, user_id, role) VALUES ($1, $2, $3)",
        [id, userId, role],
      );
    }
    return id;
  }

  const forWorkspace = (items, id) => items.filter((item) => item.workspace_id === id);

  it("reports missing admins and creator conflicts with a suggested resolution", async () => {
    await inRolledBackTransaction(async (client) => {
      const creator = await addUser(client);
      const other = await addUser(client);
      const deleted = await addUser(client, {
        email: `${MARKER}@example.invalid`,
        display_name: "Deleted Account",
      });
      const healthy = await addWorkspace(client, creator, { [creator]: "admin" });
      const missing = await addWorkspace(client, creator, { [other]: "viewer" });
      const lowered = await addWorkspace(client, creator, { [creator]: "viewer" });
      const abandoned = await addWorkspace(client, deleted, { [other]: "workspace_manager" });
      const replaced = await addWorkspace(client, creator, { [other]: "admin" });
      const unverifiedCreator = await addUser(client, { email_verified: false });
      const unverified = await addWorkspace(client, unverifiedCreator, { [other]: "viewer" });

      const report = await collectReport(client);

      expect(forWorkspace(report.workspaces_without_admin, healthy)).to.deep.equal([]);
      expect(forWorkspace(report.creator_role_conflicts, healthy)).to.deep.equal([]);
      expect(forWorkspace(report.workspaces_without_admin, missing)).to.deep.equal([
        {
          workspace_id: missing,
          creator_user_id: creator,
          creator_state: "active",
          creator_role: null,
          member_count: 1,
          suggested_resolution: "add_creator_membership",
        },
      ]);
      const [loweredEntry] = forWorkspace(report.workspaces_without_admin, lowered);
      expect(loweredEntry.suggested_resolution).to.equal("review_creator_role");
      const [abandonedEntry] = forWorkspace(report.workspaces_without_admin, abandoned);
      expect(abandonedEntry.creator_state).to.equal("deleted");
      expect(abandonedEntry.suggested_resolution).to.equal("choose_admin");
      const [unverifiedEntry] = forWorkspace(report.workspaces_without_admin, unverified);
      expect(unverifiedEntry.creator_state).to.equal("unverified");
      expect(unverifiedEntry.suggested_resolution).to.equal("verify_creator");
      const [conflict] = forWorkspace(report.creator_role_conflicts, replaced);
      expect(conflict.admin_user_ids).to.deep.equal([other]);
      expect(conflict.creator_has_implicit_admin).to.equal(true);
      expect(report.summary.workspaces_without_admin).to.equal(
        report.workspaces_without_admin.length,
      );
    });
  });

  it("reports inactive accounts, SSO access and system administrator access", async () => {
    await inRolledBackTransaction(async (client) => {
      const slug = `report-${crypto.randomUUID().slice(0, 8)}`;
      const admin = await addUser(client);
      const recent = await addUser(client);
      const unverified = await addUser(client, { email_verified: false });
      const systemAdmin = await addUser(client, { is_admin: true });
      const invited = await addUser(client);
      const removed = await addUser(client);
      const viaSso = await addUser(client, { auth_method: "oidc" });
      const workspace = await addWorkspace(client, admin, {
        [admin]: "admin",
        [unverified]: "viewer",
        [systemAdmin]: "workspace_manager",
        [invited]: "workspace_manager",
        [removed]: "workspace_manager",
      });
      await addWorkspace(client, recent, { [recent]: "admin" });
      await client.query(
        "INSERT INTO audit_events (actor_user_id, subject_user_id, action) VALUES ($1, $1, 'LOGIN_SUCCESS')",
        [recent],
      );
      await client.query(
        `INSERT INTO audit_events (actor_user_id, subject_user_id, workspace_id, action)
         VALUES ($1, $1, $2, 'MEMBER_REMOVED'),
                ($1, $1, $2, 'WORKSPACE_MEMBERSHIP_ACCEPTED'),
                ($3, $3, $2, 'WORKSPACE_MEMBERSHIP_ACCEPTED'),
                ($1, $3, $2, 'MEMBER_REMOVED')`,
        [invited, workspace, removed],
      );
      await client.query(
        "INSERT INTO sso_providers (slug, type, display_name, enabled) VALUES ($1, 'oidc', $2, FALSE)",
        [slug, MARKER],
      );
      await client.query(
        `INSERT INTO workspace_memberships (workspace_id, user_id, role, source, source_provider_slug)
         VALUES ($1, $2, 'viewer', 'sso', $3)`,
        [workspace, viaSso, slug],
      );
      await client.query(
        "INSERT INTO workspace_invitations (id, workspace_id, email, role, token) VALUES ($1, $2, $3, 'admin', $4)",
        [crypto.randomUUID(), workspace, `${MARKER}@example.test`, MARKER],
      );

      const report = await collectReport(client);

      expect(forWorkspace(report.inactive_account_memberships, workspace)).to.deep.equal([
        { user_id: unverified, state: "unverified", workspace_id: workspace, role: "viewer" },
      ]);
      const stale = report.admins_without_recent_sign_in.map((item) => item.user_id);
      expect(stale).to.include.members([admin, systemAdmin]);
      expect(stale).to.not.include(recent);
      expect(report.sso_memberships.filter((item) => item.provider_slug === slug)).to.deep.equal([
        {
          provider_slug: slug,
          provider_enabled: false,
          role: "viewer",
          membership_count: 1,
          user_count: 1,
        },
      ]);
      const described = report.system_admins.find((item) => item.user_id === systemAdmin);
      expect(described.manager_memberships).to.equal(1);
      expect(described.workspaces_without_membership).to.equal(
        report.default_workspace.workspace_count - 1,
      );
      const unexplained = report.managers_without_recorded_origin.map((item) => item.user_id);
      expect(unexplained).to.include(systemAdmin);
      expect(unexplained).to.not.include(invited);
      expect(unexplained).to.include(removed);
      expect(forWorkspace(report.pending_admin_invitations, workspace)).to.have.length(1);

      // Names, addresses and credentials of every seeded row carry the marker.
      expect(JSON.stringify(report)).to.not.include(MARKER);
    });
  });

  it("only lists active assistant connections that use the creator's implicit access", async () => {
    await inRolledBackTransaction(async (client) => {
      const { createConnection, revokeConnection } = require("../../apps/api/services/operator/connections");
      const userId = await addUser(client);
      const workspaceId = await addWorkspace(client, userId);
      const explicit = await addWorkspace(client, userId, { [userId]: "viewer" });
      const issue = async (workspaceId) => (await createConnection({
        client, workspaceId, userId, name: MARKER, roleCeiling: "viewer",
        scopes: ["mcp:identity:read"], noExpiry: true,
      })).connection.id;
      const active = await issue(workspaceId);
      const expired = await issue(workspaceId);
      const revoked = await issue(workspaceId);
      await issue(explicit);
      await revokeConnection({ client, workspaceId, connectionId: revoked, revokedBy: userId });
      await client.query(
        "UPDATE operator_connections SET created_at = NOW() - INTERVAL '2 days', expires_at = NOW() - INTERVAL '1 day' WHERE id = $1",
        [expired],
      );

      const report = await collectReport(client);
      expect(forWorkspace(report.connections_using_creator_access, workspaceId)).to.deep.equal([
        { connection_id: active, workspace_id: workspaceId, user_id: userId, role_ceiling: "viewer" },
      ]);
      expect(forWorkspace(report.connections_using_creator_access, explicit)).to.deep.equal([]);
      expect(JSON.stringify(report)).to.not.include(MARKER);
    });
  });

  it("uses the requested inactivity period for an admin who signed in 60 days ago", async () => {
    await inRolledBackTransaction(async (client) => {
      const userId = await addUser(client);
      await addWorkspace(client, userId, { [userId]: "admin" });
      await client.query(
        `INSERT INTO audit_events (actor_user_id, subject_user_id, action, occurred_at)
         VALUES ($1, $1, 'LOGIN_SUCCESS', NOW() - INTERVAL '60 days')`,
        [userId],
      );
      const listed = async (inactiveDays) =>
        (await collectReport(client, { inactiveDays })).admins_without_recent_sign_in.some((r) => r.user_id === userId);
      expect(await listed(30)).to.equal(true);
      expect(await listed(180)).to.equal(false);
    });
  });

  it("lists automation tokens that still work, with a creator who may have left", async () => {
    await inRolledBackTransaction(async (client) => {
      const owner = await addUser(client);
      const former = await addUser(client);
      const deleted = await addUser(client, {
        email: `${MARKER}@example.invalid`,
        display_name: "Deleted Account",
      });
      const workspace = await addWorkspace(client, owner, { [owner]: "admin" });
      const hash = crypto.randomBytes(32).toString("hex");
      const addToken = async (name, createdBy, { created = "0 days", revoked = false } = {}) => {
        const prefix = `ttauto_${crypto.randomBytes(8).toString("hex")}`;
        await client.query(
          `INSERT INTO workspace_automation_tokens
             (workspace_id, name, token_prefix, token_hash, scopes, created_by, created_at, expires_at, revoked_at)
           VALUES ($1, $2, $3, $4, ARRAY['scan', 'import'], $5, NOW() - $6::interval,
                   NOW() - $6::interval + INTERVAL '30 days', CASE WHEN $7 THEN NOW() END)`,
          [workspace, name, prefix, hash, createdBy, created, revoked],
        );
        return prefix;
      };
      const prefixes = {
        current: await addToken("1 current", owner),
        former: await addToken("2 former", former),
        deleted: await addToken("3 deleted", deleted),
        unknown: await addToken("4 unknown", null),
      };
      await addToken("5 expired", former, { created: "31 days" });
      await addToken("6 revoked", former, { revoked: true });
      const { rows: [{ date }] } = await client.query(
        "SELECT TO_CHAR(NOW() + INTERVAL '30 days', 'YYYY-MM-DD') AS date",
      );

      const report = await collectReport(client);

      const listed = (name, prefix, id, state, role) => ({
        workspace_id: workspace,
        name,
        token_prefix: prefix,
        scopes: ["scan", "import"],
        expiration_date: date,
        creator_user_id: id,
        creator_state: state,
        creator_role: role,
      });
      expect(forWorkspace(report.active_automation_tokens, workspace)).to.deep.equal([
        listed("1 current", prefixes.current, owner, "active", "admin"),
        listed("2 former", prefixes.former, former, "active", null),
        listed("3 deleted", prefixes.deleted, deleted, "deleted", null),
        listed("4 unknown", prefixes.unknown, null, "missing", null),
      ]);
      expect(report.summary.active_automation_tokens).to.equal(report.active_automation_tokens.length);
      expect(JSON.stringify(report)).to.not.include(hash);
    });
  });

  it("reports unavailable sections as null on an older schema", async () => {
    await inRolledBackTransaction(async (client) => {
      const schema = `access_report_${crypto.randomBytes(8).toString("hex")}`;
      await client.query(`CREATE SCHEMA ${schema}`);
      await client.query(`SET LOCAL search_path TO ${schema}`);
      await client.query(`
        CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, display_name TEXT,
          auth_method TEXT, email_verified BOOLEAN, is_admin BOOLEAN);
        CREATE TABLE workspaces (id UUID PRIMARY KEY, name TEXT, created_by INTEGER,
          created_at TIMESTAMPTZ DEFAULT NOW());
        CREATE TABLE workspace_memberships (user_id INTEGER, workspace_id UUID, role TEXT,
          invited_by INTEGER);
        CREATE TABLE workspace_invitations (id UUID, workspace_id UUID, role TEXT,
          accepted_at TIMESTAMPTZ, created_at TIMESTAMPTZ);
        CREATE TABLE audit_events (id SERIAL PRIMARY KEY, actor_user_id INTEGER, subject_user_id INTEGER,
          workspace_id UUID, action TEXT, occurred_at TIMESTAMPTZ);
        CREATE TABLE migrations (version INTEGER);
        INSERT INTO users VALUES (1, 'a@example.test', 'A', 'local', TRUE, TRUE),
                                 (2, 'b@example.test', 'B', 'local', TRUE, FALSE);
        INSERT INTO workspaces VALUES ('00000000-0000-4000-8000-000000000001', ' default WORKSPACE ', 1);
        INSERT INTO workspace_memberships VALUES
          (1, '00000000-0000-4000-8000-000000000001', 'admin', NULL),
          (2, '00000000-0000-4000-8000-000000000001', 'admin', 1);`);

      const report = await collectReport(client);

      expect(report.latest_migration).to.equal(null);
      expect(report.single_admin_index_present).to.equal(false);
      expect(report.workspaces_with_several_admins).to.deep.equal([
        { workspace_id: "00000000-0000-4000-8000-000000000001", admin_user_ids: [1, 2] },
      ]);
      expect(report.default_workspace.selected_by).to.equal("name");
      expect(report.sso_memberships).to.equal(null);
      expect(report.connections_using_creator_access).to.equal(null);
      expect(report.summary.connections_using_creator_access).to.equal(null);
      expect(report.active_automation_tokens).to.equal(null);
      expect(report.system_admins[0].granted_manually).to.equal(null);
    });
  });

  it("cannot write and always rolls back", async () => {
    const statements = [];
    let refusal;
    const client = await pool.connect();
    const observed = {
      on: client.on.bind(client),
      off: client.off.bind(client),
      async query(text, values) {
        statements.push(text);
        const result = await client.query(text, values);
        if (/^SET LOCAL lock_timeout/.test(text)) {
          await client.query("SAVEPOINT write_attempt");
          refusal = await client
            .query("UPDATE workspaces SET name = name")
            .then(() => null, (error) => error.code);
          await client.query("ROLLBACK TO SAVEPOINT write_attempt");
        }
        return result;
      },
      release: (error) => client.release(error),
    };

    await runReport({ connect: async () => observed }, {});

    expect(refusal).to.equal("25006"); // read_only_sql_transaction
    expect(statements[0]).to.match(/^BEGIN .* READ ONLY$/);
    expect(statements.at(-1)).to.equal("ROLLBACK");
  });

  it("prints only the JSON document and hides connection details on failure", async () => {
    const run = (env, ...args) =>
      spawnSync(process.execPath, [SCRIPT, ...args], {
        encoding: "utf8",
        env: { ...process.env, ...DATABASE, ...env },
      });

    const succeeded = run({}, "--inactive-days", "30");
    expect(succeeded.status, succeeded.stderr).to.equal(0);
    expect(JSON.parse(succeeded.stdout).inactive_days).to.equal(30);

    const failed = run({ DB_USER: MARKER, DB_PASSWORD: MARKER });
    expect(failed.status).to.equal(1);
    expect(failed.stdout + failed.stderr).to.not.include(MARKER);
    expect(failed.stderr).to.match(/Nothing was changed/);
  });

  it("rejects unknown options and out-of-range values", () => {
    expect(parseArguments([]).inactiveDays).to.equal(180);
    for (const argv of [["--fix"], ["--inactive-days"], ["--inactive-days", "0"], ["--inactive-days", "9999"]]) {
      expect(() => parseArguments(argv)).to.throw();
    }
  });
});
