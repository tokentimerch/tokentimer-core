"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { test } = require("node:test");
const { Pool } = require("pg");

test("normal runner appends member verification and weekly digest settings to the released ledger", { timeout: 120000 }, async () => {
  const database = `recipient_member_${randomUUID().replaceAll("-", "")}_test`;
  const connection = {
    host: process.env.RV_TEST_DB_HOST || "127.0.0.1",
    port: Number(process.env.RV_TEST_DB_PORT || 54329),
    user: process.env.RV_TEST_DB_USER || "tokentimer",
    password: process.env.RV_TEST_DB_PASSWORD || "password",
  };
  const admin = new Pool({ ...connection, database: process.env.RV_TEST_DB_NAME || "recipient_verification_test" });
  const target = new Pool({ ...connection, database });
  const entry = path.resolve(__dirname, "../../apps/api/migrations/migrate.js");
  const env = {
    ...process.env, NODE_ENV: "test", DB_HOST: connection.host, DB_PORT: String(connection.port),
    DB_USER: connection.user, DB_PASSWORD: connection.password, DB_NAME: database,
    DISABLE_ADMIN_BOOTSTRAP: "true",
  };
  delete env.DB_SSL;
  delete env.PGSSLROOTCERT;
  delete env.DATABASE_URL;
  function migrate(nextVersion) {
    const source = `
      const m = require(${JSON.stringify(entry)});
      ${nextVersion ? "m.migrations.splice(m.migrations.findIndex(row => row.version >= " + nextVersion + "));" : ""}
      m.runMigrations().then(() => process.exit(0), e => { console.error(e); process.exit(1); });
    `;
    const result = spawnSync(process.execPath, ["-e", source], { env, encoding: "utf8", timeout: 45000, maxBuffer: 8 * 1024 * 1024 });
    assert.equal(result.status, 0, String(result.error || result.stderr || result.stdout));
  }
  try {
    await admin.query(`CREATE DATABASE ${database}`);
    migrate(110);
    const before = (await target.query("SELECT * FROM migrations ORDER BY version")).rows;
    assert.equal(before.at(-1).version, 109);
    assert.equal(before.at(-1).name, "certops_period_creator_delete");
    migrate(130);
    const released = (await target.query("SELECT * FROM migrations ORDER BY version")).rows;
    assert.equal(released.at(-1).version, 129);

    const { rows: [owner] } = await target.query(
      "INSERT INTO users (email, display_name, password_hash) VALUES ($1, $2, $3) RETURNING id",
      ["digest-owner@example.test", "Digest Owner", "fixture-hash"],
    );
    const workspaceId = randomUUID();
    await target.query("INSERT INTO workspaces (id, name, created_by) VALUES ($1, $2, $3)", [workspaceId, "Digest", owner.id]);
    await target.query(
      "INSERT INTO workspace_settings (workspace_id, delivery_window_tz) VALUES ($1, $2)",
      [workspaceId, "Europe/Zurich"],
    );

    migrate();
    const after = (await target.query("SELECT * FROM migrations ORDER BY version")).rows;
    assert.deepEqual(after.slice(0, released.length), released);
    const readSettings = async () => (await target.query(
      "SELECT weekly_digest_day, delivery_window_tz FROM workspace_settings WHERE workspace_id = $1",
      [workspaceId],
    )).rows[0];
    assert.deepEqual(await readSettings(), { weekly_digest_day: 1, delivery_window_tz: "Europe/Zurich" });
    await assert.rejects(
      target.query("UPDATE workspace_settings SET weekly_digest_day = 8 WHERE workspace_id = $1", [workspaceId]),
      { code: "23514" },
    );
    await target.query("UPDATE workspace_settings SET weekly_digest_day = 7 WHERE workspace_id = $1", [workspaceId]);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.equal(after.find(row => row.version === 110).name, "recipient_member_verification");
    assert.equal(after.find(row => row.version === 111).name, "auto_sync_owner_username");
    assert.equal(after.find(row => row.version === 112).name, "certops_retirement_dossiers");
    assert.equal(after.find(row => row.version === 113).name, "certops_material_reconciliation");
    assert.equal(after.find(row => row.version === 122).name, "certops_observed_revocation");
    assert.equal(after.find(row => row.version === 123).name, "agent_credential_rotations");
    assert.equal(after.find(row => row.version === 124).name, "agent_credential_rotation_ack");
    assert.equal(after.find(row => row.version === 114).name, "distribution_pagerduty_recovery");
    assert.equal(after.find(({ version }) => version === 125).name, "certops_adcs_preflight_lookup_index");
    assert.equal(after.find(({ version }) => version === 126).name, "certops_adcs_receipt_deadline");
    assert.equal(after.find(row => row.version === 127).name, "auto_sync_creation_expiration");
    assert.equal(after.find(row => row.version === 128).name, "shared_sso_schema");
    assert.equal(after.find(row => row.version === 129).name, "certops_acme_store_cancelled");
    assert.equal(after.find(row => row.version === 136).name, "workspace_weekly_digest_day");
    assert.equal(after.find(row => row.version === 137).name, "certops_agent_log_disabled_reason");
    assert.equal(after.find(row => row.version === 139).name, "certops_identity_restore");
    assert.equal(after.find(row => row.version === 140).name, "certops_acme_file_issuance_receipts");
    assert.equal(after.find(row => row.version === 141).name, "workspace_automation_tokens");
    assert.equal(after.find(row => row.version === 142).name, "automation_renewal_requests");
    assert.equal(after.find(row => row.version === 148).name, "system_admin_membership_origin");
    assert.equal(after.at(-1).version, 150);
    assert.equal(after.at(-1).name, "workspace_automatic_owner_contact");
    assert.ok((await target.query("SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='recipient_verified_email'")).rowCount);
    assert.ok((await target.query("SELECT 1 FROM pg_trigger WHERE tgname='recipient_member_verification_preserve_revocation'")).rowCount);
    migrate();
    assert.deepEqual((await target.query("SELECT * FROM migrations ORDER BY version")).rows, after);
    assert.equal((await readSettings()).weekly_digest_day, 7);
  } finally {
    await target.end();
    await admin.query(`DROP DATABASE IF EXISTS ${database}`);
    await admin.end();
  }
});
