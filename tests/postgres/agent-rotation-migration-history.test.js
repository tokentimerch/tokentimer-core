"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { test } = require("node:test");
const { Pool } = require("pg");

assert.equal(process.env.RV_TEST_DB_HOST, "127.0.0.1");
assert.match(process.env.RV_TEST_DB_PORT || "", /^\d+$/);
assert.ok(process.env.RV_TEST_DB_USER);
const connection = { host: "127.0.0.1", port: Number(process.env.RV_TEST_DB_PORT), user: process.env.RV_TEST_DB_USER, password: process.env.RV_TEST_DB_PASSWORD };
const entry = path.resolve(__dirname, "../../apps/api/migrations/migrate.js");

async function withDatabase(run) {
  const database = `agent_rotation_${randomUUID().replaceAll("-", "")}_test`;
  assert.match(database, /^agent_rotation_[a-f0-9]{32}_test$/);
  const admin = new Pool({ ...connection, database: "postgres" });
  let target;
  try {
    await admin.query(`CREATE DATABASE ${database}`);
    target = new Pool({ ...connection, database });
    const env = { ...process.env, NODE_ENV: "test", DB_HOST: connection.host, DB_PORT: String(connection.port), DB_USER: connection.user, DB_PASSWORD: connection.password, DB_NAME: database, DISABLE_ADMIN_BOOTSTRAP: "true" };
    delete env.DB_SSL; delete env.PGSSLROOTCERT; delete env.DATABASE_URL;
    function migrate(maxVersion, fails = false, reviewedPreview = false, rotationPreview = false, retirementRotationPreview = false) {
      const source = `const m=require(${JSON.stringify(entry)}); ${maxVersion ? `for(let i=m.migrations.length-1;i>=0;i--)if(m.migrations[i].version>${maxVersion})m.migrations.splice(i,1);` : ""} ${reviewedPreview ? `const {composeMigrations}=require("./apps/api/migrations/compose-migrations"); const original=m.migrations.filter(x=>x.version<=85||[92,93].includes(x.version)); const names=["operator_connections","operator_enrollment_grants","operator_action_requests"]; const prior=[...original,...names.map((name,i)=>({...m.migrations.find(x=>x.name===name),version:94+i}))]; const legacy=m.migrations.filter(x=>!(x.version>=115&&x.version<=121)&&x.version<125&&!["certops_retirement_dossiers","certops_material_reconciliation","distribution_pagerduty_recovery","certops_observed_revocation"].includes(x.name)); const preview=composeMigrations(legacy,prior); m.migrations.splice(0,m.migrations.length,...preview);` : ""} ${rotationPreview ? `const old=m.migrations.filter(x=>x.version<=85||(x.version>=92&&x.version<=95)||(x.version>=98&&x.version<=111)||["agent_credential_rotations","agent_credential_rotation_ack"].includes(x.name)).map(x=>x.name==="agent_credential_rotations"?{...x,version:112}:x.name==="agent_credential_rotation_ack"?{...x,version:113}:x); m.migrations.splice(0,m.migrations.length,...old);` : ""} ${retirementRotationPreview ? `const names=["certops_retirement_dossiers","certops_period_creator_delete","recipient_member_verification","auto_sync_owner_username","certops_material_reconciliation","agent_credential_rotations","agent_credential_rotation_ack"];const old=[...m.migrations.filter(x=>x.version<=108),...names.map((name,i)=>({...m.migrations.find(x=>x.name===name),version:109+i}))];m.migrations.splice(0,m.migrations.length,...old);` : ""} m.runMigrations().then(()=>process.exit(0),e=>{console.error(e);process.exit(1)});`;
      const result = spawnSync(process.execPath, ["-e", source], { env, encoding: "utf8", timeout: 90000, maxBuffer: 8 * 1024 * 1024 });
      const output = String(result.error || "") + result.stdout + result.stderr;
      assert.equal(result.status, fails ? 1 : 0, output.slice(-6000));
      return output;
    }
    await run({ target, migrate });
  } finally {
    if (target) await target.end();
    await admin.query(`DROP DATABASE IF EXISTS ${database}`);
    await admin.end();
  }
}
const ledger = async db => (await db.query("SELECT version,name,executed_at::text FROM migrations ORDER BY version")).rows;

const releaseTail = [
  "distribution_pagerduty_recovery",
  "store_issuance_explicit_renewal_consent",
  "certops_acme_store_enrollment_identity",
  "certops_adcs_expected_identity_receipts",
  "certops_windows_iis_consent",
  "certops_material_adcs_operation_union",
  "certops_iis_absence_proofs",
  "certops_enrollment_jobs_index",
  "certops_observed_revocation",
  "agent_credential_rotations",
  "agent_credential_rotation_ack",
  "certops_adcs_preflight_lookup_index",
  "certops_adcs_receipt_deadline",
  "auto_sync_creation_expiration",
  "shared_sso_schema",
  "certops_acme_store_cancelled",
];
const destinationTail = [
  "workspace_automation_tokens",
  "automation_renewal_requests",
  "certops_deployment_destination_operations",
  "certops_deployment_destination_ownership",
  "certops_deployment_destination_observation",
  "certops_controller_destination_domain_fence",
  "certops_destination_ownership_transition",
];
const rotationNames = new Set(["agent_credential_rotations", "agent_credential_rotation_ack"]);
const rowsAt = (names, first) => names.map((name, index) => ({ version: first + index, name }));
const logReason = { version: 137, name: "certops_agent_log_disabled_reason" };
const storeOnly = { version: 138, name: "certops_store_only_connector" };
const restore = { version: 139, name: "certops_identity_restore" };
const receipts = { version: 140, name: "certops_acme_file_issuance_receipts" };
const automationTokens = { version: 141, name: "workspace_automation_tokens" };
const automationRenewals = { version: 142, name: "automation_renewal_requests" };
const adminOrigin = { version: 148, name: "system_admin_membership_origin" };
const ownerContact = { version: 150, name: "workspace_automatic_owner_contact" };
const digest = { version: 136, name: "workspace_weekly_digest_day" };
const soloApproval = require(entry).migrations.filter(({ name }) => name === "certops_solo_approval_authority")
  .map(({ version, name }) => ({ version, name }));
const canonicalUpgradeTail = [...rowsAt(releaseTail, 114), ...soloApproval, digest, logReason, storeOnly, restore, receipts, ...rowsAt(destinationTail, 141), adminOrigin, ownerContact];
const independentTail = [...soloApproval.map(({ name }) => name), digest.name, logReason.name, storeOnly.name, restore.name, receipts.name,
  ...destinationTail, adminOrigin.name, ownerContact.name];
const combinedUpgradeTail = [...releaseTail.filter(name => !rotationNames.has(name)), ...independentTail];

test("fresh database applies the canonical rotation pair and restarts unchanged", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate();
    const before = await ledger(target);
    assert.deepEqual(before.filter(row => row.version >= 114).map(({ version, name }) => ({ version, name })), canonicalUpgradeTail);
    migrate();
    assert.deepEqual(await ledger(target), before);
  });
});
test("previous canonical rotation 114/115 remains unchanged while recovery appends", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate(113);
    const fs = require("node:fs");
    const migrationDir = path.dirname(entry);
    await target.query(fs.readFileSync(path.join(migrationDir, "123-agent-credential-rotations.sql"), "utf8"));
    await target.query(fs.readFileSync(path.join(migrationDir, "124-agent-rotation-ack.sql"), "utf8"));
    await target.query("INSERT INTO migrations(version,name) VALUES (114, 'agent_credential_rotations'), (115, 'agent_credential_rotation_ack')");
    const before = await ledger(target);
    assert.deepEqual(before.slice(-2).map(({version,name}) => ({version,name})), [
      { version: 114, name: "agent_credential_rotations" },
      { version: 115, name: "agent_credential_rotation_ack" },
    ]);
    migrate();
    const after = await ledger(target);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.deepEqual(after.slice(before.length).map(({version,name}) => ({version,name})), rowsAt(combinedUpgradeTail, 116));
    migrate();
    assert.deepEqual(await ledger(target), after);
  });
});
test("rotation preview retains identities when reserved independent schemas arrive", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate(113);
    const fs = require("node:fs");
    const migrationDir = path.dirname(entry);
    await target.query(fs.readFileSync(path.join(migrationDir, "123-agent-credential-rotations.sql"), "utf8"));
    await target.query(fs.readFileSync(path.join(migrationDir, "124-agent-rotation-ack.sql"), "utf8"));
    await target.query("INSERT INTO migrations(version,name) VALUES (114, 'agent_credential_rotations'), (115, 'agent_credential_rotation_ack')");
    const before = await ledger(target);
    migrate();
    const after = await ledger(target);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.equal(after.length, before.length + combinedUpgradeTail.length);
    for (const table of ["certops_acme_store_enrollments", "certops_adcs_expected_identity_receipts", "certops_windows_iis_renewal_consumers"]) {
      assert.equal((await target.query("SELECT to_regclass($1) AS name", [table])).rows[0].name, table);
    }
    migrate();
    assert.deepEqual(await ledger(target), after);
  });
});
for (const version of [108, 111, 113, 114]) {
  test(`released Core ledger through ${version} appends rotation once without rewriting history`, { timeout: 120000 }, async () => {
    await withDatabase(async ({ target, migrate }) => {
      migrate(version);
      const before = await ledger(target);
      assert.equal(before.at(-1).version, version);
      migrate();
      const after = await ledger(target);
      assert.deepEqual(after.filter(row => row.version <= version), before);
      assert.deepEqual(after.filter(row => row.version >= 114).map(({ version: n, name }) => ({ version: n, name })), canonicalUpgradeTail);
      const relation = await target.query("SELECT to_regclass('certops_agent_credential_rotations') AS name");
      assert.equal(relation.rows[0].name, "certops_agent_credential_rotations");
      migrate();
      assert.deepEqual(await ledger(target), after);
    });
  });
}

test("reviewed noncanonical preview retains applied rotation identities on restart", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate(undefined, false, true);
    const before = await ledger(target);
    assert.equal(before.find(row => row.name === "agent_credential_rotations").version, 110);
    assert.equal(before.find(row => row.name === "agent_credential_rotation_ack").version, 111);
    migrate();
    const after = await ledger(target);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.deepEqual(after.slice(before.length).map(({ version, name }) => ({ version, name })),
      rowsAt([
        "auto_sync_creation_expiration", "certops_retirement_dossiers", "certops_material_reconciliation",
        "distribution_pagerduty_recovery", "certops_observed_revocation",
        "store_issuance_explicit_renewal_consent", "certops_acme_store_enrollment_identity",
        "certops_adcs_expected_identity_receipts", "certops_windows_iis_consent",
        "certops_material_adcs_operation_union", "certops_iis_absence_proofs", "certops_enrollment_jobs_index",
        "certops_adcs_preflight_lookup_index", "certops_adcs_receipt_deadline",
        "shared_sso_schema", "certops_acme_store_cancelled", ...independentTail,
      ], 120));
    migrate();
    assert.deepEqual(await ledger(target), after);
  });
});
for (const [version, name] of [[109, "agent_credential_rotations"], [110, "agent_credential_rotation_ack"]]) {
  test(`ambiguous preview ${version}/${name} is rejected without SQL or ledger changes`, { timeout: 120000 }, async () => {
    await withDatabase(async ({ target, migrate }) => {
      migrate(108);
      await target.query("INSERT INTO migrations(version,name) VALUES($1,$2)", [version, name]);
      const before = await ledger(target);
      assert.equal((await target.query("SELECT to_regclass('certops_agent_credential_rotations') AS name")).rows[0].name, null);
      assert.match(migrate(undefined, true), /Unsupported ambiguous agent credential rotation preview history/);
      assert.deepEqual(await ledger(target), before);
      assert.equal((await target.query("SELECT to_regclass('certops_agent_credential_rotations') AS name")).rows[0].name, null);
    });
  });
}

test("reviewed preview with a missing historical row fails without ledger changes", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate(undefined, false, true);
    await target.query("DELETE FROM migrations WHERE version=105");
    const before = await ledger(target);
    assert.match(migrate(undefined, true), /Unsupported Core migration history/);
    assert.deepEqual(await ledger(target), before);
  });
});

test("complete earlier rotation preview upgrades and replays without rewriting its ledger", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    // Reconstruct the candidate's recorded identities using retained migration SQL.
    migrate(undefined, false, false, true);
    const before = await ledger(target);
    assert.equal(before.length, 105);
    assert.deepEqual(before.slice(-2).map(({ version, name }) => ({ version, name })), [
      { version: 112, name: "agent_credential_rotations" },
      { version: 113, name: "agent_credential_rotation_ack" },
    ]);
    migrate();
    const after = await ledger(target);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.deepEqual(after.slice(before.length).map(({ version, name }) => ({ version, name })), rowsAt([
      "certops_distribution_lifecycle", "certops_distribution_incident_delivery", "certops_stable_consumer_discovery",
      "certops_material_cleanup", "certops_consumer_verification_failures", "certops_distribution_resolution_delivery",
      "certops_consumer_staging", "certops_review_authority_epochs", "certops_retirement_dossiers",
      "certops_material_reconciliation", ...combinedUpgradeTail,
    ], 114));
    migrate();
    assert.deepEqual(await ledger(target), after);
  });
});

test("retirement preview with applied rotation preserves real SQL and appends recovery once", { timeout: 120000 }, async () => {
  await withDatabase(async ({ target, migrate }) => {
    migrate(undefined, false, false, false, true);
    const before = await ledger(target);
    assert.deepEqual(before.slice(-2).map(({version,name}) => ({version,name})), [
      {version:114,name:"agent_credential_rotations"}, {version:115,name:"agent_credential_rotation_ack"},
    ]);
    migrate();
    const after = await ledger(target);
    assert.deepEqual(after.slice(0, before.length), before);
    assert.deepEqual(after.slice(before.length).map(({version,name}) => ({version,name})), rowsAt(combinedUpgradeTail, 116));
    migrate();
    assert.deepEqual(await ledger(target), after);
  });
});
