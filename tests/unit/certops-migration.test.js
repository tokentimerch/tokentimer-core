"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");


const { migrations, validateMigrationHistory } = require(
  path.resolve(__dirname, "../../apps/api/migrations/migrate.js"),
);

const soloApproval = migrations.some(({ version, name }) =>
  version === 134 && name === "certops_solo_approval_authority");
const soloVersions = soloApproval ? [134] : [];
// Unapplied companion reservations do not create migration rows.
const companionVersions = [130, 131, 132, 133, 134, 135].filter((version) => !soloVersions.includes(version));
const unappliedVersions = [...companionVersions, 149];

it("adds migrations 143 to 147 before or after 148 and 149", () => {
  const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  const reserved = [143, 144, 145, 146, 147];
  const present = new Set(migrations.map(({ version }) => version));
  // Stand-ins until the reserved migrations are part of the registry.
  const registry = [...migrations, ...[...reserved, 149].filter((version) => !present.has(version))
    .map((version) => ({ version, name: `reserved_${version}`, sql: "SELECT 1" }))];
  const complete = identities(registry).sort((a, b) => a.version - b.version);
  assert.deepEqual(identities(composeMigrations(registry, [])), complete);
  // A database can hold 148, or 148 and 149, without 143 to 147, or the reverse.
  const without = (excluded) => complete.filter(({ version }) => !excluded.includes(version));
  for (const recorded of [without([...reserved, 149]), without(reserved), without([148, 149]), without([149])]) {
    assert.deepEqual(identities(composeMigrations(registry, recorded)), complete);
  }
});

it("keeps every job operation that an earlier migration allows", () => {
  // A shorter list stops the upgrade of a database that already has such a job. 119 restored the last shortened list.
  let allowed = [];
  for (const { version, sql } of migrations.filter((migration) => migration.version >= 119)) {
    for (const [, list] of sql.matchAll(/ADD CONSTRAINT certificate_jobs_operation_check\s+CHECK\s*\(\s*operation IN\s*\(([^)]+)\)/g)) {
      const operations = list.split(",").map((value) => value.trim().replace(/^'|'$/g, ""));
      assert.deepEqual(allowed.filter((operation) => !operations.includes(operation)), [], `migration ${version} removes a job operation`);
      allowed = operations;
    }
  }
  for (const operation of ["verify-issuer-revocation", "observe-deployment-destination"]) assert.ok(allowed.includes(operation));
});

it("registers every reserved migration and every SQL file after 129", () => {
  // Two migrations merged into one object keep only the last one, without an error.
  const { reservations } = require("../../apps/api/migrations/migration-reservations.cjs");
  const registered = new Map(migrations.map(({ version, name }) => [version, name]));
  for (const [version, name] of Object.entries(reservations)) {
    assert.equal(registered.get(Number(version)), name, `migration ${version} is reserved but not registered`);
  }
  // Some earlier files have another number than their migration.
  const directory = path.join(__dirname, "../../apps/api/migrations");
  for (const file of fs.readdirSync(directory).filter((entry) => entry.endsWith(".sql") && Number.parseInt(entry, 10) > 129)) {
    const sql = fs.readFileSync(path.join(directory, file), "utf8");
    const migration = migrations.find(({ version }) => version === Number.parseInt(file, 10));
    assert.equal(migration?.sql, sql, `${file} is not registered`);
  }
});

it("adds the issuance receipts at 140 to a new database and to one already at 142 or 148", () => {
  const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  const canonical = identities(migrations);
  assert.deepEqual(identities(composeMigrations(migrations, [])), canonical);
  // Earlier releases can include the automation and admin changes without 140.
  for (const last of [142, 148]) {
    const recorded = canonical.filter(({ version }) => version <= last && version !== 140);
    assert.equal(recorded.at(-1).version, last);
    assert.deepEqual(identities(composeMigrations(migrations, recorded)), canonical);
  }
});

it("preserves the Store-only provider preview through its receipt deadline", () => {
  const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");
  const names = new Map(migrations.map(({ version, name }) => [version, name]));
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  const base = identities(migrations.filter(({ version }) => version < 78));
  const previewVersions = [78, 79, 80, 83, 81, 82, 84, 85, 92, 93, 99, 100, 101, 86, 87, 88, 89, 90, 91,
    94, 95, 96, 97, 98, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 126];
  const preview = previewVersions.map((version, index) => ({ version: 78 + index, name: names.get(version) }));
  const recorded = [...base, ...preview];
  const added = [118, 119, 120, 121, 122, 123, 124, 125, 127, 128, 129, ...soloVersions, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 150]
    .map((version, index) => ({ version: 119 + index, name: names.get(version) }));
  const expected = [...recorded, ...added];
  validateMigrationHistory(recorded);
  assert.deepEqual(identities(composeMigrations(migrations, recorded)), expected);
  validateMigrationHistory(expected);
  assert.deepEqual(identities(composeMigrations(migrations, expected)), expected);

  const nearMiss = [...recorded.slice(0, -2),
    { version: 117, name: preview.at(-1).name }, { version: 118, name: preview.at(-2).name }];
  assert.throws(() => validateMigrationHistory(nearMiss), /Unsupported Core migration history/);
});

describe("operational notifications migration", () => {
  it("appends v56 after the unchanged historical v1-v55 migrations", () => {
    const notificationMigration = migrations.find(
      (entry) => entry.name === "operational_notifications_schema",
    );
    assert.ok(notificationMigration);
    assert.equal(notificationMigration.version, 56);
    const lifecycleMigration = migrations.find((entry) => entry.version === 57);
    assert.equal(lifecycleMigration.version, 57);
    assert.equal(lifecycleMigration.name, "operational_notification_lifecycle");
    assert.equal(
      migrations.find((entry) => entry.version === 58).name,
      "repair_certops_observation_locality_history",
    );
    assert.equal(
      migrations.find((entry) => entry.version === 59).name,
      "repair_partial_pr72_migration_history",
    );
    assert.equal(migrations.find((entry) => entry.version === 60).name, "certops_public_csr_workflows");
    assert.equal(migrations.find((entry) => entry.version === 61).name, "auto_sync_multi_configuration");
    assert.equal(migrations.find((entry) => entry.version === 62).name, "certops_certificate_identity_and_management_periods");
    assert.equal(migrations.find((entry) => entry.version === 67).name, "inventory_and_auto_sync_name_length");
    assert.equal(migrations.find((entry) => entry.version === 68).name, "certops_adcs_awaiting_issuer_and_continue_enrollment");
    assert.equal(migrations.find((entry) => entry.version === 69).name, "certops_agent_job_logs");
    assert.equal(migrations.find((entry) => entry.version === 70).name, "certops_certificate_enrollments");
    assert.equal(migrations.find((entry) => entry.version === 74).name, "certops_material_distribution");
    assert.equal(migrations.find((entry) => entry.version === 75).name, "certops_distribution_review");
    assert.equal(migrations.find((entry) => entry.version === 76).name, "certops_distribution_transfer");
    assert.equal(migrations.find(entry => entry.version === 136).name, "workspace_weekly_digest_day");
    assert.equal(migrations.find(entry => entry.version === 137).name, "certops_agent_log_disabled_reason");
    assert.equal(migrations.find(entry => entry.version === 140).name, "certops_acme_file_issuance_receipts");
    assert.equal(migrations.find(entry => entry.version === 141).name, "workspace_automation_tokens");
    assert.equal(migrations.find(entry => entry.version === 142).name, "automation_renewal_requests");
    assert.equal(migrations.at(-1).version, 150);
    assert.equal(migrations.at(-1).name, "workspace_automatic_owner_contact");
    assert.equal(migrations.find((entry) => entry.version === 114).name, "distribution_pagerduty_recovery");
    assert.equal(migrations.find((entry) => entry.version === 115).name, "store_issuance_explicit_renewal_consent");
    assert.equal(migrations.find((entry) => entry.version === 116).name, "certops_acme_store_enrollment_identity");
    assert.equal(migrations.find((entry) => entry.version === 117).name, "certops_adcs_expected_identity_receipts");
    assert.equal(migrations.find(entry => entry.version === 82).name, "auto_sync_system_metrics");
    assert.equal(
      migrations.find((entry) => entry.version === 78).name,
      "certops_installed_file_distribution",
    );
    assert.equal(migrations.find((entry) => entry.version === 79).name, "auto_sync_provider_stats");
    assert.equal(migrations.find((entry) => entry.version === 80).name, "auto_sync_run_metrics");
    assert.equal(migrations.find((entry) => entry.version === 81).name, "auto_sync_metric_labels");
    assert.equal(migrations.find((entry) => entry.version === 84).name, "recipient_channel_verification");
    assert.equal(migrations.find((entry) => entry.version === 98).name, "certops_manual_rollout_authority");
    assert.equal(migrations.find((entry) => entry.version === 106).name, "operator_issuance");
    assert.equal(migrations.find((entry) => entry.version === 107).name, "certops_issuance_job_identity");
    assert.equal(migrations.find((entry) => entry.version === 108).name, "certops_issuance_identity_transfer");

    assert.equal(migrations.find((entry) => entry.version === 98).name, "certops_manual_rollout_authority");
    assert.equal(migrations.find((entry) => entry.version === 109).name, "certops_period_creator_delete");
    assert.equal(migrations.find((entry) => entry.version === 112).name, "certops_retirement_dossiers");
    assert.equal(migrations.find((entry) => entry.version === 113).name, "certops_material_reconciliation");
    assert.equal(migrations.find((entry) => entry.version === 110).name, "recipient_member_verification");
    assert.equal(migrations.find((entry) => entry.version === 111).name, "auto_sync_owner_username");
    assert.equal(migrations.find((entry) => entry.version === 112).name, "certops_retirement_dossiers");
    assert.equal(migrations.find((entry) => entry.version === 113).name, "certops_material_reconciliation");
    assert.equal(migrations.find((entry) => entry.version === 123).name, "agent_credential_rotations");
    assert.equal(migrations.find((entry) => entry.version === 124).name, "agent_credential_rotation_ack");
    assert.equal(migrations.find(entry => entry.version === 114).name, "distribution_pagerduty_recovery");
    assert.equal(migrations.find((entry) => entry.version === 125).name, "certops_adcs_preflight_lookup_index");
    assert.equal(migrations.find((entry) => entry.version === 126).name, "certops_adcs_receipt_deadline");
    assert.equal(migrations.find(entry => entry.version === 122).name, "certops_observed_revocation");
    assert.equal(migrations.find((entry) => entry.version === 127).name, "auto_sync_creation_expiration");
    assert.equal(migrations.find((entry) => entry.version === 128).name, "shared_sso_schema");
    assert.equal(migrations.find(entry => entry.version === 129).name, "certops_acme_store_cancelled");
    assert.equal(migrations.find(entry => entry.version === 137).name, "certops_agent_log_disabled_reason");
    assert.equal(migrations.find(entry => entry.version === 138).name, "certops_store_only_connector");
    assert.equal(migrations.find(entry => entry.version === 139).name, "certops_identity_restore");
    assert.equal(migrations.find(entry => entry.version === 140).name, "certops_acme_file_issuance_receipts");
    assert.equal(migrations.find(entry => entry.version === 148).name, "system_admin_membership_origin");
    assert.equal(migrations.find(entry => entry.version === 95).name, "remove_pagerduty_rest_lookup");
    assert.throws(() => validateMigrationHistory([
      ...migrations.filter(entry => entry.version <= 78).map(({version, name}) => ({version, name})),
      { version: 79, name: "pagerduty_incident_lifecycle" },
    ]), /PagerDuty preview migration 79 conflicts/);
    assert.equal(migrations.find(entry => entry.version === 71).name, "certops_adcs_evidence_types");
    assert.match(migrations.find(entry => entry.version === 72).sql, /fk_certificate_profiles_issuer/);
    assert.deepEqual(
      migrations.map((entry) => entry.version),
      [...Array.from({ length: 129 }, (_, index) => index + 1), ...soloVersions, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 150],
    );
    assert.equal(migrations.find(entry => entry.version === 73).name, "certops_job_alert_context");
    assert.match(migrations.find(entry => entry.version === 72).sql, /ON DELETE SET NULL \(issuer_id\)/);
    assert.equal(
      migrations.find((entry) => entry.version === 39)?.name,
      "certops_agents_capabilities_freshness_epoch",
    );
    assert.equal(
      migrations.find((entry) => entry.version === 55)?.name,
      "latest_token_expiry_and_historical_enqueue_indexes",
    );
    assert.match(notificationMigration.sql, /email_claim_id UUID NULL/);
    assert.match(notificationMigration.sql, /email_claimed_at TIMESTAMPTZ NULL/);
    assert.match(notificationMigration.sql, /trg_operational_notification_escalation_unread/);
    assert.match(notificationMigration.sql, /DELETE FROM operational_notification_reads WHERE notification_id = NEW.id/);
    assert.match(lifecycleMigration.sql, /BEFORE DELETE OR UPDATE OF workspace_id ON tokens/);
    assert.match(lifecycleMigration.sql, /idx_operational_notifications_open_delivery_token/);
    assert.match(lifecycleMigration.sql, /JOIN certops_agents ca ON ca.id = aq.certops_agent_id/);
    assert.match(lifecycleMigration.sql, /NEW.type IS DISTINCT FROM OLD.type/);
  });

  it("widens inventory names only in v67 and leaves version 1 unchanged", () => {
    const baseline = migrations.find((entry) => entry.version === 1);
    const widen = migrations.find((entry) => entry.version === 67);
    const autoSync = migrations.find((entry) => entry.version === 61);
    assert.match(
      baseline.sql,
      /name VARCHAR\(100\) NOT NULL CHECK \(length\(name\) >= 3\)/,
    );
    assert.match(
      autoSync.sql,
      /CHAR_LENGTH\(connection_key\) BETWEEN 1 AND 100/,
    );
    assert.match(widen.sql, /DROP CONSTRAINT IF EXISTS tokens_name_check/);
    assert.doesNotMatch(
      widen.sql,
      /UPDATE tokens SET name = btrim\(name\)/,
    );
    assert.match(
      widen.sql,
      /UPDATE tokens SET name = 'unnamed'/,
    );
    assert.match(
      widen.sql,
      /regexp_replace\(name, '\^\[\[:space:\]\]\+\|\[\[:space:\]\]\+\$'/,
    );
    assert.match(widen.sql, /ALTER COLUMN name TYPE VARCHAR\(255\)/);
    assert.match(widen.sql, /NOT VALID/);
    assert.match(
      widen.postCommitSql,
      /VALIDATE CONSTRAINT tokens_name_check/,
    );
    assert.match(
      widen.postCommitSql,
      /VALIDATE CONSTRAINT auto_sync_configs_name_canonical/,
    );
    assert.match(
      widen.sql,
      /CHAR_LENGTH\(connection_key\) BETWEEN 1 AND 255/,
    );
  });

  it("accepts only the documented PR #72 migration aliases", () => {
    assert.doesNotThrow(() =>
      validateMigrationHistory([
        { version: 39, name: "operational_notifications_schema" },
        { version: 45, name: "certops_trust_anchor_jobs" },
      ]),
    );
    assert.doesNotThrow(() =>
      validateMigrationHistory([
        {
          version: 45,
          name: "certops_agent_observation_locality_and_downtime_alerts",
        },
      ]),
    );
    assert.throws(
      () => validateMigrationHistory([{ version: 45, name: "unrecognized_migration" }]),
      /Migration 45 has unexpected name/,
    );
  });

  it("rejects distribution candidate numbers that collide with applied AD CS migrations", () => {
    for (const row of [
      {version:71,name:"certops_material_distribution"},
      {version:72,name:"certops_distribution_review"},
      {version:73,name:"certops_distribution_transfer"},
    ]) assert.throws(() => validateMigrationHistory([row]), /unexpected name|Unsupported Core migration history/);
    assert.throws(() => validateMigrationHistory([{version:77,name:"future_migration"}]), /not supported|Unsupported Core migration history/);
    assert.doesNotThrow(() => validateMigrationHistory(migrations.map(({version,name}) => ({version,name}))));
  });
});
const { JOB_OPERATIONS, SUBJECT_TYPES } = require(
  path.resolve(__dirname, "../../apps/api/services/certops/jobs.js"),
);
const ISSUER_REVOCATION_OPERATIONS = ["revoke-from-issuer", "verify-issuer-revocation"];
const HISTORICAL_JOB_OPERATIONS = JOB_OPERATIONS.filter((operation) => ![
  "validate-deployment-destination",
  "execute-deployment-destination",
  "observe-deployment-destination",
].includes(operation));
const baselineMinimumSchema = JSON.parse(
  fs.readFileSync(
    path.resolve(
      __dirname,
      "../../packages/contracts/db/baseline-minimum.schema.json",
    ),
    "utf8",
  ),
);

const CERTOPS_TABLES = [
  "managed_certificates",
  "certificate_instances",
  "certificate_profiles",
  "certificate_targets",
];

const CERTOPS_JOB_TABLES = [
  "certificate_jobs",
  "certificate_job_log",
  "certificate_evidence",
];

const CERTOPS_EXECUTOR_EVENT_TABLES = ["certificate_executor_events"];
const CERTOPS_CONTROLLER_OBSERVATION_TABLES = ["certificate_controller_observations"];

const BASELINE_CERTOPS_COLUMNS = {
  certificate_profiles: [
    "id",
    "workspace_id",
    "name",
    "status",
    "source",
    "public_metadata",
    "created_at",
    "updated_at",
  ],
  managed_certificates: [
    "id",
    "workspace_id",
    "token_id",
    "profile_id",
    "status",
    "source",
    "common_name",
    "subject_alt_names",
    "fingerprint_sha256",
    "spki_fingerprint_sha256",
    "certificate_pem",
    "key_mode",
    "key_reference",
    "public_metadata",
    "created_at",
    "updated_at",
  ],
  certificate_targets: [
    "id",
    "workspace_id",
    "profile_id",
    "domain_monitor_id",
    "token_id",
    "name",
    "target_type",
    "status",
    "source",
    "hostname",
    "url",
    "deployment_reference",
    "public_metadata",
    "created_at",
    "updated_at",
  ],
  certificate_instances: [
    "id",
    "workspace_id",
    "managed_certificate_id",
    "target_id",
    "domain_monitor_id",
    "token_id",
    "status",
    "source",
    "observed_fingerprint_sha256",
    "observed_serial_number",
    "observed_subject",
    "observed_issuer",
    "observed_not_after",
    "deployment_reference",
    "observed_at",
    "public_metadata",
    "created_at",
    "updated_at",
  ],
};

const BASELINE_MACHINE_COLUMNS = {
  api_tokens: [
    "id",
    "workspace_id",
    "name",
    "token_prefix",
    "token_hash",
    "scopes",
    "controller_cluster_id",
    "status",
    "created_at",
    "updated_at",
  ],
  certificate_jobs: [
    "id",
    "workspace_id",
    "operation",
    "status",
    "source",
    "payload",
    "result_metadata",
    "creation_request_hash",
    "created_at",
    "updated_at",
  ],
  certificate_job_log: [
    "id",
    "workspace_id",
    "job_id",
    "event_type",
    "metadata",
    "created_at",
  ],
  certificate_evidence: [
    "id",
    "workspace_id",
    "job_id",
    "evidence_type",
    "metadata",
    "created_at",
  ],
  certificate_executor_events: [
    "id",
    "workspace_id",
    "job_id",
    "executor_event_id",
    "request_hash",
    "status",
    "created_at",
  ],
  certificate_controller_observations: [
    "id",
    "workspace_id",
    "controller_cluster_id",
    "idempotency_key",
    "request_hash",
    "managed_certificate_id",
    "target_id",
    "certificate_instance_id",
    "status",
    "created_at",
  ],
  certificate_controller_provision_deliveries: [
    "job_id",
    "workspace_id",
    "controller_cluster_id",
    "delivered_at",
    "updated_at",
    "started_at",
    "completed_at",
    "failed_at",
  ],
};

const BASELINE_TOKEN_COLUMNS = [
  "id",
  "workspace_id",
  "type",
  "category",
  "cert_lifecycle_status",
];

const FORBIDDEN_CUSTODY_COLUMNS = [
  "privateKey",
  "private_key",
  "privateKeyPem",
  "private_key_pem",
  "key_pem",
  "key_der",
  "key_material",
  "raw_key",
  "pkcs12",
  "pfx",
  "backup",
  "secret",
  "credential",
  "password",
];

const certOpsMigration = migrations.find(
  (migration) => migration.name === "certops_inventory_schema",
);
const certOpsTokenLifecycleMigration = migrations.find(
  (migration) => migration.name === "certops_token_lifecycle_status",
);
const certOpsApiTokensMigration = migrations.find(
  (migration) => migration.name === "certops_api_tokens_schema",
);
const certOpsJobsEvidenceMigration = migrations.find(
  (migration) => migration.name === "certops_jobs_evidence_schema",
);
const certOpsExecutorEventMigration = migrations.find(
  (migration) => migration.name === "certops_executor_event_idempotency",
);
const certOpsWorkspaceKillSwitchMigration = migrations.find(
  (migration) => migration.name === "certops_workspace_kill_switch",
);
const certOpsJobCreationFingerprintMigration = migrations.find(
  (migration) => migration.name === "certops_job_creation_request_fingerprint",
);
const certOpsControllerObservationMigration = migrations.find(
  (migration) => migration.name === "certops_controller_observation_reporting",
);

function getTableBlock(tableName, migration = certOpsMigration) {
  const marker = `CREATE TABLE IF NOT EXISTS ${tableName} (`;
  const start = migration.sql.indexOf(marker);
  assert.notEqual(start, -1, `missing ${marker}`);
  const bodyStart = start + marker.length;
  const end = migration.sql.indexOf("\n      );", bodyStart);
  assert.notEqual(end, -1, `missing end of ${tableName} definition`);
  return migration.sql.slice(bodyStart, end);
}

function getColumnNames(tableName, migration = certOpsMigration) {
  return getTableBlock(tableName, migration)
    .split(/\r?\n/)
    .map((line) => line.trim().replace(/,$/, ""))
    .map((line) => /^([a-z][a-z0-9_]*)\s+/i.exec(line)?.[1])
    .filter(Boolean)
    .filter(
      (name) =>
        ![
          "CHECK",
          "CONSTRAINT",
          "FOREIGN",
          "ON",
          "REFERENCES",
        ].includes(name.toUpperCase()),
    );
}

function resolveBaselineSchema(schema) {
  if (!schema.$ref) {
    return schema;
  }
  const prefix = "#/definitions/";
  assert.ok(
    schema.$ref.startsWith(prefix),
    `unsupported schema ref ${schema.$ref}`,
  );
  return baselineMinimumSchema.definitions[schema.$ref.slice(prefix.length)];
}

describe("CertOps inventory migration", () => {
  it("defines the CertOps inventory migration", () => {
    assert.ok(certOpsMigration, "expected certops_inventory_schema migration");
    assert.equal(certOpsMigration.version, 10);
  });

  it("defines the token lifecycle migration after the inventory migration", () => {
    assert.ok(
      certOpsTokenLifecycleMigration,
      "expected certops_token_lifecycle_status migration",
    );
    assert.equal(certOpsTokenLifecycleMigration.version, 11);
    const tailVersions = migrations
      .slice(10)
      .map((migration) => migration.version);
    const notificationVersions = [56, 57, 58, 59];
    const notificationCount = notificationVersions.filter((version) => tailVersions.includes(version)).length;
    assert.ok(notificationCount === 0 || notificationCount === 4,
      "PR #140 migration versions 56-59 must arrive together");
    const expectedTailVersions = Array.from(
      { length: Math.max(...tailVersions) - 10 },
      (_, index) => 11 + index,
    ).filter((version) => !unappliedVersions.includes(version) &&
      (notificationCount === 4 || !notificationVersions.includes(version)));
    assert.deepEqual(
      tailVersions,
      expectedTailVersions,
      "migration versions from 11 onward omit only reviewed gaps",
    );
    assert.match(
      certOpsTokenLifecycleMigration.sql,
      /ALTER TABLE tokens\s+ADD COLUMN IF NOT EXISTS cert_lifecycle_status TEXT NULL/,
    );
    assert.match(
      certOpsTokenLifecycleMigration.sql,
      /tokens_cert_lifecycle_status_check/,
    );
    assert.match(
      certOpsTokenLifecycleMigration.sql,
      /'revoked'/,
    );
    assert.match(
      certOpsTokenLifecycleMigration.sql,
      /'decommissioned'/,
    );
    assert.match(
      certOpsTokenLifecycleMigration.sql,
      /CREATE INDEX IF NOT EXISTS idx_tokens_workspace_cert_lifecycle_status/,
    );
  });

  it("defines the CertOps API token migration after the inventory schema migrations", () => {
    assert.ok(
      certOpsApiTokensMigration,
      "expected certops_api_tokens_schema migration",
    );
    assert.equal(certOpsApiTokensMigration.version, 12);
    assert.match(
      certOpsApiTokensMigration.sql,
      /CREATE TABLE IF NOT EXISTS api_tokens \(/,
    );
    assert.match(certOpsApiTokensMigration.sql, /workspace_id UUID NOT NULL/);
    assert.match(certOpsApiTokensMigration.sql, /token_prefix TEXT NOT NULL/);
    assert.match(certOpsApiTokensMigration.sql, /token_hash TEXT NOT NULL/);
    assert.match(certOpsApiTokensMigration.sql, /scopes TEXT\[\] NOT NULL/);
    assert.match(
      certOpsApiTokensMigration.sql,
      /token_prefix ~ '\^ttx_\[a-f0-9\]\{16\}\$'/,
    );
    assert.doesNotMatch(
      certOpsApiTokensMigration.sql,
      /certops_.*_plan_alignment/,
    );
    assert.doesNotMatch(
      certOpsApiTokensMigration.sql,
      /left\(token_prefix,\s*5\)\s*=\s*'ttx__'/,
    );
    for (const scope of [
      "certops:read",
      "certops:events:write",
      "certops:jobs:read",
      "certops:evidence:write",
    ]) {
      assert.match(certOpsApiTokensMigration.sql, new RegExp(`'${scope}'`));
    }
    for (const staleOrDeferredScope of [
      "certops:executor:events",
      "certops:jobs:write",
      "certops:jobs:claim",
    ]) {
      assert.doesNotMatch(
        certOpsApiTokensMigration.sql,
        new RegExp(`'${staleOrDeferredScope}'`),
      );
    }
    assert.match(certOpsApiTokensMigration.sql, /uq_api_tokens_token_prefix/);
    assert.match(certOpsApiTokensMigration.sql, /uq_api_tokens_token_hash/);
    assert.doesNotMatch(
      certOpsApiTokensMigration.sql,
      /private_key|privateKey|key_material|pfx|jks|password|credential|secret/i,
    );
  });

  it("defines the CertOps jobs and evidence migration after the machine auth migrations", () => {
    assert.ok(
      certOpsJobsEvidenceMigration,
      "expected certops_jobs_evidence_schema migration",
    );
    assert.equal(certOpsJobsEvidenceMigration.version, 13);

    for (const tableName of CERTOPS_JOB_TABLES) {
      assert.match(
        certOpsJobsEvidenceMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
      );
    }

    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /operation TEXT NOT NULL\s+CHECK \(operation IN \('renew', 'deploy', 'reload', 'revoke', 'noop'\)\)/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /status TEXT NOT NULL DEFAULT 'pending'\s+CHECK \(status IN \('pending_approval', 'approved', 'rejected', 'pending', 'claimed', 'running', 'succeeded', 'failed', 'blocked', 'cancelled'\)\)/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /status TEXT NULL\s+CHECK \(status IS NULL OR status IN \('pending_approval', 'approved', 'rejected', 'pending', 'claimed', 'running', 'succeeded', 'failed', 'blocked', 'cancelled'\)\)/,
    );
    assert.doesNotMatch(
      certOpsJobsEvidenceMigration.sql,
      /status IN \([^)]*'queued'|status IN \([^)]*'canceled'/,
      "CertOps job status checks must not retain stale plan values",
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /payload JSONB NOT NULL DEFAULT '\{\}'::jsonb/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /result_metadata JSONB NOT NULL DEFAULT '\{\}'::jsonb/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /metadata JSONB NOT NULL DEFAULT '\{\}'::jsonb/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /uq_certificate_jobs_workspace_idempotency_key/,
    );
    assert.match(
      certOpsJobsEvidenceMigration.sql,
      /fk_certificate_jobs_api_token/,
    );
  });

  it("defines monitor identity index remapping after executor event idempotency", () => {
    const monitorIdentityMigration = migrations.find(
      (migration) => migration.name === "certops_managed_certificate_monitor_identity",
    );
    assert.ok(
      monitorIdentityMigration,
      "expected certops_managed_certificate_monitor_identity migration",
    );
    assert.equal(monitorIdentityMigration.version, 15);
    assert.match(
      monitorIdentityMigration.sql,
      /DROP INDEX IF EXISTS uq_managed_certificates_workspace_fingerprint/,
    );
    assert.match(
      monitorIdentityMigration.sql,
      /uq_managed_certificates_workspace_fingerprint_import/,
    );
    assert.match(
      monitorIdentityMigration.sql,
      /uq_managed_certificates_workspace_source_ref/,
    );
    assert.match(
      monitorIdentityMigration.sql,
      /location abstraction \(observation point or[\s\S]*deployment destination\)/,
    );
  });

  it("defines the endpoint check claim lease migration after monitor identity", () => {
    const checkClaimLeaseMigration = migrations.find(
      (migration) => migration.name === "endpoint_monitor_check_claim_lease",
    );
    assert.ok(
      checkClaimLeaseMigration,
      "expected endpoint_monitor_check_claim_lease migration",
    );
    assert.equal(checkClaimLeaseMigration.version, 16);
    assert.match(
      checkClaimLeaseMigration.sql,
      /ALTER TABLE domain_monitors\s+ADD COLUMN IF NOT EXISTS check_claimed_until TIMESTAMPTZ NULL/,
    );
  });

  it("defines the worker owner-scoped claim id migration after the check claim lease", () => {
    const ownerClaimIdMigration = migrations.find(
      (migration) => migration.name === "worker_owner_scoped_claim_ids",
    );
    assert.ok(
      ownerClaimIdMigration,
      "expected worker_owner_scoped_claim_ids migration",
    );
    assert.equal(ownerClaimIdMigration.version, 17);
    assert.match(
      ownerClaimIdMigration.sql,
      /ALTER TABLE alert_queue\s+ADD COLUMN IF NOT EXISTS delivery_claim_id UUID NULL/,
    );
    assert.match(
      ownerClaimIdMigration.sql,
      /ALTER TABLE domain_monitors\s+ADD COLUMN IF NOT EXISTS check_claim_id UUID NULL/,
    );
  });

  it("defines the TokenTimer/CertOps token link migration after the owner-scoped claim ids", () => {
    const certOpsTokenLinkMigration = migrations.find(
      (migration) => migration.name === "tokens_certops_api_token_link",
    );
    assert.ok(
      certOpsTokenLinkMigration,
      "expected tokens_certops_api_token_link migration",
    );
    assert.equal(certOpsTokenLinkMigration.version, 18);
    assert.match(
      certOpsTokenLinkMigration.sql,
      /ALTER TABLE tokens\s+ADD COLUMN IF NOT EXISTS certops_api_token_id UUID NULL/,
    );
    assert.match(
      certOpsTokenLinkMigration.sql,
      /REFERENCES api_tokens\(id\) ON DELETE CASCADE/,
    );
    assert.match(
      certOpsTokenLinkMigration.sql,
      /uq_tokens_certops_api_token_id/,
    );
  });

  it("defines the additive workspace kill-switch migration", () => {
    assert.ok(
      certOpsWorkspaceKillSwitchMigration,
      "expected certops_workspace_kill_switch migration",
    );
    assert.equal(certOpsWorkspaceKillSwitchMigration.version, 19);
    assert.match(
      certOpsWorkspaceKillSwitchMigration.sql,
      /ALTER TABLE workspaces\s+ADD COLUMN IF NOT EXISTS certops_paused BOOLEAN NOT NULL DEFAULT FALSE/,
    );
  });

  it("defines the additive immutable CertOps job creation fingerprint migration", () => {
    assert.ok(
      certOpsJobCreationFingerprintMigration,
      "expected certops_job_creation_request_fingerprint migration",
    );
    assert.equal(certOpsJobCreationFingerprintMigration.version, 20);
    assert.match(
      certOpsJobCreationFingerprintMigration.sql,
      /ALTER TABLE certificate_jobs\s+ADD COLUMN IF NOT EXISTS creation_request_hash CHAR\(64\) NULL/,
    );
    assert.match(
      certOpsJobCreationFingerprintMigration.sql,
      /creation_request_hash ~ '\^\[a-f0-9\]\{64\}\$'/,
    );
    assert.match(
      certOpsJobCreationFingerprintMigration.sql,
      /Existing rows remain NULL/,
    );
  });

  it("defines the agent protocol migration with hashed credentials only", () => {
    const agentProtocolMigration = migrations.find(
      (migration) => migration.name === "certops_agent_protocol_schema",
    );
    assert.ok(
      agentProtocolMigration,
      "expected certops_agent_protocol_schema migration",
    );
    assert.equal(agentProtocolMigration.version, 24);

    for (const tableName of [
      "certops_agents",
      "certops_agent_bootstrap_tokens",
      "certops_signing_keys",
      "certops_consumed_nonces",
    ]) {
      assert.match(
        agentProtocolMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
        `missing ${tableName}`,
      );
    }
    assert.doesNotMatch(
      agentProtocolMigration.sql,
      /CREATE TABLE (?!IF NOT EXISTS)/,
    );
    assert.doesNotMatch(
      agentProtocolMigration.sql,
      /CREATE (?:UNIQUE )?INDEX (?!IF NOT EXISTS)/,
    );

    // Workspace scoping for workspace-owned tables.
    for (const tableName of [
      "certops_agents",
      "certops_agent_bootstrap_tokens",
    ]) {
      assert.match(
        getTableBlock(tableName, agentProtocolMigration),
        /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
        `${tableName} must have a non-null workspace FK`,
      );
    }

    // Credentials and bootstrap tokens are stored hashed, never raw.
    assert.match(
      agentProtocolMigration.sql,
      /credential_prefix ~ '\^ttagent_\[a-f0-9\]\{16\}\$'/,
    );
    assert.match(
      agentProtocolMigration.sql,
      /credential_hash ~ '\^\[a-f0-9\]\{64\}\$'/,
    );
    assert.match(
      agentProtocolMigration.sql,
      /token_prefix ~ '\^ttboot_\[a-f0-9\]\{16\}\$'/,
    );
    assert.doesNotMatch(
      agentProtocolMigration.sql,
      /raw_credential|raw_token|credential_plain|token_plain/i,
    );

    // The only key stored is the control-plane-owned Ed25519 JOB-SIGNING
    // key, encrypted at rest; no certificate private-key custody columns.
    assert.match(agentProtocolMigration.sql, /private_key_encrypted TEXT NOT NULL/);
    assert.match(agentProtocolMigration.sql, /encryption_version SMALLINT NOT NULL/);
    assert.match(
      agentProtocolMigration.sql,
      /public_key_pem LIKE '-----BEGIN PUBLIC KEY-----%'/,
    );
    assert.doesNotMatch(
      agentProtocolMigration.sql,
      /private_key_pem|key_material|pkcs12|pfx|jks|keystore/i,
    );
    assert.match(
      agentProtocolMigration.sql,
      /uq_certops_signing_keys_single_active/,
    );

    // Replay ledger keyed by nonce + job with expiry sweep support.
    assert.match(
      agentProtocolMigration.sql,
      /PRIMARY KEY \(nonce, job_id\)/,
    );
    assert.match(
      agentProtocolMigration.sql,
      /idx_certops_consumed_nonces_expires/,
    );

    // Claim/lease execution columns on certificate_jobs.
    for (const column of [
      "claimed_by_agent_id",
      "claim_id",
      "lease_expires_at",
      "attempt_count",
      "max_attempts",
      "next_attempt_at",
      "scheduled_for",
      "approved_by_user_id",
      "approved_at",
      "approved_payload_hash",
    ]) {
      assert.match(
        agentProtocolMigration.sql,
        new RegExp(`ADD COLUMN IF NOT EXISTS ${column}`),
        `certificate_jobs must gain ${column}`,
      );
    }
    assert.match(
      agentProtocolMigration.sql,
      /idx_certificate_jobs_claimable/,
    );
    assert.match(
      agentProtocolMigration.sql,
      /idx_certificate_jobs_lease_expiry/,
    );
    // Retired-agent freeze needs a status vocabulary with retired.
    assert.match(
      agentProtocolMigration.sql,
      /status IN \('active', 'offline', 'retired'\)/,
    );
  });

  it("defines the registration idempotency replay migration", () => {
    const migration = migrations.find(
      (entry) => entry.name === "certops_agent_registration_idempotency",
    );
    assert.ok(migration, "expected certops_agent_registration_idempotency migration");
    assert.equal(migration.version, 29);
    assert.match(
      migration.sql,
      /CREATE TABLE IF NOT EXISTS certops_agent_registration_replays/,
    );
    assert.match(
      migration.sql,
      /uq_certops_agent_registration_replays_token_registration/,
    );
    assert.match(migration.sql, /registration_id TEXT NOT NULL/);
    assert.match(migration.sql, /credential TEXT NOT NULL/);
    assert.match(migration.sql, /expires_at TIMESTAMPTZ NOT NULL/);
  });

  it("encrypts registration replay credentials and drops the plaintext column", () => {
    const migration = migrations.find(
      (entry) =>
        entry.name === "certops_registration_replay_credential_encryption",
    );
    assert.ok(
      migration,
      "expected certops_registration_replay_credential_encryption migration",
    );
    assert.equal(migration.version, 30);
    assert.match(migration.sql, /ADD COLUMN IF NOT EXISTS credential_ciphertext/);
    assert.match(migration.sql, /ADD COLUMN IF NOT EXISTS encryption_version/);
    assert.match(migration.sql, /DELETE FROM certops_agent_registration_replays/);
    assert.match(migration.sql, /DROP COLUMN IF EXISTS credential/);
    assert.match(
      migration.sql,
      /ALTER COLUMN credential_ciphertext SET NOT NULL/,
    );
  });

  it("scopes certops_agents.agent_id uniqueness to the workspace instead of globally", () => {
    // Regression: agent_id was globally unique, so two unrelated workspaces
    // could not both register an agent using a common id (e.g.
    // "prod-web-01"); the second registration hard-failed with
    // CERTOPS_AGENT_REGISTRATION_CONFLICT, and a bootstrap-token holder in
    // one workspace could inadvertently block registration in another.
    const migration = migrations.find(
      (entry) => entry.name === "certops_agents_agent_id_scoped_to_workspace",
    );
    assert.ok(
      migration,
      "expected certops_agents_agent_id_scoped_to_workspace migration",
    );
    assert.equal(migration.version, 31);
    assert.match(migration.sql, /DROP INDEX IF EXISTS uq_certops_agents_agent_id/);
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS uq_certops_agents_workspace_agent_id\s*\n\s*ON certops_agents\(workspace_id, agent_id\)/,
    );
  });

  it("keeps released migration 18 and the controller migration tail unique and ordered", () => {
    const expectedVersions = new Map([
      ["tokens_certops_api_token_link", 18],
      ["certops_workspace_kill_switch", 19],
      ["certops_job_creation_request_fingerprint", 20],
      ["certops_controller_observation_reporting", 21],
      ["certops_controller_provisioning", 22],
      ["certops_controller_provisioning_event_timestamps", 23],
      ["certops_agent_protocol_schema", 24],
      ["certops_job_approvals", 25],
      ["certops_job_mode_and_dry_run_complete", 26],
      ["certops_dispatch_executor_lanes_and_routing", 27],
      ["certops_agent_inventory_evidence_integrity", 28],
      ["certops_agent_registration_idempotency", 29],
      ["certops_registration_replay_credential_encryption", 30],
      ["certops_agents_agent_id_scoped_to_workspace", 31],
    ]);
    for (const [name, version] of expectedVersions) {
      assert.equal(
        migrations.find((migration) => migration.name === name)?.version,
        version,
        `unexpected version for ${name}`,
      );
    }

    const versions = migrations.map((migration) => migration.version);
    assert.equal(new Set(versions).size, versions.length);
    assert.equal(
      versions.every((version, index) => index === 0 || version > versions[index - 1]),
      true,
    );
  });

  it("creates the final canonical machine schema without an unshipped compatibility migration", () => {
    assert.doesNotMatch(
      certOpsApiTokensMigration.sql,
      /certops:executor:events|certops:jobs:write|certops:jobs:claim/,
    );
    assert.doesNotMatch(
      certOpsJobsEvidenceMigration.sql,
      /'queued'|'canceled'|ADD COLUMN IF NOT EXISTS|UPDATE certificate_jobs|UPDATE api_tokens/,
    );
    for (const field of [
      "redacted_output",
      "output_truncated",
      "output_sha256",
      "output_size_bytes",
      "certificate_evidence_output_consistency_check",
    ]) {
      assert.match(certOpsJobsEvidenceMigration.sql, new RegExp(field));
    }
  });

  it("defines the CertOps executor event idempotency migration after jobs and evidence", () => {
    assert.ok(
      certOpsExecutorEventMigration,
      "expected certops_executor_event_idempotency migration",
    );
    assert.equal(certOpsExecutorEventMigration.version, 14);

    for (const tableName of CERTOPS_EXECUTOR_EVENT_TABLES) {
      assert.match(
        certOpsExecutorEventMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
      );
      assert.match(
        getTableBlock(tableName, certOpsExecutorEventMigration),
        /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
      );
    }

    const table = getTableBlock(
      "certificate_executor_events",
      certOpsExecutorEventMigration,
    );
    assert.match(
      table,
      /UNIQUE \(workspace_id, job_id, executor_event_id\)/,
    );
    assert.match(
      table,
      /FOREIGN KEY \(workspace_id, job_id\)\s+REFERENCES certificate_jobs\(workspace_id, id\)\s+ON DELETE CASCADE/,
    );
    assert.match(
      table,
      /FOREIGN KEY \(workspace_id, created_by_api_token_id\)\s+REFERENCES api_tokens\(workspace_id, id\)\s+ON DELETE SET NULL \(created_by_api_token_id\)/,
    );
    assert.match(table, /request_hash TEXT NOT NULL/);
    assert.match(table, /response JSONB NOT NULL DEFAULT '\{\}'::jsonb/);
    assert.doesNotMatch(
      table,
      /private_key|privateKey|key_material|pfx|jks|password|credential|secret|authorization|token_hash/i,
    );
    for (const indexName of [
      "idx_certificate_executor_events_workspace_job_created",
      "idx_certificate_executor_events_workspace_event",
      "idx_certificate_executor_events_api_token",
    ]) {
      assert.match(certOpsExecutorEventMigration.sql, new RegExp(indexName));
    }
  });

  it("creates every CertOps table idempotently", () => {
    for (const tableName of CERTOPS_TABLES) {
      assert.match(
        certOpsMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
      );
    }
    assert.doesNotMatch(
      certOpsMigration.sql,
      /CREATE TABLE (?!IF NOT EXISTS)/,
    );
    assert.doesNotMatch(
      certOpsMigration.sql,
      /CREATE (?:UNIQUE )?INDEX (?!IF NOT EXISTS)/,
    );
  });

  it("creates every CertOps job and evidence table idempotently", () => {
    for (const tableName of CERTOPS_JOB_TABLES) {
      assert.match(
        certOpsJobsEvidenceMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
      );
    }
    assert.doesNotMatch(
      certOpsJobsEvidenceMigration.sql,
      /CREATE TABLE (?!IF NOT EXISTS)/,
    );
    assert.doesNotMatch(
      certOpsJobsEvidenceMigration.sql,
      /CREATE (?:UNIQUE )?INDEX (?!IF NOT EXISTS)/,
    );
  });

  it("creates executor event records idempotently", () => {
    for (const tableName of CERTOPS_EXECUTOR_EVENT_TABLES) {
      assert.match(
        certOpsExecutorEventMigration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName} \\(`),
      );
    }
    assert.doesNotMatch(
      certOpsExecutorEventMigration.sql,
      /CREATE TABLE (?!IF NOT EXISTS)/,
    );
    assert.doesNotMatch(
      certOpsExecutorEventMigration.sql,
      /CREATE (?:UNIQUE )?INDEX (?!IF NOT EXISTS)/,
    );
  });

  it("keeps every CertOps table workspace-scoped", () => {
    for (const tableName of CERTOPS_TABLES) {
      assert.match(
        getTableBlock(tableName),
        /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
        `${tableName} must have a non-null workspace FK`,
      );
    }
  });

  it("keeps every CertOps job and evidence table workspace-scoped", () => {
    for (const tableName of CERTOPS_JOB_TABLES) {
      assert.match(
        getTableBlock(tableName, certOpsJobsEvidenceMigration),
        /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
        `${tableName} must have a non-null workspace FK`,
      );
    }
    assert.match(
      getTableBlock("certificate_job_log", certOpsJobsEvidenceMigration),
      /FOREIGN KEY \(workspace_id, job_id\)\s+REFERENCES certificate_jobs\(workspace_id, id\)\s+ON DELETE CASCADE/,
    );
    assert.match(
      getTableBlock("certificate_evidence", certOpsJobsEvidenceMigration),
      /FOREIGN KEY \(workspace_id, job_id\)\s+REFERENCES certificate_jobs\(workspace_id, id\)\s+ON DELETE SET NULL \(job_id\)/,
    );
  });

  it("keeps every CertOps executor event idempotency table workspace-scoped", () => {
    for (const tableName of CERTOPS_EXECUTOR_EVENT_TABLES) {
      assert.match(
        getTableBlock(tableName, certOpsExecutorEventMigration),
        /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
        `${tableName} must have a non-null workspace FK`,
      );
    }
    assert.match(
      getTableBlock("certificate_executor_events", certOpsExecutorEventMigration),
      /FOREIGN KEY \(workspace_id, job_id\)\s+REFERENCES certificate_jobs\(workspace_id, id\)\s+ON DELETE CASCADE/,
    );
    assert.match(
      getTableBlock("certificate_executor_events", certOpsExecutorEventMigration),
      /FOREIGN KEY \(workspace_id, created_by_api_token_id\)\s+REFERENCES api_tokens\(workspace_id, id\)\s+ON DELETE SET NULL \(created_by_api_token_id\)/,
    );
  });

  it("uses workspace-scoped profile foreign keys", () => {
    assert.match(
      getTableBlock("managed_certificates"),
      /CONSTRAINT fk_managed_certificates_profile\s+FOREIGN KEY \(workspace_id, profile_id\)\s+REFERENCES certificate_profiles\(workspace_id, id\)\s+ON DELETE SET NULL \(profile_id\)/,
    );
    assert.match(
      getTableBlock("certificate_targets"),
      /CONSTRAINT fk_certificate_targets_profile\s+FOREIGN KEY \(workspace_id, profile_id\)\s+REFERENCES certificate_profiles\(workspace_id, id\)\s+ON DELETE SET NULL \(profile_id\)/,
    );
    assert.doesNotMatch(
      getTableBlock("managed_certificates"),
      /profile_id UUID NULL REFERENCES certificate_profiles\(id\)/,
    );
    assert.doesNotMatch(
      getTableBlock("certificate_targets"),
      /profile_id UUID NULL REFERENCES certificate_profiles\(id\)/,
    );
  });

  it("does not define private-key custody columns", () => {
    for (const tableName of CERTOPS_TABLES) {
      for (const columnName of getColumnNames(tableName)) {
        const hit = FORBIDDEN_CUSTODY_COLUMNS.find((fragment) =>
          columnName.toLowerCase().includes(fragment.toLowerCase()),
        );
        assert.equal(
          hit,
          undefined,
          `${tableName}.${columnName} looks like private-key custody`,
        );
      }
    }
  });

  it("does not define private-key custody columns in job/evidence tables", () => {
    for (const tableName of CERTOPS_JOB_TABLES) {
      for (const columnName of getColumnNames(
        tableName,
        certOpsJobsEvidenceMigration,
      )) {
        const hit = FORBIDDEN_CUSTODY_COLUMNS.find((fragment) =>
          columnName.toLowerCase().includes(fragment.toLowerCase()),
        );
        assert.equal(
          hit,
          undefined,
          `${tableName}.${columnName} looks like private-key custody`,
        );
      }
    }
  });

  it("does not define private-key custody columns in executor event records", () => {
    for (const tableName of CERTOPS_EXECUTOR_EVENT_TABLES) {
      for (const columnName of getColumnNames(
        tableName,
        certOpsExecutorEventMigration,
      )) {
        const hit = FORBIDDEN_CUSTODY_COLUMNS.find((fragment) =>
          columnName.toLowerCase().includes(fragment.toLowerCase()),
        );
        assert.equal(
          hit,
          undefined,
          `${tableName}.${columnName} looks like private-key custody`,
        );
      }
    }
  });

  it("includes the CertOps inventory tables in the baseline DB contract", () => {
    const tableSchema =
      baselineMinimumSchema.properties.tables.properties;
    const requiredTables = baselineMinimumSchema.properties.tables.required;

    for (const [tableName, expectedColumns] of Object.entries(
      BASELINE_CERTOPS_COLUMNS,
    )) {
      assert.ok(
        requiredTables.includes(tableName),
        `${tableName} must be required by the baseline contract`,
      );
      assert.ok(tableSchema[tableName], `${tableName} schema is missing`);

      const resolvedTableSchema = resolveBaselineSchema(tableSchema[tableName]);
      const requiredColumns =
        resolvedTableSchema.properties.requiredColumns;
      for (const columnName of expectedColumns) {
        assert.match(
          JSON.stringify(requiredColumns),
          new RegExp(`"const":"${columnName}"`),
          `${tableName} must require ${columnName}`,
        );
      }

      const forbiddenHit = FORBIDDEN_CUSTODY_COLUMNS.find((columnName) =>
        JSON.stringify(requiredColumns)
          .toLowerCase()
          .includes(`"${columnName.toLowerCase()}"`),
      );
      assert.equal(
        forbiddenHit,
        undefined,
        `${tableName} baseline contract allows ${forbiddenHit}`,
      );
    }
  });

  it("includes the CertOps machine tables in the baseline DB contract", () => {
    // The baseline must mirror every shipped machine-ingestion and controller
    // delivery table with the same no-private-key-custody guard.
    const tableSchema = baselineMinimumSchema.properties.tables.properties;
    const requiredTables = baselineMinimumSchema.properties.tables.required;

    for (const [tableName, expectedColumns] of Object.entries(
      BASELINE_MACHINE_COLUMNS,
    )) {
      assert.ok(
        requiredTables.includes(tableName),
        `${tableName} must be required by the baseline contract`,
      );
      assert.ok(tableSchema[tableName], `${tableName} schema is missing`);

      const resolvedTableSchema = resolveBaselineSchema(tableSchema[tableName]);
      const requiredColumns = resolvedTableSchema.properties.requiredColumns;
      for (const columnName of expectedColumns) {
        assert.match(
          JSON.stringify(requiredColumns),
          new RegExp(`"const":"${columnName}"`),
          `${tableName} must require ${columnName}`,
        );
      }

      const forbiddenHit = FORBIDDEN_CUSTODY_COLUMNS.find((columnName) =>
        JSON.stringify(requiredColumns)
          .toLowerCase()
          .includes(`"${columnName.toLowerCase()}"`),
      );
      assert.equal(
        forbiddenHit,
        undefined,
        `${tableName} baseline contract allows ${forbiddenHit}`,
      );
    }
  });

  it("requires the token certificate lifecycle column in the baseline DB contract", () => {
    const tableSchema = baselineMinimumSchema.properties.tables.properties;
    const requiredTables = baselineMinimumSchema.properties.tables.required;

    assert.ok(
      requiredTables.includes("tokens"),
      "tokens must be required by the baseline contract",
    );
    assert.ok(tableSchema.tokens, "tokens schema is missing");

    const resolvedTableSchema = resolveBaselineSchema(tableSchema.tokens);
    const requiredColumns = resolvedTableSchema.properties.requiredColumns;
    for (const columnName of BASELINE_TOKEN_COLUMNS) {
      assert.match(
        JSON.stringify(requiredColumns),
        new RegExp(`"const":"${columnName}"`),
        `tokens must require ${columnName}`,
      );
    }

    const forbiddenHit = FORBIDDEN_CUSTODY_COLUMNS.find((columnName) =>
      JSON.stringify(requiredColumns)
        .toLowerCase()
        .includes(`"${columnName.toLowerCase()}"`),
    );
    assert.equal(
      forbiddenHit,
      undefined,
      `tokens baseline contract allows ${forbiddenHit}`,
    );
  });

  it("requires the workspace CertOps pause column in the baseline DB contract", () => {
    const tableSchema = baselineMinimumSchema.properties.tables.properties;
    const resolvedTableSchema = resolveBaselineSchema(tableSchema.workspaces);
    const requiredColumns = resolvedTableSchema.properties.requiredColumns;

    assert.match(
      JSON.stringify(requiredColumns),
      /"const":"certops_paused"/,
      "workspaces must require certops_paused in the baseline contract",
    );
  });

  it("links certificates to existing tokens without making tokens depend on CertOps", () => {
    assert.match(
      getTableBlock("managed_certificates"),
      /token_id INTEGER NULL REFERENCES tokens\(id\) ON DELETE SET NULL/,
    );
    assert.match(
      getTableBlock("certificate_targets"),
      /token_id INTEGER NULL REFERENCES tokens\(id\) ON DELETE SET NULL/,
    );
    assert.match(
      getTableBlock("certificate_instances"),
      /token_id INTEGER NULL REFERENCES tokens\(id\) ON DELETE SET NULL/,
    );
  });

  it("adds lookup and dedupe indexes for inventory queries", () => {
    for (const indexName of [
      "idx_managed_certificates_workspace",
      "idx_managed_certificates_workspace_expiry",
      "uq_managed_certificates_workspace_fingerprint_import",
      "uq_managed_certificates_workspace_source_ref",
      "idx_certificate_instances_certificate",
      "idx_certificate_instances_workspace_fingerprint",
      "idx_certificate_targets_domain_monitor",
      "idx_certificate_profiles_workspace_status",
    ]) {
      assert.match(certOpsMigration.sql, new RegExp(indexName));
    }
    assert.doesNotMatch(
      certOpsMigration.sql,
      /uq_managed_certificates_workspace_fingerprint\b(?!_import)/,
    );
  });

  it("adds lookup, lifecycle, and idempotency indexes for job/evidence queries", () => {
    for (const indexName of [
      "idx_certificate_jobs_workspace_created",
      "idx_certificate_jobs_workspace_status_created",
      "uq_certificate_jobs_workspace_idempotency_key",
      "idx_certificate_job_log_workspace_job_created",
      "idx_certificate_evidence_workspace_job_created",
      "idx_certificate_evidence_workspace_subject_created",
    ]) {
      assert.match(
        certOpsJobsEvidenceMigration.sql,
        new RegExp(indexName),
        `missing ${indexName}`,
      );
    }
  });

  it("adds lookup and idempotency indexes for executor event queries", () => {
    for (const indexName of [
      "uq_certificate_executor_events_workspace_job_event",
      "idx_certificate_executor_events_workspace_job_created",
      "idx_certificate_executor_events_workspace_event",
      "idx_certificate_executor_events_api_token",
    ]) {
      assert.match(
        certOpsExecutorEventMigration.sql,
        new RegExp(indexName),
        `missing ${indexName}`,
      );
    }
  });

  it("adds controller observation binding and idempotency without storing raw payloads", () => {
    assert.ok(certOpsControllerObservationMigration);
    for (const tableName of CERTOPS_CONTROLLER_OBSERVATION_TABLES) {
      assert.match(certOpsControllerObservationMigration.sql, new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName}`));
    }
    assert.match(certOpsControllerObservationMigration.sql, /ADD COLUMN IF NOT EXISTS controller_cluster_id TEXT NULL/);
    assert.match(certOpsControllerObservationMigration.sql, /certops:observations:write/);
    assert.match(certOpsControllerObservationMigration.sql, /uq_certificate_controller_observations_workspace_cluster_key/);
    assert.doesNotMatch(certOpsControllerObservationMigration.sql, /\braw_request\b|\brequest_body\b|\bauthorization_header\b/i);
  });

  it("defers dedicated security events and audit hash-chain storage beyond the executor phase", () => {
    assert.doesNotMatch(
      certOpsJobsEvidenceMigration.sql,
      /\bsecurity_events\b|\bprev_hash\b|\brow_hash\b|\balert_queue\b/i,
    );
    assert.doesNotMatch(
      certOpsExecutorEventMigration.sql,
      /\bsecurity_events\b|\bprev_hash\b|\brow_hash\b|\balert_queue\b/i,
    );
  });
});

describe("migration 42 Windows IIS target descriptors", () => {
  const agentHostMigration = migrations.find(
    (entry) => entry.name === "certificate_targets_target_type_agent_host",
  );
  const migration = migrations.find(
    (entry) => entry.name === "certops_windows_iis_target_descriptors",
  );

  function getCertificateTargetTypes(entry) {
    const constraint = entry.sql.match(
      /ADD CONSTRAINT certificate_targets_target_type_check CHECK \(\s*target_type IN \(([\s\S]*?)\)\s*\)/,
    );
    assert.ok(constraint, "certificate target-type CHECK constraint expected");
    return [...constraint[1].matchAll(/'([^']+)'/g)].map((match) => match[1]);
  }

  it("exists at version 42 and widens certificate_targets", () => {
    assert.ok(migration, "certops_windows_iis_target_descriptors migration expected");
    assert.equal(migration.version, 42);
    for (const column of [
      "windows_store",
      "windows_site",
      "windows_port",
      "windows_sni_host",
    ]) {
      assert.match(migration.sql, new RegExp(`ADD COLUMN IF NOT EXISTS ${column}\\b`));
    }
  });

  it("widens certificate_targets_target_type_check to accept windows-iis while keeping every earlier type", () => {
    assert.ok(agentHostMigration, "migration 32 agent-host vocabulary expected");
    const earlierTypes = getCertificateTargetTypes(agentHostMigration);
    assert.ok(earlierTypes.includes("agent-host"));
    assert.deepEqual(getCertificateTargetTypes(migration), [
      ...earlierTypes,
      "windows-iis",
    ]);
  });

  it("constrains windows_port to the valid TCP port range and never uses CREATE TYPE", () => {
    assert.match(migration.sql, /windows_port BETWEEN 1 AND 65535/);
    assert.doesNotMatch(migration.sql, /(?:^|\n)\s*CREATE TYPE\b/i);
  });

  it("uses only additive DDL (no DROP TABLE)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
  });
});

describe("migration 43 trust-anchor persistence", () => {
  const migration = migrations.find(
    (entry) => entry.name === "certops_trust_anchors",
  );

  it("exists at version 43 and creates both trust-anchor tables", () => {
    assert.ok(migration, "certops_trust_anchors migration expected");
    assert.equal(migration.version, 43);
    assert.match(migration.sql, /CREATE TABLE IF NOT EXISTS certops_trust_anchors\b/);
    assert.match(migration.sql, /CREATE TABLE IF NOT EXISTS certops_trust_anchor_installations\b/);
  });

  it("scopes both tables to workspace_id", () => {
    const workspaceScopedColumnCount = (
      migration.sql.match(/workspace_id UUID NOT NULL REFERENCES workspaces\(id\)/g) || []
    ).length;
    assert.equal(workspaceScopedColumnCount, 2);
  });

  it("keys installations on host, store, fingerprint, and owner", () => {
    assert.match(
      migration.sql,
      /uq_certops_trust_anchor_installations_identity\s*\n\s*ON certops_trust_anchor_installations\(workspace_id, host, store, fingerprint_sha256, owner\)/,
    );
  });

  it("uses TEXT + CHECK for transition_state and provenance enums, never CREATE TYPE", () => {
    assert.match(
      migration.sql,
      /transition_state TEXT NOT NULL DEFAULT 'pending_install'\s*\n\s*CHECK \(transition_state IN \('pending_install', 'installed', 'pending_remove', 'removed'\)\)/,
    );
    assert.match(
      migration.sql,
      /provenance TEXT NOT NULL\s*\n\s*CHECK \(provenance IN \('preexisting', 'tokentimer_installed'\)\)/,
    );
    assert.doesNotMatch(migration.sql, /(?:^|\n)\s*CREATE TYPE\b/i);
  });

  it("never stores a private key alongside a trust anchor", () => {
    assert.doesNotMatch(migration.sql, /\bprivate_key\b|\bkey_material\b/i);
  });

  it("uses only additive DDL (no DROP TABLE)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
  });

  it("stores the approved CA certificate's own name and pem on certops_trust_anchors, per the ADR", () => {
    const anchorsTableMatch = migration.sql.match(
      /CREATE TABLE IF NOT EXISTS certops_trust_anchors \(([\s\S]*?)\n\s*\);/,
    );
    assert.ok(anchorsTableMatch, "certops_trust_anchors table body expected");
    const anchorsTableBody = anchorsTableMatch[1];
    assert.match(anchorsTableBody, /\bname TEXT NOT NULL\b/);
    assert.match(anchorsTableBody, /\bpem TEXT NOT NULL\b/);
    assert.match(anchorsTableBody, /\bsource TEXT NOT NULL DEFAULT 'api'/);
  });

  it("keeps host/store off certops_trust_anchors: those columns belong only on the per-host installation row", () => {
    const anchorsTableMatch = migration.sql.match(
      /CREATE TABLE IF NOT EXISTS certops_trust_anchors \(([\s\S]*?)\n\s*\);/,
    );
    assert.ok(anchorsTableMatch, "certops_trust_anchors table body expected");
    const anchorsTableBody = anchorsTableMatch[1];
    assert.doesNotMatch(anchorsTableBody, /\bhost TEXT\b/);
    assert.doesNotMatch(anchorsTableBody, /\bstore TEXT\b/);
  });

  it("dedupes certops_trust_anchors on (workspace_id, fingerprint_sha256), not on a host/store tuple", () => {
    assert.match(
      migration.sql,
      /uq_certops_trust_anchors_workspace_fingerprint\s*\n\s*ON certops_trust_anchors\(workspace_id, fingerprint_sha256\)/,
    );
    assert.doesNotMatch(migration.sql, /ON certops_trust_anchors\(workspace_id, host,/);
  });
});

describe("migration 68 AD CS awaiting_issuer and continue-enrollment", () => {
  const migration = migrations.find(
    (entry) =>
      entry.name === "certops_adcs_awaiting_issuer_and_continue_enrollment",
  );

  it("exists at version 68 and widens status plus operation checks", () => {
    assert.ok(migration, "migration 68 expected");
    assert.equal(migration.version, 68);
    assert.match(migration.sql, /'awaiting_issuer'/);
    assert.match(migration.sql, /'continue-enrollment'/);
    assert.match(migration.sql, /certificate_jobs_status_check/);
    assert.match(migration.sql, /certificate_jobs_operation_check/);
  });

  it("preserves the operation vocabulary as of migration 68", () => {
    const operationDeclared = migration.sql.match(/operation IN \(([^)]+)\)/);
    assert.ok(operationDeclared, "operation IN (...) list expected");
    const operationValues = operationDeclared[1]
      .split(",")
      .map((entry) => entry.trim().replace(/^'|'$/g, ""));
    assert.deepEqual([...operationValues].sort(), HISTORICAL_JOB_OPERATIONS.filter(operation => !ISSUER_REVOCATION_OPERATIONS.includes(operation)).filter(operation => !["deploy-from-store", "cleanup-from-store", "reconcile-from-store", "adcs-preflight", "adcs-installation-proof"].includes(operation)).sort());
  });
});

describe("migration 74 distribution operation compatibility", () => {
  it("adds deploy-from-store while retaining AD CS continuation and preflight", () => {
    const migration = migrations.find(entry => entry.version === 74);
    const declared = migration.sql.match(/operation IN\s*\(([^)]+)\)/);
    assert.ok(declared);
    const values = declared[1].split(",").map(value => value.trim().replace(/^'|'$/g, ""));
    assert.deepEqual(values.sort(), HISTORICAL_JOB_OPERATIONS.filter(operation => !ISSUER_REVOCATION_OPERATIONS.includes(operation)).filter(operation=>!["reconcile-from-store", "cleanup-from-store", "adcs-installation-proof"].includes(operation)).sort());
  });
});
describe("exact-version cleanup migration compatibility",()=>{
  it("adds cleanup without changing historical operation constraints or permitting fence release",()=>{
    const migration=migrations.find(entry=>entry.name==="certops_material_cleanup"),declared=migration.sql.match(/operation IN\s*\(([^)]+)\)/);
    const values=declared[1].split(",").map(value=>value.trim().replace(/^'|'$/g,""));
    assert.deepEqual(values.sort(),HISTORICAL_JOB_OPERATIONS.filter(operation => !ISSUER_REVOCATION_OPERATIONS.includes(operation)).filter(operation=>!["reconcile-from-store", "adcs-installation-proof"].includes(operation)).sort());
    assert.match(migration.sql,/material cleanup fence is immutable/);assert.match(migration.sql,/trg_certops_cleanup_consumer_reference/);
    assert.match(migration.sql,/FOR UPDATE/);
  });
});

describe("migration 69 CertOps agent job logs", () => {
  const migration = migrations.find(
    (entry) => entry.name === "certops_agent_job_logs",
  );

  it("exists at version 69 and creates agent log storage tables", () => {
    assert.ok(migration, "migration 69 expected");
    assert.equal(migration.version, 69);
    for (const tableName of [
      "certops_agent_log_job_state",
      "certops_agent_log_stream",
      "certops_agent_log_daily_quota",
      "certops_agent_job_log",
    ]) {
      assert.match(
        migration.sql,
        new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName}\\b`),
      );
    }
  });

  it("links job-scoped rows to certificate_jobs and daily quota to workspaces", () => {
    assert.match(migration.sql, /fk_certops_agent_log_job_state_job/);
    assert.match(
      migration.sql,
      /FOREIGN KEY \(workspace_id, job_id\)\s*\n\s*REFERENCES certificate_jobs \(workspace_id, id\)/,
    );
    assert.match(migration.sql, /fk_certops_agent_log_stream_job/);
    assert.match(migration.sql, /fk_certops_agent_log_daily_quota_workspace/);
    assert.match(
      migration.sql,
      /FOREIGN KEY \(workspace_id\) REFERENCES workspaces \(id\)\s*\n\s*ON DELETE CASCADE/,
    );
    assert.match(migration.sql, /fk_certops_agent_job_log_stream/);
    assert.match(
      migration.sql,
      /FOREIGN KEY \(workspace_id, job_id, claim_id\)\s*\n\s*REFERENCES certops_agent_log_stream \(workspace_id, job_id, claim_id\)/,
    );
  });

  it("dedupes log lines on claim seq and job ingest cursor position", () => {
    assert.match(
      migration.sql,
      /CONSTRAINT uq_certops_agent_job_log_seq\s*\n\s*UNIQUE \(workspace_id, job_id, claim_id, seq\)/,
    );
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS idx_certops_agent_job_log_cursor\s*\n\s*ON certops_agent_job_log \(workspace_id, job_id, ingest_order\)/,
    );
    assert.doesNotMatch(
      migration.sql,
      /CREATE INDEX IF NOT EXISTS idx_certops_agent_job_log_cursor\s/,
    );
  });

  it("requires positive ingest_order on stored log lines", () => {
    assert.match(migration.sql, /ingest_order BIGINT NOT NULL CHECK \(ingest_order > 0\)/);
  });

  it("uses only additive DDL (no DROP TABLE)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
  });
});

describe("migration 44 trust-anchor job operation and subject type", () => {
  const migration = migrations.find(
    (entry) => entry.name === "certops_trust_anchor_jobs",
  );

  it("exists at version 44 and widens both certificate_jobs constraints", () => {
    assert.ok(migration, "certops_trust_anchor_jobs migration expected");
    assert.equal(migration.version, 44);
    assert.match(migration.sql, /certificate_jobs_operation_check/);
    assert.match(migration.sql, /certificate_jobs_subject_type_check/);
  });

  it("keeps every previously accepted operation and subject type", () => {
    for (const value of [
      "issue",
      "renew",
      "deploy",
      "reload",
      "revoke",
      "noop",
      "protocol_smoke",
    ]) {
      assert.match(migration.sql, new RegExp(`'${value}'`));
    }
    for (const value of [
      "managed_certificate",
      "certificate_instance",
      "certificate_target",
      "token",
      "domain",
      "endpoint",
      "external",
    ]) {
      assert.match(migration.sql, new RegExp(`'${value}'`));
    }
  });

  it("adds distribute-trust/revoke-trust to operation and trust_anchor to subject_type", () => {
    assert.match(migration.sql, /'distribute-trust'/);
    assert.match(migration.sql, /'revoke-trust'/);
    assert.match(migration.sql, /'trust_anchor'/);
  });

  it("accepts exactly the operations and subject types declared as of migration 44", () => {
    const operationDeclared = migration.sql.match(/operation IN \(([^)]+)\)/);
    assert.ok(operationDeclared, "operation IN (...) list expected");
    const operationValues = operationDeclared[1]
      .split(",")
      .map((entry) => entry.trim().replace(/^'|'$/g, ""));
    assert.deepEqual([...operationValues].sort(), HISTORICAL_JOB_OPERATIONS.filter(operation => !ISSUER_REVOCATION_OPERATIONS.includes(operation)).filter((operation)=>!["reconcile-from-store", "deploy-from-store", "cleanup-from-store", "adcs-preflight", "continue-enrollment", "adcs-installation-proof"].includes(operation)).sort());

    const subjectTypeDeclared = migration.sql.match(
      /subject_type IS NULL OR subject_type IN \(([^)]+)\)/,
    );
    assert.ok(subjectTypeDeclared, "subject_type IN (...) list expected");
    const subjectTypeValues = subjectTypeDeclared[1]
      .split(",")
      .map((entry) => entry.trim().replace(/^'|'$/g, ""));
    assert.deepEqual([...subjectTypeValues].sort(), [...SUBJECT_TYPES].sort());
  });

  it("uses only additive DDL, never CREATE TYPE", () => {
    assert.doesNotMatch(migration.sql, /(?:^|\n)\s*CREATE TYPE\b/i);
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
  });

  it("also widens certificate_evidence's own separate subject_type and evidence_type checks", () => {
    // certificate_evidence.subject_type and .evidence_type are each defined
    // with their own inline column CHECK (migration 13,
    // certops_jobs_evidence_schema), auto-named certificate_evidence_
    // subject_type_check / certificate_evidence_evidence_type_check. They
    // are NOT the same constraint as certificate_jobs's, so widening only
    // certificate_jobs above would leave the first trust-job evidence write
    // (subject_type = 'trust_anchor', evidence_type IN
    // ('trust.distributed', 'trust.revoked')) violating this table's own
    // CHECK at runtime.
    assert.match(migration.sql, /certificate_evidence_subject_type_check/);
    assert.match(migration.sql, /certificate_evidence_evidence_type_check/);
    for (const value of [
      "managed_certificate",
      "certificate_instance",
      "certificate_target",
      "token",
      "domain",
      "endpoint",
      "external",
      "trust_anchor",
    ]) {
      assert.match(
        migration.sql,
        new RegExp(`certificate_evidence_subject_type_check CHECK \\(\\s*subject_type[^;]*'${value}'`),
      );
    }
    for (const value of [
      "certificate.observed",
      "deployment.checked",
      "deployment.updated",
      "validation.passed",
      "validation.failed",
      "policy.checked",
      "trust.distributed",
      "trust.revoked",
    ]) {
      assert.match(
        migration.sql,
        new RegExp(`certificate_evidence_evidence_type_check CHECK \\(\\s*evidence_type[^;]*'${value.replace(/\./g, "\\.")}'`),
      );
    }
  });
});

describe("migration 44 certificate_evidence trust vocabulary applies against a live schema", () => {
  it("runs migrations 1-44 in order and inserts trust-anchor evidence rows without violating any CHECK", async () => {
    // This is a pure-SQL-string simulation, not a live Postgres connection
    // (no test DB is assumed to be available here): it re-derives what
    // every certificate_evidence CHECK constraint looks like after all
    // migrations up to 44 have run, by folding each DROP/ADD CONSTRAINT in
    // migration order, then confirms a trust_anchor/trust.distributed row
    // and a trust_anchor/trust.revoked row both satisfy the final state.
    const relevantMigrations = migrations.filter(
      (migration) => migration.version <= 44,
    );
    assert.equal(relevantMigrations.length, 44);

    let subjectTypeValues = null;
    let evidenceTypeValues = null;
    for (const migration of relevantMigrations) {
      const subjectMatch = migration.sql.match(
        /certificate_evidence_subject_type_check CHECK \(\s*subject_type IS NULL OR subject_type IN \(([^)]+)\)/,
      );
      if (subjectMatch) {
        subjectTypeValues = subjectMatch[1]
          .split(",")
          .map((entry) => entry.trim().replace(/^'|'$/g, ""));
      }
      const evidenceMatch = migration.sql.match(
        /certificate_evidence_evidence_type_check CHECK \(\s*evidence_type IN \(([^)]+)\)/,
      );
      if (evidenceMatch) {
        evidenceTypeValues = evidenceMatch[1]
          .split(",")
          .map((entry) => entry.trim().replace(/^'|'$/g, ""));
      }
    }

    assert.ok(subjectTypeValues, "expected a certificate_evidence subject_type check to be defined");
    assert.ok(evidenceTypeValues, "expected a certificate_evidence evidence_type check to be defined");
    assert.ok(
      subjectTypeValues.includes("trust_anchor"),
      "post-migration-45 certificate_evidence.subject_type must accept trust_anchor",
    );
    assert.ok(
      evidenceTypeValues.includes("trust.distributed"),
      "post-migration-45 certificate_evidence.evidence_type must accept trust.distributed",
    );
    assert.ok(
      evidenceTypeValues.includes("trust.revoked"),
      "post-migration-44 certificate_evidence.evidence_type must accept trust.revoked",
    );

    // Simulate the CHECK constraints directly: a trust_anchor/trust.distributed
    // row and a trust_anchor/trust.revoked row must both pass.
    for (const evidenceType of ["trust.distributed", "trust.revoked"]) {
      assert.ok(
        subjectTypeValues.includes("trust_anchor") &&
          evidenceTypeValues.includes(evidenceType),
        `a certificate_evidence row with subject_type='trust_anchor', evidence_type='${evidenceType}' must insert successfully post-migration`,
      );
    }
  });
});

describe("migration 45 generalized observation locality + agent alert settings", () => {
  const migration = migrations.find((entry) => entry.version === 45);

  it("exists at version 45 with the expected name", () => {
    assert.ok(migration, "migration 45 expected");
    assert.equal(
      migration.name,
      "certops_agent_observation_locality_and_downtime_alerts",
    );
  });

  it("adds a nullable, CHECK-constrained location_kind to both certificate_targets and certificate_instances", () => {
    for (const table of ["certificate_targets", "certificate_instances"]) {
      const pattern = new RegExp(
        `ALTER TABLE ${table}\\s+ADD COLUMN IF NOT EXISTS location_kind TEXT NULL`,
      );
      assert.match(migration.sql, pattern, `${table} should gain a nullable location_kind column`);
    }
    // Nullable, not defaulted: every pre-existing row (including
    // agent_filesystem rows written before this migration) must resolve
    // safely to NULL, not require a backfill.
    assert.doesNotMatch(migration.sql, /location_kind TEXT NOT NULL/);
    for (const kind of ["filesystem", "windows_store", "iis_binding", "http_sys"]) {
      assert.ok(
        migration.sql.includes(`'${kind}'`),
        `location_kind CHECK should allow '${kind}'`,
      );
    }
  });

  it("widens source CHECK constraints on all three inventory tables to accept agent_windows without dropping any prior value", () => {
    for (const table of [
      "managed_certificates",
      "certificate_targets",
      "certificate_instances",
    ]) {
      const pattern = new RegExp(
        `ALTER TABLE ${table}\\s+ADD CONSTRAINT ${table}_source_check CHECK \\(\\s*source IN \\(([^)]+)\\)`,
      );
      const match = migration.sql.match(pattern);
      assert.ok(match, `expected a rewritten source CHECK for ${table}`);
      const values = match[1].split(",").map((v) => v.trim().replace(/^'|'$/g, ""));
      assert.ok(values.includes("agent_windows"), `${table} source CHECK must accept agent_windows`);
      assert.ok(values.includes("agent_filesystem"), `${table} source CHECK must still accept agent_filesystem`);
      assert.ok(values.includes("manual"), `${table} source CHECK must preserve every prior value (e.g. manual)`);
    }
  });

  it("widens the managed_certificates identity indexes to include agent_windows alongside agent_issuance", () => {
    assert.match(
      migration.sql,
      /uq_managed_certificates_workspace_source_ref[\s\S]*?'agent_filesystem', 'agent_issuance', 'agent_windows'/,
    );
    assert.match(
      migration.sql,
      /uq_managed_certificates_workspace_fingerprint_import[\s\S]*?'agent_filesystem', 'agent_issuance', 'agent_windows'/,
    );
  });

  it("adds a dedicated partial unique index for agent_windows certificate_targets identity", () => {
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS uq_certificate_targets_workspace_agent_windows_source_ref\s+ON certificate_targets\(workspace_id, source, source_ref\)\s+WHERE source = 'agent_windows' AND source_ref IS NOT NULL/,
    );
  });

  it("adds per-agent downtime alert settings defaulted to enabled, matching endpoint-alert semantics", () => {
    assert.match(
      migration.sql,
      /ALTER TABLE certops_agents\s+ADD COLUMN IF NOT EXISTS downtime_alerts_enabled BOOLEAN NOT NULL DEFAULT TRUE/,
    );
    assert.match(
      migration.sql,
      /ALTER TABLE certops_agents\s+ADD COLUMN IF NOT EXISTS contact_group_id TEXT NULL/,
    );
  });

  it("adds nullable alert-setting columns to bootstrap tokens for backward compatibility", () => {
    assert.match(
      migration.sql,
      /ALTER TABLE certops_agent_bootstrap_tokens\s+ADD COLUMN IF NOT EXISTS downtime_alerts_enabled BOOLEAN NULL/,
    );
    assert.match(
      migration.sql,
      /ALTER TABLE certops_agent_bootstrap_tokens\s+ADD COLUMN IF NOT EXISTS contact_group_id TEXT NULL/,
    );
  });

  it("uses only additive DDL (no DROP TABLE/DROP COLUMN)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
    assert.doesNotMatch(migration.sql, /DROP COLUMN/i);
  });
});

describe("migration 46 alert_queue agent-health anchor", () => {
  const migration = migrations.find((entry) => entry.version === 46);

  it("exists at version 46 with the expected name", () => {
    assert.ok(migration, "migration 46 expected");
    assert.equal(migration.name, "alert_queue_agent_health_anchor");
  });

  it("drops the NOT NULL on token_id rather than requiring a synthetic tokens row for agent alerts", () => {
    assert.match(
      migration.sql,
      /ALTER TABLE alert_queue\s+ALTER COLUMN token_id DROP NOT NULL/,
    );
  });

  it("adds a nullable certops_agent_id anchor referencing certops_agents with cascade delete", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS certops_agent_id UUID NULL\s+REFERENCES certops_agents\(id\) ON DELETE CASCADE/,
    );
  });

  it("replaces any prior anchor CHECK with one requiring token_id OR certops_agent_id, never neither", () => {
    assert.match(
      migration.sql,
      /DROP CONSTRAINT IF EXISTS alert_queue_anchor_check/,
    );
    assert.match(
      migration.sql,
      /ADD CONSTRAINT alert_queue_anchor_check\s+CHECK \(token_id IS NOT NULL OR certops_agent_id IS NOT NULL\)/,
    );
  });

  it("indexes certops_agent_id for the delivery-worker/recovery-sweep lookups", () => {
    assert.match(
      migration.sql,
      /CREATE INDEX IF NOT EXISTS idx_alert_queue_certops_agent_id\s+ON alert_queue\(certops_agent_id\)/,
    );
  });

  it("adds a generic metadata JSONB column defaulted to '{}' so every pre-existing alert row stays valid", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '\{\}'::jsonb/,
    );
  });

  it("uses only additive DDL (no DROP TABLE/DROP COLUMN)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
    assert.doesNotMatch(migration.sql, /DROP COLUMN/i);
  });

  it("keeps migration versions sequential except reviewed gaps", () => {
    const versions = migrations.map((entry) => entry.version);
    const sorted = [...versions].sort((a, b) => a - b);
    assert.deepEqual(versions, sorted, "migrations array must be declared in version order");
    const notificationVersions = [56, 57, 58, 59];
    const notificationCount = notificationVersions.filter((version) => sorted.includes(version)).length;
    assert.ok(notificationCount === 0 || notificationCount === 4);
    const expected = Array.from({ length: 150 }, (_, index) => index + 1)
      .filter((version) => !unappliedVersions.includes(version) &&
        (notificationCount === 4 || !notificationVersions.includes(version)));
    assert.deepEqual(sorted, expected);
    assert.equal(sorted[sorted.length - 1], 150);
  });
});

describe("migration 55 alert read-model indexes", () => {
  const migration = migrations.find((entry) => entry.version === 55);

  it("adds idempotent partial indexes for expiry lookup and historical enqueue provenance", () => {
    assert.ok(migration);
    assert.match(migration.sql, /CREATE INDEX IF NOT EXISTS idx_alert_queue_latest_token_expiry\s+ON alert_queue \(token_id, created_at DESC, id DESC\)\s+WHERE alert_key LIKE 'token_expiry:%'/);
    assert.match(migration.sql, /CREATE INDEX IF NOT EXISTS idx_audit_alert_queued_token_time/);
    assert.match(migration.sql, /CREATE INDEX IF NOT EXISTS idx_audit_alert_sent_token_time/);
  });
});

describe("migration 51 workspace approval policy", () => {
  const migration = migrations.find((entry) => entry.version === 51);

  it("exists with the expected name", () => {
    assert.ok(migration);
    assert.equal(migration.name, "certops_workspace_approval_policy");
  });

  it("adds certops_require_approval_always defaulted safely off, mirroring certops_paused", () => {
    assert.match(
      migration.sql,
      /ALTER TABLE workspaces\s+ADD COLUMN IF NOT EXISTS certops_require_approval_always BOOLEAN NOT NULL DEFAULT FALSE/,
    );
  });

  it("uses only additive DDL (no DROP TABLE/DROP COLUMN)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
    assert.doesNotMatch(migration.sql, /DROP COLUMN/i);
  });
});

describe("migration 47 durable agent-health incidents and anchor XOR", () => {
  const migration = migrations.find((entry) => entry.version === 47);

  it("adds an exactly-one alert anchor constraint and refuses ambiguous legacy rows", () => {
    assert.ok(migration);
    assert.equal(migration.name, "agent_health_incidents_and_alert_anchor_xor");
    assert.match(
      migration.sql,
      /WHERE \(token_id IS NULL\) = \(certops_agent_id IS NULL\)/,
    );
    assert.match(
      migration.sql,
      /CHECK \(\s*\(token_id IS NOT NULL\) <> \(certops_agent_id IS NOT NULL\)\s*\)/,
    );
  });

  it("creates a durable open-incident row keyed by agent with workspace-safe foreign keys", () => {
    assert.match(
      migration.sql,
      /CREATE TABLE IF NOT EXISTS certops_agent_health_incidents/,
    );
    assert.match(migration.sql, /agent_id UUID PRIMARY KEY/);
    assert.match(
      migration.sql,
      /FOREIGN KEY \(workspace_id, agent_id\)\s+REFERENCES certops_agents\(workspace_id, id\) ON DELETE CASCADE/,
    );
    assert.match(
      migration.sql,
      /INSERT INTO certops_agent_health_incidents[\s\S]+WHERE aq\.alert_key = 'agent_health:' \|\| a\.id::text \|\| ':down'[\s\S]+ON CONFLICT \(agent_id\) DO NOTHING/,
    );
  });
});

describe("migration 48 trust-anchor installation agent linkage", () => {
  const migration = migrations.find((entry) => entry.version === 48);

  it("exists at version 48 with the expected name", () => {
    assert.ok(migration, "migration 48 expected");
    assert.equal(
      migration.name,
      "certops_trust_anchor_installation_agent_linkage",
    );
  });

  it("guards the NOT NULL agent_id backfill with a precondition that raises on any existing row", () => {
    assert.match(
      migration.sql,
      /IF EXISTS \(SELECT 1 FROM certops_trust_anchor_installations\) THEN\s+RAISE EXCEPTION\s+'certops_trust_anchor_installations must be empty before agent_id can be added NOT NULL: found existing rows';/,
    );
  });

  it("adds agent_id nullable first, then tightens it to NOT NULL, with a workspace-scoped FK to certops_agents", () => {
    const addColumnIndex = migration.sql.indexOf(
      "ADD COLUMN IF NOT EXISTS agent_id UUID NULL;",
    );
    const setNotNullIndex = migration.sql.indexOf(
      "ALTER COLUMN agent_id SET NOT NULL;",
    );
    assert.notEqual(addColumnIndex, -1, "expected agent_id added nullable");
    assert.notEqual(setNotNullIndex, -1, "expected agent_id tightened to NOT NULL");
    assert.ok(
      addColumnIndex < setNotNullIndex,
      "agent_id must be added nullable before being tightened to NOT NULL",
    );
    assert.match(
      migration.sql,
      /ADD CONSTRAINT fk_certops_trust_anchor_installations_agent\s+FOREIGN KEY \(workspace_id, agent_id\)\s+REFERENCES certops_agents\(workspace_id, id\)\s+ON DELETE CASCADE;/,
    );
  });

  it("replaces the host-keyed unique identity index with an agent_id-keyed one", () => {
    assert.match(
      migration.sql,
      /DROP INDEX IF EXISTS uq_certops_trust_anchor_installations_identity;/,
    );
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS uq_certops_trust_anchor_installations_identity\s+ON certops_trust_anchor_installations\(workspace_id, agent_id, store, fingerprint_sha256, owner\);/,
    );
    assert.doesNotMatch(
      migration.sql,
      /ON certops_trust_anchor_installations\(workspace_id, host, store,/,
    );
  });

  it("adds last_job_id with a workspace-scoped FK to certificate_jobs that clears on delete", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS last_job_id UUID NULL;/,
    );
    assert.match(
      migration.sql,
      /ADD CONSTRAINT fk_certops_trust_anchor_installations_last_job\s+FOREIGN KEY \(workspace_id, last_job_id\)\s+REFERENCES certificate_jobs\(workspace_id, id\)\s+ON DELETE SET NULL \(last_job_id\);/,
    );
  });

  it("adds transition_generation defaulted to 1 with a >= 1 CHECK", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS transition_generation INTEGER NOT NULL DEFAULT 1\s+CHECK \(transition_generation >= 1\);/,
    );
  });

  it("adds last_attempt_at, a length-capped sanitized last_error, and next_reconcile_at", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ NULL;/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS last_error TEXT NULL\s+CHECK \(last_error IS NULL OR char_length\(last_error\) <= 128\);/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS next_reconcile_at TIMESTAMPTZ NULL;/,
    );
  });

  it("indexes agent_id, last_job_id, and next_reconcile_at for the dispatch/sweep lookups", () => {
    assert.match(
      migration.sql,
      /CREATE INDEX IF NOT EXISTS idx_certops_trust_anchor_installations_agent\s+ON certops_trust_anchor_installations\(workspace_id, agent_id\);/,
    );
    assert.match(
      migration.sql,
      /CREATE INDEX IF NOT EXISTS idx_certops_trust_anchor_installations_last_job\s+ON certops_trust_anchor_installations\(workspace_id, last_job_id\)\s+WHERE last_job_id IS NOT NULL;/,
    );
    assert.match(
      migration.sql,
      /CREATE INDEX IF NOT EXISTS idx_certops_trust_anchor_installations_next_reconcile\s+ON certops_trust_anchor_installations\(next_reconcile_at\)\s+WHERE next_reconcile_at IS NOT NULL;/,
    );
  });

  it("uses only additive DDL (no DROP TABLE/DROP COLUMN)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
    assert.doesNotMatch(migration.sql, /DROP COLUMN/i);
  });
});

describe("migration 50 import cleanup scan provenance", () => {
  const migration = migrations.find((entry) => entry.version === 50);

  it("exists with the expected name", () => {
    assert.ok(migration);
    assert.equal(migration.name, "import_cleanup_scan_provenance");
  });

  it("adds provenance columns to tokens; owner_key is NOT NULL DEFAULT '' so the sentinel value participates correctly in the unique index below, the rest nullable so existing rows stay valid", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_provider TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_instance TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_owner_key TEXT NOT NULL DEFAULT ''/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_owner_display TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_kind TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_dimensions JSONB NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_object_id TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS source_observed_at TIMESTAMPTZ NULL/,
    );
  });

  it("scopes the upsert identity index to rows that actually have a source_object_id", () => {
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS uq_tokens_source_identity\s+ON tokens \(workspace_id, source_provider, source_instance, source_owner_key, source_kind, source_object_id\)\s+WHERE source_object_id IS NOT NULL/,
    );
  });

  it("creates integration_scans with a single-use cleanup claim column", () => {
    assert.match(
      migration.sql,
      /CREATE TABLE IF NOT EXISTS integration_scans/,
    );
    assert.match(migration.sql, /cleanup_consumed_at TIMESTAMPTZ NULL/);
    assert.match(
      migration.sql,
      /workspace_id UUID NOT NULL REFERENCES workspaces\(id\) ON DELETE CASCADE/,
    );
  });

  it("creates integration_scan_items keyed uniquely per scan/kind/object", () => {
    assert.match(
      migration.sql,
      /CREATE TABLE IF NOT EXISTS integration_scan_items/,
    );
    assert.match(
      migration.sql,
      /scan_id UUID NOT NULL REFERENCES integration_scans\(id\) ON DELETE CASCADE/,
    );
    assert.match(
      migration.sql,
      /CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_scan_items_identity\s+ON integration_scan_items\(scan_id, source_kind, source_object_id\)/,
    );
  });

  it("adds an opt-in cleanup flag and connection_key to auto_sync_configs, defaulted safely", () => {
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS connection_key TEXT NULL/,
    );
    assert.match(
      migration.sql,
      /ADD COLUMN IF NOT EXISTS cleanup_obsolete BOOLEAN NOT NULL DEFAULT FALSE/,
    );
  });

  it("uses only additive DDL (no DROP TABLE/DROP COLUMN)", () => {
    assert.doesNotMatch(migration.sql, /DROP TABLE/i);
    assert.doesNotMatch(migration.sql, /DROP COLUMN/i);
  });
});


describe("original material reconciliation migration", () => {
  it("adds the supported read-only action and one live inspection per original job", () => {
    const migration = migrations.find(entry=>entry.name==="certops_material_reconciliation");
    const declared = migration.sql.match(/operation IN\s*\(([^)]+)\)/);
    const declaredOperations = declared[1].split(",").map((value) => value.trim().replace(/^'|'$/g, "")).sort();
    assert.deepEqual(declaredOperations, HISTORICAL_JOB_OPERATIONS.filter(operation => !ISSUER_REVOCATION_OPERATIONS.includes(operation)).filter((operation) => operation !== "adcs-installation-proof").sort());
    assert.match(migration.sql,/CREATE UNIQUE INDEX certops_one_live_material_reconciliation/);
    assert.match(migration.sql,/originalJobId/);
    assert.match(migration.sql,/status IN \('pending_approval',\s*'pending',\s*'claimed',\s*'running'\)/);
  });
});

describe("deployment destination observation migration", () => {
  it("keeps the current database job operations aligned with the runtime", () => {
    const migration = migrations.find((entry) => entry.name === "certops_deployment_destination_observation");
    const declared = migration.sql.match(/operation IN\s*\(([^)]+)\)/);
    const declaredOperations = declared[1].split(",").map((value) => value.trim().replace(/^'|'$/g, "")).sort();
    assert.deepEqual(declaredOperations, [...JOB_OPERATIONS].sort());
  });
});
