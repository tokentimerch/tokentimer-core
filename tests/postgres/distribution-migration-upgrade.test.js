"use strict";

// Run with --test-force-exit against an empty dedicated database. Core's
// migration runner owns a separate pool; it must not reuse audit databases.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createRequire } = require("node:module");
assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.equal(process.env.NODE_ENV, "test");
assert.match(process.env.DB_NAME || "", /^pr329_distribution_upgrade.*_test$/);
const { pool } = require("../../apps/api/db/database");
const {
  migrations,
  runMigrations,
} = require("../../apps/api/migrations/migrate");

const publishedProducer = "d72d7b9c941c8b1ac040f4106bafb22fe502e813";
const temporaryRoot = fs.realpathSync(os.tmpdir());

function preparePublishedProducer(directory) {
  function run(program, args, cwd, shell = false) {
    const result = spawnSync(program, args, { cwd, shell, encoding: "utf8", timeout: 120000, maxBuffer: 16 * 1024 * 1024 });
    assert.equal(result.status, 0, (result.stderr || result.stdout || String(result.error)).slice(-3000));
  }
  const repository = path.resolve(__dirname, "../..");
  const archive = path.join(directory, "source.tar");
  run("git", ["archive", "--format=tar", "--output=" + archive, publishedProducer,
    "apps", "packages", "tools/glob-legacy-sync", "tests/helpers/distribution-lifecycle-fixture.cjs",
    "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc"], repository);
  run("tar", ["-xf", archive, "-C", directory], repository);
  const shell = process.platform === "win32";
  const install = ["--filter", "@tokentimer/api...", "install", "--frozen-lockfile"];
  if (process.env.CI === "true") {
    // The current checkout may no longer use the tarballs pinned by the
    // published API. Warm only that dependency graph without running scripts.
    run("pnpm", [...install, "--prefer-offline", "--ignore-scripts"], directory, shell);
  }
  run("pnpm", [...install, "--offline"], directory, shell);
  return createRequire(path.join(directory, "tests/postgres/distribution-migration-upgrade.test.js"));
}

test("installations at migrations 72, 80 and pre-summary cleanup upgrade with preserved history and backfilled consumer streaks", async () => {
  const pending = migrations.splice(
    migrations.findIndex((entry) => entry.version === 73),
  );
  const historicalDirectory = fs.mkdtempSync(path.join(temporaryRoot, "tt-published-distribution-"));
  let historicalRequire;
  try {
    historicalRequire = preparePublishedProducer(historicalDirectory);
    const { migrations: historicalDefinitions, runMigrations: historicalMigrate } = historicalRequire("../../apps/api/migrations/migrate");
    const historicalPending = historicalDefinitions.splice(historicalDefinitions.findIndex((entry) => entry.version === 73));
    assert.equal(
      (
        await pool.query(
          "SELECT to_regclass('public.migrations') AS table_name",
        )
      ).rows[0].table_name,
      null,
      "Use a fresh database for the two-step upgrade reproduction",
    );
    await historicalMigrate();
    const originalLedger = (await pool.query("SELECT * FROM migrations ORDER BY version")).rows;
    const before = await pool.query(
      "SELECT version, name FROM migrations WHERE version=72",
    );
    assert.equal(
      before.rows[0].name,
      "certops_profile_issuer",
    );
    historicalDefinitions.push(...historicalPending.filter(entry=>entry.version<=80));
    await historicalMigrate();
    const currentMainLedger=(await pool.query("SELECT * FROM migrations ORDER BY version")).rows;
    assert.equal(currentMainLedger.at(-1).version,80);
    assert.equal(currentMainLedger.at(-1).name,"auto_sync_run_metrics");
    // Model released Core through 108, plus the lifecycle preview through 89.
    // Current job services need the released operator columns before fixtures are created.
    historicalDefinitions.push(...historicalPending.filter(entry=>entry.version>80 && (entry.version<=89 || (entry.version>=92 && entry.version<=108 && ![96,97].includes(entry.version)))));
    await historicalMigrate();
    const beforeVerificationLedger=(await pool.query("SELECT * FROM migrations ORDER BY version")).rows;
    assert.equal(beforeVerificationLedger.at(-1).version, 108);
    assert.equal((await pool.query("SELECT to_regclass('public.certops_material_retirement_dossiers') AS name")).rows[0].name, null);
    // Current rollout admission reads this additive observation column. Seed
    // it without changing the historical ledger before constructing old data;
    // the observed-revocation migration later applies the same idempotent DDL.
    await pool.query("ALTER TABLE certops_slot_observations ADD COLUMN observed_revocation jsonb");
    const {fixture}=historicalRequire("../helpers/distribution-lifecycle-fixture.cjs");
    const operations=historicalRequire("../../apps/api/services/certops/distributionOperations");
    // Current rollout admission also inspects the future staging-job column.
    // Use a temporary, empty shim while building historical records; remove it
    // before migration 96 so the upgrade still starts from the old schema.
    await pool.query("ALTER TABLE certops_consumer_deployments ADD COLUMN staging_job_id UUID");
    const f=await fixture();
    // Seed historical public evidence through the pre-staging table shape.
    // The current executor requires the completed migration plan; running it
    // against version 89 would incorrectly require version 96's new columns.
    async function historicalChild(rollout){
      const d=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,f.bindingId])).rows[0];
      if(d.job_id)return d;
      const group=(await pool.query("SELECT * FROM certops_distribution_groups WHERE id=$1",[f.groupId])).rows[0];
      return operations.transaction(async client=>{
      const job=await historicalRequire("../../apps/api/services/certops/jobs").createCertificateJob({client,workspaceId:f.workspaceId,
        operation:"deploy-from-store",source:"control-plane",subjectType:"managed_certificate",subjectId:f.certificateId,
        assignedAgentId:f.consumer,idempotencyKey:`distribution:${rollout.id}:${f.bindingId}`,payload:{keyMode:"vault-managed",
          target:{type:"endpoint",reference:f.bindingId},materialDeployment:{bindingId:f.bindingId,rolloutId:rollout.id,groupId:f.groupId,
            materialVersionId:f.materialVersionId,materialStoreRef:group.material_store_ref,providerVersion:1,fingerprintSha256:f.fingerprint,
            generation:Number(rollout.generation),deploymentProfileRef:d.deployment_profile_ref,profileRevision:d.profile_revision,
            authorizationRevision:d.authorization_revision,verificationPolicy:d.verification_policy,
            ...(rollout.verification_only?{verificationOnly:true}:{})}}});
      await client.query("UPDATE certops_consumer_deployments SET job_id=$2 WHERE id=$1",[d.id,job.id]);
      return {...d,job_id:job.id};
      });
    }
    async function proveConsumer(){
      const rollout=(await pool.query("SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1 ORDER BY generation DESC LIMIT 1",[f.workspaceId])).rows[0];
      const d=await historicalChild(rollout),crypto=require("node:crypto");
      const job=(await pool.query("UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,lease_expires_at=clock_timestamp()+interval '5 minutes' WHERE id=$1 RETURNING *",[d.job_id,crypto.randomUUID()])).rows[0];
      const version=(await pool.query("SELECT valid_to FROM certops_material_versions WHERE id=$1",[f.materialVersionId])).rows[0];
      await operations.transaction(client=>historicalRequire("../../apps/api/services/certops/materialDistribution").acceptDeploymentReceipt({client,workspaceId:f.workspaceId,agentId:f.consumer,job,jobStatus:"succeeded",receipt:{
        schemaVersion:1,workspaceId:f.workspaceId,groupId:f.groupId,bindingId:f.bindingId,materialVersionId:f.materialVersionId,generation:Number(rollout.generation),
        fetched:true,installed:true,bound:true,servedVerified:true,trustValidated:false,fingerprintSha256:f.fingerprint,validTo:new Date(version.valid_to).toISOString(),observedAt:new Date().toISOString()}}));
      await pool.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp() WHERE id=$1",[job.id]);
      await pool.query("UPDATE certops_distribution_rollouts SET state='verified' WHERE id=$1",[rollout.id]);
    }
    await operations.requestRollout({...f,actorUserId:f.actor});await proveConsumer(f);
    async function oldFailure(verificationOnly){
      const parent=await operations.requestRollout({...f,verificationOnly,actorUserId:f.actor});
      const rollout=(await pool.query("SELECT * FROM certops_distribution_rollouts WHERE approval_job_id=$1",[parent.id])).rows[0];
      const child=await historicalChild(rollout);
      await pool.query("UPDATE certificate_jobs SET status='failed',attempt_count=99,completed_at=clock_timestamp() WHERE id=$1",[child.job_id]);
      await pool.query("UPDATE certops_consumer_deployments SET stage='failed',failure_code='historical_fixture_failure' WHERE job_id=$1",[child.job_id]);
      await pool.query("INSERT INTO certificate_job_log(workspace_id,job_id,event_type,status,message) VALUES($1,$2,'job.failed','failed','Historical verification fixture')",[f.workspaceId,child.job_id]);
      return child.job_id;
    }
    await oldFailure(true);await oldFailure(true);
    await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});await proveConsumer(f);
    await oldFailure(false);const retrying=await oldFailure(true);
    await pool.query("UPDATE certificate_jobs SET status='pending',completed_at=NULL WHERE id=$1",[retrying]);
    await pool.query("UPDATE certops_consumer_deployments SET stage='pending' WHERE job_id=$1",[retrying]);
    const oldJobs=(await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 ORDER BY id",[f.workspaceId])).rows;
    const oldDeployments=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE workspace_id=$1 ORDER BY id",[f.workspaceId])).rows;
    const recovered=[];
    for(const delivered of [false,true]){
      const incident=(await pool.query("INSERT INTO certops_distribution_incidents(workspace_id,group_id,binding_id,code,dedupe_key,severity,resolved_at,revision) VALUES($1,$2,$3,'verification_failed',$4,'warning',clock_timestamp(),2) RETURNING *",[f.workspaceId,f.groupId,f.bindingId,`legacy-recovery-${delivered}`])).rows[0];
      recovered.push({incident,delivered});
      if(delivered)await pool.query("INSERT INTO alert_queue(user_id,certops_agent_id,alert_key,threshold_days,due_date,channels,status) VALUES($1,$2,$3,0,CURRENT_DATE,'[]'::jsonb,'sent')",[f.actor,f.consumer,`cert_distribution:${incident.id}:2:resolved`]);
    }
    await pool.query("ALTER TABLE certops_consumer_deployments DROP COLUMN staging_job_id");
    const authority = await pool.query(
      "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'certificate_jobs' AND column_name = 'approval_authority'",
    );
    assert.equal(authority.rowCount, 0);
    assert.equal(oldJobs.length, 13);
    assert.equal(oldDeployments.length, 6);
    migrations.push(...pending.filter((entry) =>
      entry.version <= 89 || (entry.version >= 92 && entry.version <= 108 && ![96, 97].includes(entry.version))));
    const finishingMigrations = pending.filter(({ version }) =>
      [90, 91, 96, 97].includes(version) || version > 108);
    migrations.push(...finishingMigrations);
    await runMigrations();
    assert.deepEqual((await pool.query("SELECT * FROM migrations WHERE version<=89 OR (version BETWEEN 92 AND 108 AND version NOT IN (96,97)) ORDER BY version")).rows,beforeVerificationLedger);
    assert.equal((await pool.query("SELECT to_regclass('public.certops_material_retirement_dossiers') AS name")).rows[0].name, "certops_material_retirement_dossiers");
    const backfilled=(await pool.query("SELECT verification_failure_count,verification_failure_revision FROM certops_consumer_current_state WHERE workspace_id=$1 AND binding_id=$2",[f.workspaceId,f.bindingId])).rows[0];
    assert.equal(Number(backfilled.verification_failure_count),1,"Fresh success resets the two earlier failures; the retrying failed cycle is retained from its log, not attempt_count=99");
    assert.equal(backfilled.verification_failure_revision,1);
    for(const {incident,delivered} of recovered){
      const after=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0];
      const {resolution_delivery_pending,...original}=after;
      assert.deepEqual(original,incident);assert.equal(resolution_delivery_pending,!delivered,"Previously lost recovery is backfilled; existing delivery is not duplicated");
    }
    assert.equal((await pool.query("SELECT count(*)::int AS count FROM certops_consumer_verification_outcomes WHERE workspace_id=$1",[f.workspaceId])).rows[0].count,5);
    const soloApproval = migrations.some(({ version, name }) =>
      version === 134 && name === "certops_solo_approval_authority");
    const issuerRevocation = migrations.some(({ name }) => name === "certops_acme_file_issuance_receipts");
    const expectedJobs = oldJobs.map((row) => ({ ...row, ...(soloApproval && { approval_authority: null }),
      ...(issuerRevocation && { issuer_revocation_started_at: null, issuer_revocation_release: null }) }));
    assert.deepEqual(
      (await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 ORDER BY id", [f.workspaceId])).rows,
      expectedJobs,
    );
    assert.deepEqual((await pool.query("SELECT * FROM certops_consumer_deployments WHERE workspace_id=$1 ORDER BY id",[f.workspaceId])).rows,
      oldDeployments.map(row=>({...row,staging_job_id:null,staging_receipt:null,connector:null})));
    assert.deepEqual((await pool.query("SELECT * FROM migrations WHERE version<=72 ORDER BY version")).rows, originalLedger);
    assert.deepEqual((await pool.query("SELECT * FROM migrations WHERE version<=80 ORDER BY version")).rows, currentMainLedger);
    const upgradedLedger = (await pool.query("SELECT * FROM migrations ORDER BY version")).rows;
    await runMigrations();
    assert.deepEqual((await pool.query("SELECT * FROM migrations ORDER BY version")).rows, upgradedLedger);
    const after = await pool.query(
      "SELECT version, name FROM migrations WHERE version>=68 ORDER BY version",
    );
    assert.deepEqual(after.rows, [
  {
    "version": 68,
    "name": "certops_adcs_awaiting_issuer_and_continue_enrollment"
  },
  {
    "version": 69,
    "name": "certops_agent_job_logs"
  },
  {
    "version": 70,
    "name": "certops_certificate_enrollments"
  },
  {
    "version": 71,
    "name": "certops_adcs_evidence_types"
  },
  {
    "version": 72,
    "name": "certops_profile_issuer"
  },
  {
    "version": 73,
    "name": "certops_job_alert_context"
  },
  {
    "version": 74,
    "name": "certops_material_distribution"
  },
  {
    "version": 75,
    "name": "certops_distribution_review"
  },
  {
    "version": 76,
    "name": "certops_distribution_transfer"
  },
  {
    "version": 77,
    "name": "onboarding_sessions"
  },
  {
    "version": 78,
    "name": "certops_installed_file_distribution"
  },
  {
    "version": 79,
    "name": "auto_sync_provider_stats"
  },
  {
    "version": 80,
    "name": "auto_sync_run_metrics"
  },
  {
    "version": 81,
    "name": "auto_sync_metric_labels"
  },
  {
    "version": 82,
    "name": "auto_sync_system_metrics"
  },
  {
    "version": 83,
    "name": "certops_material_providers"
  },
  {
    "version": 84,
    "name": "recipient_channel_verification"
  },
  {
    "version": 85,
    "name": "weekly_digest_recipient_claim_token"
  },
  {
    "version": 86,
    "name": "certops_distribution_lifecycle"
  },
  {
    "version": 87,
    "name": "certops_distribution_incident_delivery"
  },
  {
    "version": 88,
    "name": "certops_stable_consumer_discovery"
  },
  {
    "version": 89,
    "name": "certops_material_cleanup"
  },
  {
    "version": 90,
    "name": "certops_consumer_verification_failures"
  },
  {
    "version": 91,
    "name": "certops_distribution_resolution_delivery"
  },
  {
    "version": 92,
    "name": "pagerduty_incident_lifecycle"
  },
  {"version":93,"name":"pagerduty_resolution_reason"},
  {"version":94,"name":"pagerduty_operator_actions"},
  {"version":95,"name":"remove_pagerduty_rest_lookup"},
  {"version":96,"name":"certops_consumer_staging"},
  {"version":97,"name":"certops_review_authority_epochs"},
  {"version":98,"name":"certops_manual_rollout_authority"},
  {"version":99,"name":"operator_connections"},
  {"version":100,"name":"operator_enrollment_grants"},
  {"version":101,"name":"operator_action_requests"},
  {"version":102,"name":"operator_oauth"},
  {"version":103,"name":"operator_connection_lifetimes"},
  {"version":104,"name":"operator_inventory"},
  {"version":105,"name":"operator_oauth_retention"},
  {"version":106,"name":"operator_issuance"},
  {"version":107,"name":"certops_issuance_job_identity"},
  {"version":108,"name":"certops_issuance_identity_transfer"},
  {"version":109,"name":"certops_period_creator_delete"},
  {"version":110,"name":"recipient_member_verification"},
  {"version":111,"name":"auto_sync_owner_username"},
  {"version":112,"name":"certops_retirement_dossiers"},
  {"version":113,"name":"certops_material_reconciliation"},
  {"version":114,"name":"distribution_pagerduty_recovery"},
  {"version":115,"name":"store_issuance_explicit_renewal_consent"},
  {"version":116,"name":"certops_acme_store_enrollment_identity"},
  {"version":117,"name":"certops_adcs_expected_identity_receipts"},
  {"version":118,"name":"certops_windows_iis_consent"},
  {"version":119,"name":"certops_material_adcs_operation_union"},
  {"version":120,"name":"certops_iis_absence_proofs"},
  {"version":121,"name":"certops_enrollment_jobs_index"},
  {"version":122,"name":"certops_observed_revocation"},
  {"version":123,"name":"agent_credential_rotations"},
  {"version":124,"name":"agent_credential_rotation_ack"},
  {"version":125,"name":"certops_adcs_preflight_lookup_index"},
  {"version":126,"name":"certops_adcs_receipt_deadline"},
  {"version":127,"name":"auto_sync_creation_expiration"},
  {"version":128,"name":"shared_sso_schema"},
  {"version":129,"name":"certops_acme_store_cancelled"},
  ...migrations.filter(({ name }) => name === "certops_solo_approval_authority").map(({ version, name }) => ({ version, name })),
  {"version":136,"name":"workspace_weekly_digest_day"},
  {"version":137,"name":"certops_agent_log_disabled_reason"},
  {"version":138,"name":"certops_store_only_connector"},
  {"version":139,"name":"certops_identity_restore"},
  {"version":140,"name":"certops_acme_file_issuance_receipts"},
  {"version":141,"name":"workspace_automation_tokens"},
  {"version":142,"name":"automation_renewal_requests"},
  {"version":143,"name":"certops_deployment_destination_operations"},
  {"version":144,"name":"certops_deployment_destination_ownership"},
  {"version":145,"name":"certops_deployment_destination_observation"},
  {"version":146,"name":"certops_controller_destination_domain_fence"},
  {"version":147,"name":"certops_destination_ownership_transition"},
  {"version":148,"name":"system_admin_membership_origin"},
  {"version":150,"name":"workspace_automatic_owner_contact"},
]);
    const constraints =
      await pool.query(`SELECT conname, pg_get_constraintdef(oid) AS definition
      FROM pg_constraint WHERE conrelid='certificate_jobs'::regclass
      AND conname IN ('certificate_jobs_operation_check','certificate_jobs_status_check')`);
    assert.match(
      constraints.rows.find((row) => row.conname.endsWith("operation_check"))
        .definition,
      /continue-enrollment/,
    );
    assert.match(
      constraints.rows.find((row) => row.conname.endsWith("operation_check"))
        .definition,
      /adcs-preflight/,
    );
    assert.match(
      constraints.rows.find((row) => row.conname.endsWith("operation_check"))
        .definition,
      /deploy-from-store/,
    );
    assert.match(
      constraints.rows.find((row) => row.conname.endsWith("status_check"))
        .definition,
      /awaiting_issuer/,
    );
    assert.equal(
      (
        await pool.query(
          "SELECT to_regclass('public.certops_distribution_groups') AS table_name",
        )
      ).rows[0].table_name,
      "certops_distribution_groups",
    );
    const filePolicies = await pool.query(`SELECT conname,pg_get_constraintdef(oid) AS definition FROM pg_constraint
      WHERE conname=ANY($1::text[])`, [["certops_consumer_bindings_verification_policy_check",
      "certops_consumer_deployments_verification_policy_check", "certops_consumer_current_state_verification_method_check",
      "certops_distribution_rollouts_state_check"]]);
    assert.equal(filePolicies.rows.length, 4);
    for (const constraint of filePolicies.rows) {
      assert.match(constraint.definition, /installed/);
      assert.match(constraint.definition, /served|verified/);
    }
    // Exercise the exact additive DDL against retained legacy assurance rows.
    // Temporary tables shadow the public tables only on this dedicated client.
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const tables = [
        ["certops_consumer_bindings", "verification_policy", ["served", "trust"]],
        ["certops_consumer_deployments", "verification_policy", ["served", "trust"]],
        ["certops_consumer_current_state", "verification_method", ["served", "trust"]],
        ["certops_distribution_rollouts", "state", ["pending", "deploying", "verified", "degraded", "paused", "retired"]],
      ];
      for (const [table, column, values] of tables) {
        await client.query(`CREATE TEMP TABLE ${table} (${column} TEXT CHECK (${column} IN (${values.map(value => `'${value}'`).join(",")}))) ON COMMIT DROP`);
        await client.query(`INSERT INTO ${table} (${column}) VALUES ($1)`, [values[0]]);
      }
      await client.query(migrations.find(entry => entry.version === 78).sql);
      for (const [table, column, values] of tables) {
        assert.deepEqual((await client.query(`SELECT ${column} FROM ${table}`)).rows, [{ [column]: values[0] }]);
        await client.query(`INSERT INTO ${table} (${column}) VALUES ('installed')`);
        await client.query("SAVEPOINT invalid_policy");
        await assert.rejects(client.query(`INSERT INTO ${table} (${column}) VALUES ('pretend_verified')`), { code: "23514" });
        await client.query("ROLLBACK TO SAVEPOINT invalid_policy");
      }
      await client.query("ROLLBACK");
    } finally { client.release(); }
  } finally {
    if (migrations.at(-1).version === 72) migrations.push(...pending);
    try {
      await pool.end();
      if (historicalRequire) await historicalRequire("../../apps/api/db/database").pool.end();
    } finally {
      assert.equal(path.dirname(historicalDirectory), temporaryRoot);
      assert.match(path.basename(historicalDirectory), /^tt-published-distribution-/);
      fs.rmSync(historicalDirectory, { recursive: true, force: true });
    }
  }
});
