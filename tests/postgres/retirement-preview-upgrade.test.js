"use strict";
const {test,after}=require("node:test"),assert=require("node:assert/strict");
assert.equal(process.env.DB_HOST,"127.0.0.1");
assert.match(process.env.DB_NAME||"",/^distribution_lifecycle_[a-f0-9]+_test$/);
const {pool}=require("../../apps/api/db/database");
const {migrations,runMigrations}=require("../../apps/api/migrations/migrate");
after(()=>pool.end());
test("retirement preview upgrades through PagerDuty recovery and survives restart",async()=>{
  const registry=migrations.splice(0);
  try {
    const retirement=registry.find(entry=>entry.name==="certops_retirement_dossiers");
    assert.ok(retirement);
    migrations.push(...registry.filter(entry=>entry.version<=108),{...retirement,version:109});
    await runMigrations();
    const before=(await pool.query("SELECT version,name FROM migrations ORDER BY version")).rows;
    assert.equal(before.at(-1).version,109);assert.equal(before.at(-1).name,"certops_retirement_dossiers");
    migrations.splice(0,migrations.length,...registry);
    await runMigrations();
    const upgraded=(await pool.query("SELECT version,name FROM migrations ORDER BY version")).rows;
    assert.deepEqual(upgraded.slice(0,before.length),before);
    assert.deepEqual(upgraded.slice(before.length).map(row=>row.name),[
      "certops_period_creator_delete",
      "recipient_member_verification",
      "auto_sync_owner_username",
      "certops_material_reconciliation",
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
      ...registry.filter(row=>row.name==="certops_solo_approval_authority").map(row=>row.name),
      "workspace_weekly_digest_day",
      "certops_agent_log_disabled_reason",
      "certops_store_only_connector",
      "certops_identity_restore",
      "certops_acme_file_issuance_receipts",
      "workspace_automation_tokens",
      "automation_renewal_requests",
      "certops_deployment_destination_operations",
      "certops_deployment_destination_ownership",
      "certops_deployment_destination_observation",
      "certops_controller_destination_domain_fence",
      "certops_destination_ownership_transition",
      "system_admin_membership_origin",
      "workspace_automatic_owner_contact",
    ]);
    await runMigrations();
    assert.deepEqual((await pool.query("SELECT version,name FROM migrations ORDER BY version")).rows,upgraded);
  } finally { migrations.splice(0,migrations.length,...registry); }
});
