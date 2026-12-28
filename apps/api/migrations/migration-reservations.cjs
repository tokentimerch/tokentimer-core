"use strict";

// Canonical, unapplied numbering for integration of the concurrently open PRs.
// Reservations never install another PR's schema or alias an applied ledger.
const reservations = Object.freeze({
  81: "auto_sync_metric_labels",
  82: "auto_sync_system_metrics",
  83: "certops_material_providers",
  84: "recipient_channel_verification",
  85: "weekly_digest_recipient_claim_token",
  86: "certops_distribution_lifecycle",
  87: "certops_distribution_incident_delivery",
  88: "certops_stable_consumer_discovery",
  89: "certops_material_cleanup",
  90: "certops_consumer_verification_failures",
  91: "certops_distribution_resolution_delivery",
  92: "pagerduty_incident_lifecycle",
  93: "pagerduty_resolution_reason",
  94: "pagerduty_operator_actions",
  95: "remove_pagerduty_rest_lookup",
  96: "certops_consumer_staging",
  97: "certops_review_authority_epochs",
  98: "certops_manual_rollout_authority",
  99: "operator_connections",
  100: "operator_enrollment_grants",
  101: "operator_action_requests",
  102: "operator_oauth",
  103: "operator_connection_lifetimes",
  104: "operator_inventory",
  105: "operator_oauth_retention",
  106: "operator_issuance",
  107: "certops_issuance_job_identity",
  108: "certops_issuance_identity_transfer",
  109: "certops_period_creator_delete",
  110: "recipient_member_verification",
  111: "auto_sync_owner_username",
  112: "certops_retirement_dossiers",
  113: "certops_material_reconciliation",
  114: "distribution_pagerduty_recovery",
  115: "store_issuance_explicit_renewal_consent",
  116: "certops_acme_store_enrollment_identity",
  117: "certops_adcs_expected_identity_receipts",
  118: "certops_windows_iis_consent",
  119: "certops_material_adcs_operation_union",
  120: "certops_iis_absence_proofs",
  121: "certops_enrollment_jobs_index",
  122: "certops_observed_revocation",
  123: "agent_credential_rotations",
  124: "agent_credential_rotation_ack",
  125: "certops_adcs_preflight_lookup_index",
  126: "certops_adcs_receipt_deadline",
  127: "auto_sync_creation_expiration",
  128: "shared_sso_schema",
  129: "certops_acme_store_cancelled",
  134: "certops_solo_approval_authority",
  136: "workspace_weekly_digest_day",
  137: "certops_agent_log_disabled_reason",
  138: "certops_store_only_connector",
  139: "certops_identity_restore",
  140: "certops_acme_file_issuance_receipts",
  141: "workspace_automation_tokens",
  142: "automation_renewal_requests",
  143: "certops_deployment_destination_operations",
  144: "certops_deployment_destination_ownership",
  145: "certops_deployment_destination_observation",
  146: "certops_controller_destination_domain_fence",
  147: "certops_destination_ownership_transition",
  148: "system_admin_membership_origin",
  150: "workspace_automatic_owner_contact",
});

function validateMigrationReservations(migrations) {
  const versions = new Set(), names = new Set();
  for (const migration of migrations) {
    if (versions.has(migration.version) || names.has(migration.name)) throw new Error("Duplicate Core migration version or name");
    versions.add(migration.version);
    names.add(migration.name);
    const reserved = Object.entries(reservations).find(([, name]) => name === migration.name);
    if ((reservations[migration.version] && reservations[migration.version] !== migration.name) ||
      (reserved && Number(reserved[0]) !== migration.version)) {
      throw new Error(`Conflicting canonical Core migration ${migration.version}/${migration.name}; see docs/migrations/open-pr-numbering.md`);
    }
  }
}

module.exports = { reservations, validateMigrationReservations };
